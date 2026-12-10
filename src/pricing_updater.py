#!/usr/bin/env python3
"""Apify Actor Pay-Per-Event `pricingInfos` updater for `page_audited` ($0.001/extra page).

Safely fetches existing Actor `pricingInfos` via `GET /v2/acts/{actorId}`, preserves the
existing prefix verbatim (preventing Apify `incorrect-pricing-modifier-prefix` errors) and
keeps `domain_audited` ($0.01) intact, appends a new segment adding `page_audited` ($0.001),
performs a single non-retried `PUT` request, handles monthly pricing-change limits cleanly,
and records the response + effective date into `data/apify_deployments.json` and Working Memory.
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import ssl
import subprocess
import sys
from typing import Any, Callable
import urllib.error
import urllib.request

try:
    import certifi  # type: ignore[import-not-found]

    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except Exception:
    _SSL_CTX = ssl.create_default_context()

VN_TZ = timezone(timedelta(hours=7))
DEFAULT_ACTOR_ID = "4TauI74BTG9PySDVw"
DOMAIN_AUDITED_EVENT_NAME = "domain_audited"
PAGE_AUDITED_EVENT_NAME = "page_audited"
PAGE_AUDITED_EVENT_SPEC: dict[str, Any] = {
    "eventTitle": "Extra page audited",
    "eventDescription": "Charged per page beyond the first 10 pages of each domain",
    "eventPriceUsd": 0.001,
}

_SERVER_MANAGED_PRICING_KEYS = frozenset(
    {
        "createdAt",
        "startedAt",
        "apifyMarginPercentage",
        "notifiedAboutChangeAt",
        "notifiedAboutFutureChangeAt",
        "notifiedAboutRentalToPpePriceChangeAt",
    }
)

_MONTHLY_LIMIT_KEYWORDS = (
    "once per month",
    "once a month",
    "monthly",
    "per month",
    "too soon",
    "cannot-add-second-future-pricing-info",
    "pricing-change-limit",
    "significant change",
    "pending change",
    "already scheduled",
    "30 days",
)

ApifyRequester = Callable[[str, str, str, dict[str, Any] | None, float], tuple[int, dict[str, Any]]]


def default_apify_request(
    method: str,
    path_and_query: str,
    token: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    """Execute an authenticated Apify REST API v2 request using certifi SSL context."""
    url = f"https://api.apify.com{path_and_query}"
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "AureliaPricingUpdater/1.0",
    }
    if body_bytes is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(getattr(resp, "status", 200)), (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(err_body)
        except Exception:
            parsed = {"error": {"message": err_body[:500]}}
        return int(exc.code), parsed


def load_apify_token(auth_path: Path | None = None) -> str:
    """Read Personal API Token from `~/.apify/auth.json` without logging or mutating it."""
    target = auth_path or (Path.home() / ".apify" / "auth.json")
    if not target.is_file():
        return ""
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return str(data.get("token") or "").strip()
    except Exception:
        return ""
    return ""


def _parse_iso_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def classify_effective_timing(
    pricing_infos: list[dict[str, Any]],
    *,
    reference_utc: datetime | None = None,
) -> dict[str, Any]:
    """Inspect latest pricingInfos record to determine immediate vs +14 day effective timing."""
    if not pricing_infos:
        return {
            "effective_timing": "UNKNOWN",
            "effective_at_utc": None,
            "effective_at_vn": None,
            "delay_days": None,
        }
    latest = pricing_infos[-1]
    started_dt = _parse_iso_utc(latest.get("startedAt"))
    created_dt = _parse_iso_utc(latest.get("createdAt")) or reference_utc or datetime.now(timezone.utc)
    if started_dt is None:
        return {
            "effective_timing": "UNKNOWN",
            "effective_at_utc": None,
            "effective_at_vn": None,
            "delay_days": None,
        }
    delta_secs = (started_dt - created_dt).total_seconds()
    delay_days = round(delta_secs / 86400.0, 2)
    if delta_secs <= 300:
        timing = "IMMEDIATE"
    elif abs(delay_days - 14.0) <= 1.0:
        timing = "DELAYED_14_DAYS"
    else:
        timing = f"SCHEDULED_PLUS_{max(1, round(delay_days))}_DAYS"

    return {
        "effective_timing": timing,
        "effective_at_utc": started_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "effective_at_vn": started_dt.astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S GMT+7"),
        "delay_days": delay_days,
    }


def is_monthly_pricing_limit_error(http_code: int, resp: dict[str, Any]) -> bool:
    """Return True if Apify rejected pricing update due to monthly/cooldown limit."""
    if http_code not in (400, 403, 409, 422, 429):
        return False
    err_obj = resp.get("error") if isinstance(resp.get("error"), dict) else {}
    err_blob = " ".join(
        [
            str(err_obj.get("type") or ""),
            str(err_obj.get("message") or ""),
            json.dumps(resp, ensure_ascii=False),
        ]
    ).lower()
    return any(kw in err_blob for kw in _MONTHLY_LIMIT_KEYWORDS)


def build_pricing_infos_with_page_audited(
    current_pricing_infos: list[dict[str, Any]],
    *,
    event_name: str = PAGE_AUDITED_EVENT_NAME,
    event_spec: dict[str, Any] = PAGE_AUDITED_EVENT_SPEC,
    preserve_event_name: str = DOMAIN_AUDITED_EVENT_NAME,
    preserve_price_usd: float = 0.01,
    started_at_iso: str | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Preserve existing pricingInfos history verbatim and append a new segment adding `page_audited`."""
    if not isinstance(current_pricing_infos, list) or not current_pricing_infos:
        raise ValueError("current_pricing_infos must be a non-empty list")

    latest = current_pricing_infos[-1]
    if str(latest.get("pricingModel") or "") != "PAY_PER_EVENT":
        raise ValueError(f"Expected latest pricingModel PAY_PER_EVENT, got {latest.get('pricingModel')!r}")

    ppe = latest.get("pricingPerEvent")
    if not isinstance(ppe, dict) or not isinstance(ppe.get("actorChargeEvents"), dict):
        raise ValueError("Latest pricingInfos entry missing pricingPerEvent.actorChargeEvents")

    current_events = ppe["actorChargeEvents"]
    if preserve_event_name not in current_events:
        raise ValueError(f"Required base event {preserve_event_name!r} missing from current pricingInfos")

    base_ev = current_events[preserve_event_name]
    if abs(float(base_ev.get("eventPriceUsd", -1.0)) - preserve_price_usd) > 1e-9:
        raise ValueError(
            f"Base event {preserve_event_name!r} price mismatch: expected {preserve_price_usd}, got {base_ev.get('eventPriceUsd')!r}"
        )

    existing_page = current_events.get(event_name)
    if isinstance(existing_page, dict) and abs(float(existing_page.get("eventPriceUsd", -1.0)) - float(event_spec["eventPriceUsd"])) <= 1e-9:
        return copy.deepcopy(current_pricing_infos), True

    # Copy existing pricingInfos history verbatim so Apify accepts the change trajectory prefix.
    updated_history = copy.deepcopy(current_pricing_infos)

    new_segment: dict[str, Any] = {
        k: copy.deepcopy(v)
        for k, v in latest.items()
        if k not in _SERVER_MANAGED_PRICING_KEYS
    }
    new_events = copy.deepcopy(current_events)
    new_events[event_name] = copy.deepcopy(event_spec)
    new_segment["pricingModel"] = "PAY_PER_EVENT"
    new_segment["pricingPerEvent"] = {
        **{k: copy.deepcopy(v) for k, v in ppe.items() if k != "actorChargeEvents"},
        "actorChargeEvents": new_events,
    }
    if started_at_iso:
        new_segment["startedAt"] = started_at_iso

    updated_history.append(new_segment)
    return updated_history, False


def record_pricing_update_to_deployments(
    deployments_path: Path,
    outcome: dict[str, Any],
) -> dict[str, Any]:
    """Merge pricing update result and effective timing into `data/apify_deployments.json`."""
    existing: dict[str, Any] = {}
    if deployments_path.is_file():
        try:
            loaded = json.loads(deployments_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except Exception:
            existing = {}

    prev_update = existing.get("pricing_update") if isinstance(existing.get("pricing_update"), dict) else {}
    merged = dict(existing)
    merged["page_audited_status"] = outcome.get("status")
    merged["effective_timing"] = outcome.get("effective_timing")
    merged["effective_at_utc"] = outcome.get("effective_at_utc")
    merged["effective_at_vn"] = outcome.get("effective_at_vn")
    if outcome.get("pricing_infos") is not None:
        merged["pricing_infos"] = outcome["pricing_infos"]
    initial_put = (
        prev_update.get("initial_put")
        if isinstance(prev_update.get("initial_put"), dict)
        else (
            {
                "http_code": prev_update.get("http_code"),
                "updated_at_vn": prev_update.get("updated_at_vn"),
            }
            if prev_update.get("status") == "updated"
            else None
        )
    )
    merged["pricing_update"] = {
        "actor_id": outcome.get("actor_id"),
        "status": outcome.get("status"),
        "http_code": outcome.get("http_code"),
        "effective_timing": outcome.get("effective_timing"),
        "effective_at_utc": outcome.get("effective_at_utc"),
        "effective_at_vn": outcome.get("effective_at_vn"),
        "delay_days": outcome.get("delay_days"),
        "monthly_limit_hit": bool(outcome.get("monthly_limit_hit")),
        "api_response_summary": outcome.get("api_response_summary"),
        "updated_at_vn": datetime.now(VN_TZ).strftime("%Y-%m-%d %H:%M:%S GMT+7"),
    }
    if initial_put is not None:
        merged["pricing_update"]["initial_put"] = initial_put
    deployments_path.parent.mkdir(parents=True, exist_ok=True)
    deployments_path.write_text(json.dumps(merged, indent=2, ensure_ascii=False), encoding="utf-8")
    return merged


def add_page_audited_event(
    actor_id: str = DEFAULT_ACTOR_ID,
    *,
    token: str | None = None,
    auth_path: Path | None = None,
    deployments_path: Path | None = None,
    requester: ApifyRequester = default_apify_request,
    working_memory_recorder: Callable[[str, str, str, str, dict[str, Any]], Any] | None = None,
    started_at_iso: str | None = None,
) -> dict[str, Any]:
    """Fetch Actor pricingInfos, add `page_audited` ($0.001) keeping `domain_audited` ($0.01), and PUT once."""
    resolved_token = (token if token is not None else load_apify_token(auth_path)).strip()
    if not resolved_token:
        return {"ok": False, "actor_id": actor_id, "status": "missing_token", "http_code": 0}

    g_code, g_resp = requester("GET", f"/v2/acts/{actor_id}", resolved_token, None, 20.0)
    actor_data = g_resp.get("data") if isinstance(g_resp.get("data"), dict) else None
    if g_code != 200 or actor_data is None:
        outcome = {
            "ok": False,
            "actor_id": actor_id,
            "status": "get_actor_failed",
            "http_code": g_code,
            "monthly_limit_hit": False,
            "effective_timing": "UNKNOWN",
            "effective_at_utc": None,
            "effective_at_vn": None,
            "delay_days": None,
            "pricing_infos": None,
            "api_response_summary": g_resp,
        }
        return outcome

    current_pricing = actor_data.get("pricingInfos") or []
    updated_pricing, already_present = build_pricing_infos_with_page_audited(
        current_pricing,
        started_at_iso=started_at_iso,
    )

    if already_present:
        timing = classify_effective_timing(current_pricing)
        outcome: dict[str, Any] = {
            "ok": True,
            "actor_id": actor_id,
            "status": "already_configured",
            "http_code": g_code,
            "monthly_limit_hit": False,
            **timing,
            "pricing_infos": current_pricing,
            "api_response_summary": {"pricingInfos": current_pricing},
        }
    else:
        # Single-shot PUT: never retry if Apify enforces monthly pricing change limits.
        p_code, p_resp = requester(
            "PUT",
            f"/v2/acts/{actor_id}",
            resolved_token,
            {"pricingInfos": updated_pricing},
            20.0,
        )
        if p_code == 200:
            p_data = p_resp.get("data") if isinstance(p_resp.get("data"), dict) else {}
            final_pricing = p_data.get("pricingInfos") if isinstance(p_data.get("pricingInfos"), list) else updated_pricing
            timing = classify_effective_timing(final_pricing)
            outcome = {
                "ok": True,
                "actor_id": actor_id,
                "status": "updated",
                "http_code": p_code,
                "monthly_limit_hit": False,
                **timing,
                "pricing_infos": final_pricing,
                "api_response_summary": {
                    "id": p_data.get("id", actor_id),
                    "modifiedAt": p_data.get("modifiedAt"),
                    "pricingInfos": final_pricing,
                },
            }
        elif is_monthly_pricing_limit_error(p_code, p_resp):
            timing = classify_effective_timing(current_pricing)
            outcome = {
                "ok": False,
                "actor_id": actor_id,
                "status": "skipped_monthly_limit",
                "http_code": p_code,
                "monthly_limit_hit": True,
                **timing,
                "pricing_infos": current_pricing,
                "api_response_summary": p_resp,
            }
        else:
            timing = classify_effective_timing(current_pricing)
            outcome = {
                "ok": False,
                "actor_id": actor_id,
                "status": "put_error",
                "http_code": p_code,
                "monthly_limit_hit": False,
                **timing,
                "pricing_infos": current_pricing,
                "api_response_summary": p_resp,
            }

    if deployments_path is not None:
        record_pricing_update_to_deployments(deployments_path, outcome)

    if working_memory_recorder is not None:
        eff_label = outcome.get("effective_at_utc") or outcome.get("effective_timing") or "UNKNOWN"
        if outcome["status"] in ("updated", "already_configured"):
            ev_type = "APIFY_PRICING_UPDATED"
            summary_vi = (
                f"Actor #{actor_id} đã thêm event `page_audited` ($0.001/trang >10), "
                f"giữ `domain_audited` $0.01 (HTTP {outcome['http_code']}, hiệu lực: {outcome['effective_timing']} @ {eff_label})."
            )
        elif outcome["status"] == "skipped_monthly_limit":
            ev_type = "APIFY_PRICING_MONTHLY_LIMIT_SKIPPED"
            summary_vi = (
                f"Bỏ qua cập nhật `page_audited` trên Actor #{actor_id} do Apify báo giới hạn tháng "
                f"(HTTP {outcome['http_code']}), không thử lại."
            )
        else:
            ev_type = "APIFY_PRICING_UPDATE_FAILED"
            summary_vi = f"Cập nhật `page_audited` trên Actor #{actor_id} thất bại (HTTP {outcome['http_code']}, status={outcome['status']})."
        working_memory_recorder(
            "BUILDER",
            ev_type,
            summary_vi,
            "",
            {
                "actor_id": actor_id,
                "status": outcome["status"],
                "http_code": outcome["http_code"],
                "effective_timing": outcome.get("effective_timing"),
                "effective_at_utc": outcome.get("effective_at_utc"),
            },
        )

    return outcome


def _record_aurelia_working_memory(
    root: Path,
    actor: str,
    event_type: str,
    summary_vi: str,
    next_focus_vi: str,
    meta: dict[str, Any],
) -> None:
    """Invoke AURELIA's EpisodicWorkingMemory in a clean subprocess rooted at `root` to avoid `src` package shadowing."""
    payload = json.dumps(
        {
            "actor": actor,
            "event_type": event_type,
            "summary_vi": summary_vi,
            "next_focus_vi": next_focus_vi,
            "meta": meta,
        },
        ensure_ascii=False,
    )
    script = (
        "import json, sys; "
        "from src.working_memory import EpisodicWorkingMemory; "
        "d = json.loads(sys.stdin.read()); "
        "EpisodicWorkingMemory().record_episode("
        "d['actor'], d['event_type'], d['summary_vi'], "
        "next_focus_vi=d.get('next_focus_vi', ''), meta=d.get('meta') or {})"
    )
    flags = 0x08000000 if sys.platform == "win32" else 0
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(root),
        input=payload,
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=15,
        creationflags=flags,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed recording Working Memory: {proc.stderr[:300]}")


def _default_aurelia_paths() -> tuple[Path | None, Callable[..., Any] | None]:
    root = Path(__file__).resolve().parents[3]
    dep = root / "data" / "apify_deployments.json"
    deployments_path = dep if dep.parent.is_dir() else None
    recorder = None
    if (root / "src" / "working_memory.py").is_file():
        recorder = lambda actor, ev_type, summary_vi, next_focus_vi, meta: _record_aurelia_working_memory(
            root, actor, ev_type, summary_vi, next_focus_vi, meta
        )
    return deployments_path, recorder


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update Apify Actor pricingInfos with page_audited event")
    parser.add_argument("--actor-id", default=DEFAULT_ACTOR_ID)
    parser.add_argument("--deployments-path", default="")
    parser.add_argument("--no-working-memory", action="store_true")
    parser.add_argument("--started-at", default="")
    args = parser.parse_args(argv)

    default_dep, default_rec = _default_aurelia_paths()
    dep_path = Path(args.deployments_path) if args.deployments_path else default_dep
    recorder = None if args.no_working_memory else default_rec

    res = add_page_audited_event(
        actor_id=args.actor_id,
        deployments_path=dep_path,
        working_memory_recorder=recorder,
        started_at_iso=args.started_at or None,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") or res.get("status") == "skipped_monthly_limit" else 1


if __name__ == "__main__":
    raise SystemExit(main())
