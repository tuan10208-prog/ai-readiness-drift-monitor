#!/usr/bin/env python3
"""Apify Pay-Per-Event Actor & Local CLI Entrypoint for AI-Readiness Drift Monitor (v1.2.0)."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
import inspect
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any
import urllib.parse

from .engine import (
    HostBootstrapCache,
    HostConcurrencyLimiter,
    MAX_CONCURRENT_WORKERS,
    MAX_HOST_CONCURRENCY,
    MAX_LLMS_FULL_BYTES,
    _normalize_url,
    audit_single_url,
    audit_urls_concurrent,
    build_agency_geo_report,
    build_kv_llms_full_txt,
    build_kv_llms_txt,
    discover_sitemap_urls,
)

_MULTI_TENANT_SUFFIXES: tuple[str, ...] = (
    "github.io",
    "gitlab.io",
    "bitbucket.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "herokuapp.com",
    "appspot.com",
    "cloudfront.net",
    "azurewebsites.net",
    "readthedocs.io",
    "wordpress.com",
    "blogspot.com",
    "substack.com",
    "medium.com",
    "notion.site",
    "myshopify.com",
    "wixsite.com",
    "webflow.io",
    "squarespace.com",
    "fly.dev",
    "render.com",
    "railway.app",
    "workers.dev",
    "pythonanywhere.com",
    "s3.amazonaws.com",
)

_CCTLD_SECOND_LEVEL_LABELS: frozenset[str] = frozenset(
    {
        "ac",
        "biz",
        "co",
        "com",
        "edu",
        "go",
        "gov",
        "gr",
        "id",
        "info",
        "lg",
        "me",
        "mil",
        "ne",
        "net",
        "nic",
        "or",
        "org",
        "sch",
    }
)


def _safe_kv_key(monitor_key: str, target_url: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{monitor_key}__{target_url}")
    return clean[:120]


def _snapshot_payload(res: dict[str, Any]) -> dict[str, Any]:
    """Serialize compact snapshot preserving all v1.0/v1.1 keys plus additive v1.2 signals."""
    snap: dict[str, Any] = {
        "schema_version": "1.2",
        "checked_at": res["checked_at"],
        "http_status": res["http_status"],
        "ai_bots_allowed": res["ai_bots_allowed"],
        "llms_txt_present": bool((res.get("llms_txt") or {}).get("present")),
        "noai_directive_active": res["noai_directive_active"],
    }
    am = res.get("accept_markdown")
    if isinstance(am, Mapping) and am.get("checked"):
        snap["accept_markdown_supported"] = bool(am.get("supported"))
    return snap


def extract_registrable_domain(raw_url: str) -> str:
    """Extract registrable domain (or scheme://netloc origin for IPs/single-label hosts)."""
    normalized = _normalize_url(raw_url)
    parsed = urllib.parse.urlparse(normalized)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return normalized
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or "." not in host:
        scheme = parsed.scheme.lower() or "https"
        netloc = parsed.netloc.lower() or host
        return f"{scheme}://{netloc}"

    if host.startswith("www.") and len(host) > 4:
        host = host[4:]

    for suffix in _MULTI_TENANT_SUFFIXES:
        if host.endswith(f".{suffix}"):
            suffix_parts = suffix.split(".")
            host_parts = [p for p in host.split(".") if p]
            if len(host_parts) > len(suffix_parts):
                return ".".join(host_parts[-(len(suffix_parts) + 1) :])

    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _CCTLD_SECOND_LEVEL_LABELS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def expand_and_group_urls(
    seed_urls: list[str],
    competitor_urls: list[str] | None = None,
    *,
    crawl_sitemap: bool = False,
    max_sitemap_urls: int = 25,
    discover_fn: Callable[..., list[str]] = discover_sitemap_urls,
) -> dict[str, list[str]]:
    """Expand seed URLs and competitor URLs (capped at 200 total) and group by registrable domain."""
    competitor_candidates: list[str] = []
    comp_seen: set[str] = set()
    for raw_comp in (competitor_urls or [])[:100]:
        if not isinstance(raw_comp, str):
            continue
        cleaned = raw_comp.strip()
        if not cleaned:
            continue
        norm = _normalize_url(cleaned).rstrip("/")
        if norm not in comp_seen:
            comp_seen.add(norm)
            competitor_candidates.append(cleaned)

    seed_cap = max(0, 200 - len(competitor_candidates))
    expanded_urls: list[str] = []
    seen_targets: set[str] = set()

    for raw_seed in seed_urls[:100]:
        if not isinstance(raw_seed, str) or not raw_seed.strip():
            continue
        if len(expanded_urls) >= seed_cap:
            break
        targets = discover_fn(raw_seed, max_urls=max_sitemap_urls) if crawl_sitemap else [raw_seed]
        for t in targets:
            cleaned = t.strip()
            if not cleaned:
                continue
            norm = _normalize_url(cleaned).rstrip("/")
            if norm and norm not in seen_targets:
                seen_targets.add(norm)
                expanded_urls.append(cleaned)
                if len(expanded_urls) >= seed_cap:
                    break

    for comp_url in competitor_candidates:
        if len(expanded_urls) >= 200:
            break
        norm = _normalize_url(comp_url).rstrip("/")
        if norm not in seen_targets:
            seen_targets.add(norm)
            expanded_urls.append(comp_url)

    grouped: dict[str, list[str]] = {}
    for target_url in expanded_urls:
        domain_key = extract_registrable_domain(target_url)
        grouped.setdefault(domain_key, []).append(target_url)
    return grouped


def _extract_pricing_state(actor: Any) -> tuple[bool | None, set[str]]:
    """Inspect active pricing via Actor.get_charging_manager().get_pricing_info()."""
    get_cm = getattr(actor, "get_charging_manager", None)
    if not callable(get_cm):
        return None, set()
    try:
        cm = get_cm()
        get_info = getattr(cm, "get_pricing_info", None)
        if not callable(get_info):
            return None, set()
        pricing_info = get_info()
    except Exception:
        return None, set()

    if pricing_info is None:
        return None, set()

    if isinstance(pricing_info, Mapping):
        raw_is_ppe = pricing_info.get("is_pay_per_event")
        if raw_is_ppe is None and "pricingModel" in pricing_info:
            raw_is_ppe = pricing_info.get("pricingModel") == "PAY_PER_EVENT"
        elif raw_is_ppe is None and "pricing_model" in pricing_info:
            raw_is_ppe = pricing_info.get("pricing_model") == "PAY_PER_EVENT"
        is_ppe = raw_is_ppe if isinstance(raw_is_ppe, bool) else None

        events_map = pricing_info.get("per_event_prices")
        if not isinstance(events_map, Mapping):
            ppe_block = pricing_info.get("pricingPerEvent") or pricing_info.get("pricing_per_event")
            if isinstance(ppe_block, Mapping):
                events_map = ppe_block.get("actorChargeEvents") or ppe_block.get("actor_charge_events")
    else:
        raw_is_ppe = getattr(pricing_info, "is_pay_per_event", None)
        if not isinstance(raw_is_ppe, bool):
            pm = getattr(pricing_info, "pricing_model", None)
            raw_is_ppe = (pm == "PAY_PER_EVENT") if isinstance(pm, str) else None
        is_ppe = raw_is_ppe if isinstance(raw_is_ppe, bool) else None

        events_map = getattr(pricing_info, "per_event_prices", None)
        if not isinstance(events_map, Mapping):
            ppe_block = getattr(pricing_info, "pricing_per_event", None)
            events_map = getattr(ppe_block, "actor_charge_events", None) if ppe_block is not None else None

    configured_events: set[str] = set()
    if isinstance(events_map, Mapping):
        for name, val in events_map.items():
            if isinstance(name, str) and val is not None:
                configured_events.add(name)

    return is_ppe, configured_events


def _parse_charge_result(charge_res: Any) -> tuple[int, bool]:
    """Return (charged_count, event_charge_limit_reached) safely across SDK models and mocks."""
    if charge_res is None:
        return 1, False
    if isinstance(charge_res, Mapping):
        raw_count = charge_res.get("charged_count", 0)
        raw_limit = charge_res.get("event_charge_limit_reached", False)
    else:
        raw_count = getattr(charge_res, "charged_count", 0)
        raw_limit = getattr(charge_res, "event_charge_limit_reached", False)

    if isinstance(raw_count, (int, float)) and not isinstance(raw_count, bool):
        charged_count = int(raw_count)
    else:
        try:
            charged_count = int(raw_count)
        except (TypeError, ValueError):
            charged_count = 0

    if isinstance(raw_limit, bool):
        limit_reached = raw_limit
    elif isinstance(raw_limit, (int, float)):
        limit_reached = bool(raw_limit)
    else:
        limit_reached = False

    return charged_count, limit_reached


def _supports_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if name == kwarg_name or param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


async def _write_default_kv(
    actor_obj: Any,
    default_kvs: Any,
    key: str,
    value: str,
    content_type: str,
) -> None:
    """Persist run output artifacts in the default Key-Value Store (compatible with real Apify Actor and mocks)."""
    set_fn = getattr(actor_obj, "set_value", None)
    if callable(set_fn):
        if _supports_kwarg(set_fn, "content_type"):
            await set_fn(key, value, content_type=content_type)
        else:
            await set_fn(key, value)
        return
    if default_kvs is not None:
        kvs_set = getattr(default_kvs, "set_value", None)
        if callable(kvs_set):
            if _supports_kwarg(kvs_set, "content_type"):
                await kvs_set(key, value, content_type=content_type)
            else:
                await kvs_set(key, value)


async def _run_actor_session(
    actor_obj: Any,
    *,
    audit_fn: Callable[..., dict[str, Any]],
    discover_fn: Callable[..., list[str]],
) -> None:
    actor_input: dict[str, Any] = await actor_obj.get_input() or {}
    raw_competitors = actor_input.get("competitorUrls")
    if isinstance(raw_competitors, str):
        competitor_urls = [raw_competitors]
    elif isinstance(raw_competitors, list):
        competitor_urls = [u for u in raw_competitors if isinstance(u, str)]
    else:
        competitor_urls = []

    raw_urls = actor_input.get("urls")
    if isinstance(raw_urls, list) and len(raw_urls) > 0:
        seed_urls = [u for u in raw_urls if isinstance(u, str)]
    elif isinstance(raw_urls, str) and raw_urls.strip():
        seed_urls = [raw_urls]
    elif competitor_urls:
        seed_urls = []
    else:
        seed_urls = ["https://docs.python.org"]

    crawl_sitemap = bool(actor_input.get("crawlSitemapUrls", False))
    max_sitemap_urls = max(1, min(int(actor_input.get("maxSitemapUrls") or 25), 200))
    monitor_key = str(actor_input.get("monitorKey") or "default-weekly-monitor")
    gen_llms = bool(actor_input.get("generateLlmsTxt", True))
    inc_md = bool(actor_input.get("includeCleanMarkdown", True))

    grouped_urls = expand_and_group_urls(
        seed_urls,
        competitor_urls,
        crawl_sitemap=crawl_sitemap,
        max_sitemap_urls=max_sitemap_urls,
        discover_fn=discover_fn,
    )

    is_ppe, configured_events = _extract_pricing_state(actor_obj)
    charging_enabled = hasattr(actor_obj, "charge") and (is_ppe is not False)
    page_audited_enabled = "page_audited" in configured_events
    log = getattr(actor_obj, "log", None)

    snapshot_kvs = await actor_obj.open_key_value_store(name="ai-readiness-snapshots")
    default_kvs = None
    if not callable(getattr(actor_obj, "set_value", None)):
        default_kvs = await actor_obj.open_key_value_store()

    # Events whose budget cannot cover another charge. `event_charge_limit_reached` is per event:
    # it means "no further <event>" - NOT "the whole budget is gone". Pages that need no further
    # charge (e.g. pages 2-10 of an already-paid domain) are still audited and delivered.
    exhausted_events: set[str] = set()
    stop_due_to_limit = False
    pushed_results: list[dict[str, Any]] = []

    host_cache = HostBootstrapCache()
    limiter = HostConcurrencyLimiter(MAX_HOST_CONCURRENCY)
    accepts_host_cache = _supports_kwarg(audit_fn, "host_cache")

    def _warn(message: str) -> None:
        if log and hasattr(log, "warning"):
            log.warning(message)

    def _run_one_sync(raw_url: str, prev_snap: Any) -> dict[str, Any]:
        sem = limiter.semaphore_for(raw_url)
        with sem:
            kwargs: dict[str, Any] = {
                "previous_snapshot": prev_snap if isinstance(prev_snap, dict) else None,
                "generate_llms_txt": gen_llms,
                "include_clean_markdown": inc_md,
            }
            if accepts_host_cache:
                kwargs["host_cache"] = host_cache
            return audit_fn(raw_url, **kwargs)

    with ThreadPoolExecutor(max_workers=MAX_CONCURRENT_WORKERS) as executor:
        async def _audit_batch(items: list[tuple[str, Any]]) -> list[dict[str, Any]]:
            if not items:
                return []
            futures = [asyncio.wrap_future(executor.submit(_run_one_sync, u, ps)) for u, ps in items]
            return list(await asyncio.gather(*futures))

        async def _deliver_result(kv_key: str, res: dict[str, Any]) -> None:
            if res.get("status") == "audited":
                await snapshot_kvs.set_value(kv_key, _snapshot_payload(res))
            await actor_obj.push_data(res)
            pushed_results.append(res)

        if not charging_enabled:
            # Free tier: run all URLs across all domains concurrently (ThreadPoolExecutor(8) + Semaphore(2)/host)
            flat_items: list[tuple[str, str]] = []
            for domain_urls in grouped_urls.values():
                for raw_url in domain_urls:
                    target_slug = re.sub(r"^https?://", "", raw_url.strip())
                    flat_items.append((raw_url, _safe_kv_key(monitor_key, target_slug)))
            prev_snaps = await asyncio.gather(*(snapshot_kvs.get_value(k) for _, k in flat_items))
            results = await _audit_batch([(u, ps) for (u, _), ps in zip(flat_items, prev_snaps)])
            for (_, kv_key), res in zip(flat_items, results):
                await _deliver_result(kv_key, res)
        else:
            for domain_key, domain_urls in grouped_urls.items():
                if "domain_audited" in exhausted_events:
                    _warn(f"domain_audited budget exhausted; skipping {domain_key} and remaining domains.")
                    break

                domain_charged = False
                audited_pages_in_domain = 0
                idx = 0
                total = len(domain_urls)

                # Phase 1: probe sequentially until first audited page covers `domain_audited`
                while idx < total and not domain_charged:
                    raw_url = domain_urls[idx]
                    idx += 1
                    target_slug = re.sub(r"^https?://", "", raw_url.strip())
                    kv_key = _safe_kv_key(monitor_key, target_slug)
                    prev_snap = await snapshot_kvs.get_value(kv_key)
                    res = (await _audit_batch([(raw_url, prev_snap)]))[0]

                    if res.get("status") == "audited":
                        audited_pages_in_domain += 1
                        if "domain_audited" in exhausted_events:
                            _warn(f"domain_audited budget exhausted before {raw_url}; stopping run.")
                            stop_due_to_limit = True
                            break
                        # Charge before push_data so exhausted user limits stop without unbilled output.
                        charge_res = await actor_obj.charge(event_name="domain_audited", count=1)
                        charged_count, limit_reached = _parse_charge_result(charge_res)
                        if limit_reached:
                            exhausted_events.add("domain_audited")
                        if charged_count == 0:
                            exhausted_events.add("domain_audited")
                            _warn(f"Charge limit reached before pushing {raw_url} (domain_audited); stopping run.")
                            stop_due_to_limit = True
                            break
                        domain_charged = True

                    await _deliver_result(kv_key, res)

                if stop_due_to_limit:
                    break

                # Phase 2: audit remaining pages of this paid domain concurrently in bounded waves
                while idx < total:
                    if not page_audited_enabled:
                        wave_end = total
                    elif audited_pages_in_domain < 10:
                        free_slots = 10 - audited_pages_in_domain
                        wave_end = min(total, idx + free_slots)
                    else:
                        if "page_audited" in exhausted_events:
                            _warn(f"page_audited budget exhausted before {domain_urls[idx]}; stopping run.")
                            stop_due_to_limit = True
                            break
                        wave_end = min(total, idx + MAX_CONCURRENT_WORKERS)

                    wave_urls = domain_urls[idx:wave_end]
                    idx = wave_end
                    wave_keys = [
                        _safe_kv_key(monitor_key, re.sub(r"^https?://", "", u.strip()))
                        for u in wave_urls
                    ]
                    wave_snaps = await asyncio.gather(*(snapshot_kvs.get_value(k) for k in wave_keys))
                    wave_results = await _audit_batch(list(zip(wave_urls, wave_snaps)))

                    for raw_url, kv_key, res in zip(wave_urls, wave_keys, wave_results):
                        if res.get("status") == "audited":
                            audited_pages_in_domain += 1
                            if audited_pages_in_domain >= 11 and page_audited_enabled:
                                if "page_audited" in exhausted_events:
                                    _warn(f"page_audited budget exhausted before {raw_url}; stopping run.")
                                    stop_due_to_limit = True
                                    break
                                charge_res = await actor_obj.charge(event_name="page_audited", count=1)
                                charged_count, limit_reached = _parse_charge_result(charge_res)
                                if limit_reached:
                                    exhausted_events.add("page_audited")
                                if charged_count == 0:
                                    exhausted_events.add("page_audited")
                                    _warn(f"Charge limit reached before pushing {raw_url} (page_audited); stopping run.")
                                    stop_due_to_limit = True
                                    break
                        await _deliver_result(kv_key, res)

                    if stop_due_to_limit:
                        break

                if stop_due_to_limit:
                    break

    # Persist run-level Key-Value artifacts ONLY from already-billed/pushed items.
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "LLMS_TXT",
        build_kv_llms_txt(pushed_results),
        "text/plain; charset=utf-8",
    )
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "LLMS_FULL_TXT",
        build_kv_llms_full_txt(pushed_results, max_bytes=MAX_LLMS_FULL_BYTES),
        "text/plain; charset=utf-8",
    )
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "AGENCY_GEO_REPORT.md",
        build_agency_geo_report(pushed_results, monitor_key=monitor_key),
        "text/markdown; charset=utf-8",
    )


async def run_apify_actor(
    *,
    actor: Any | None = None,
    audit_fn: Callable[..., dict[str, Any]] | None = None,
    discover_fn: Callable[..., list[str]] | None = None,
) -> None:
    resolved_audit = audit_fn or audit_single_url
    resolved_discover = discover_fn or discover_sitemap_urls

    if actor is None:
        from apify import Actor as _default_actor  # type: ignore[import-not-found]

        async with _default_actor:
            await _run_actor_session(_default_actor, audit_fn=resolved_audit, discover_fn=resolved_discover)
        return

    if hasattr(actor, "__aenter__"):
        async with actor:
            await _run_actor_session(actor, audit_fn=resolved_audit, discover_fn=resolved_discover)
    else:
        await _run_actor_session(actor, audit_fn=resolved_audit, discover_fn=resolved_discover)


def run_local_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local 0-credit CLI for AI-Readiness Drift Monitor")
    parser.add_argument("urls", nargs="*", default=["https://example.com"])
    parser.add_argument("--snapshot-dir", default="", help="Optional local folder for weekly diff snapshots")
    args = parser.parse_args(argv)

    snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else None
    if snap_dir:
        snap_dir.mkdir(parents=True, exist_ok=True)

    prev_map: dict[str, dict[str, Any] | None] = {}
    snap_files: dict[str, Path] = {}
    for u in args.urls:
        domain_guess = re.sub(r"^https?://", "", u.strip()).split("/")[0]
        snap_file = (snap_dir / f"{_safe_kv_key('local', domain_guess)}.json") if snap_dir else None
        if snap_file:
            snap_files[u] = snap_file
            prev_map[u] = json.loads(snap_file.read_text(encoding="utf-8")) if snap_file.is_file() else None
        else:
            prev_map[u] = None

    outputs = audit_urls_concurrent(list(args.urls), previous_snapshots=prev_map)
    for u, res in zip(args.urls, outputs):
        snap_file = snap_files.get(u)
        if snap_file and res.get("status") == "audited":
            snap_file.write_text(
                json.dumps(_snapshot_payload(res), indent=2),
                encoding="utf-8",
            )

    print(json.dumps(outputs, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        import apify  # noqa: F401
        import os

        if os.environ.get("APIFY_IS_AT_HOME") == "1":
            asyncio.run(run_apify_actor())
        else:
            raise SystemExit(run_local_cli())
    except ImportError:
        raise SystemExit(run_local_cli())
