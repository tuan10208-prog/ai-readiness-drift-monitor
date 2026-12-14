#!/usr/bin/env python3
"""Apify Pay-Per-Event Actor, Multi-Tenant Standby HTTP MCP server & Local CLI Entrypoint (v1.3.0)."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
from typing import Any
import urllib.parse
import urllib.request

from .engine import (
    _SSL_CTX,
    HostBootstrapCache,
    HostConcurrencyLimiter,
    HttpFetcher,
    MAX_CONCURRENT_WORKERS,
    MAX_HOST_CONCURRENCY,
    MAX_LLMS_FULL_BYTES,
    _normalize_url,
    audit_single_url,
    audit_urls_concurrent,
    build_agency_geo_report,
    build_kv_llms_full_txt,
    build_kv_llms_txt,
    default_http_fetcher,
    discover_sitemap_urls,
    extract_registrable_domain,
)
from .mcp_server import TOOL_NAME, _text_result as _mcp_text_result, handle_mcp_request
from .standby_billing import StandbyBilling

MAX_HTTP_BODY_BYTES = 1 * 1024 * 1024
STANDBY_MAX_CONCURRENCY = 4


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


def _extract_standby_pricing_state(
    actor: Any,
) -> tuple[bool | None, set[str], dict[str, Decimal], set[str], Decimal | None, bool | None]:
    """Inspect active pricing, tier-priced events, max charge, and multi-tenant flag via ChargingManager."""
    env_max: Decimal | None = None
    raw_env_max = (os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD") or "").strip()
    if raw_env_max:
        try:
            parsed_env = Decimal(raw_env_max)
            if parsed_env.is_finite():
                env_max = parsed_env
        except InvalidOperation:
            env_max = None

    get_cm = getattr(actor, "get_charging_manager", None)
    if not callable(get_cm):
        return None, set(), {}, set(), env_max, None
    try:
        cm = get_cm()
    except Exception:
        return None, set(), {}, set(), env_max, None

    raw_mt = getattr(cm, "is_multi_tenant", None)
    cm_is_multi_tenant = raw_mt if isinstance(raw_mt, bool) else None

    tier_priced_events: set[str] = set()
    raw_tier = getattr(cm, "_tier_priced_events", None)
    if raw_tier is not None and not isinstance(raw_tier, (str, bytes)):
        try:
            for ev in raw_tier:
                if isinstance(ev, str) and ev.strip():
                    tier_priced_events.add(ev.strip())
        except TypeError:
            pass

    try:
        get_info = getattr(cm, "get_pricing_info", None)
        if not callable(get_info):
            return None, set(tier_priced_events), {}, tier_priced_events, env_max, cm_is_multi_tenant
        pricing_info = get_info()
    except Exception:
        return None, set(tier_priced_events), {}, tier_priced_events, env_max, cm_is_multi_tenant

    if pricing_info is None:
        return None, set(tier_priced_events), {}, tier_priced_events, env_max, cm_is_multi_tenant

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
        raw_max = pricing_info.get("max_total_charge_usd")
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
        raw_max = getattr(pricing_info, "max_total_charge_usd", None)

    max_usd = env_max
    if isinstance(raw_max, Decimal) and raw_max.is_finite():
        max_usd = raw_max if max_usd is None else min(max_usd, raw_max)
    elif isinstance(raw_max, (int, float)) and not isinstance(raw_max, bool):
        d_raw = Decimal(str(raw_max))
        if d_raw.is_finite():
            max_usd = d_raw if max_usd is None else min(max_usd, d_raw)

    configured_events: set[str] = set(tier_priced_events)
    event_prices: dict[str, Decimal] = {}
    if isinstance(events_map, Mapping):
        for name, val in events_map.items():
            if isinstance(name, str) and val is not None:
                configured_events.add(name)
                if isinstance(val, Decimal) and val.is_finite():
                    event_prices[name] = val
                elif isinstance(val, (int, float)) and not isinstance(val, bool):
                    d_val = Decimal(str(val))
                    if d_val.is_finite():
                        event_prices[name] = d_val
                elif isinstance(val, Mapping):
                    if val.get("eventPriceUsd") is not None:
                        raw_ev_price = val["eventPriceUsd"]
                        if not isinstance(raw_ev_price, bool):
                            try:
                                d_val = Decimal(str(raw_ev_price))
                                if d_val.is_finite():
                                    event_prices[name] = d_val
                            except InvalidOperation:
                                pass
                    elif val.get("eventTieredPricingUsd") is not None or val.get("event_tiered_pricing_usd") is not None:
                        tier_priced_events.add(name)

    return is_ppe, configured_events, event_prices, tier_priced_events, max_usd, cm_is_multi_tenant


def _extract_pricing_state(actor: Any) -> tuple[bool | None, set[str]]:
    """Inspect active pricing via Actor.get_charging_manager().get_pricing_info()."""
    is_ppe, configured_events, _prices, _tier_priced, _max_usd, _is_mt = _extract_standby_pricing_state(actor)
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


def _is_at_home() -> bool:
    return (os.environ.get("APIFY_IS_AT_HOME") or "").strip().lower() in ("1", "true", "yes")


def _is_standby_handler_context(actor_obj: Any) -> bool:
    env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
    if env_origin:
        return env_origin == "STANDBY"
    cfg = getattr(actor_obj, "configuration", None)
    meta_origin = str(getattr(cfg, "meta_origin", "") or "").strip().upper()
    return meta_origin in ("STANDBY", "")


def _is_standby_mode(actor_obj: Any) -> bool:
    env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
    if env_origin == "STANDBY":
        return True
    cfg = getattr(actor_obj, "configuration", None)
    meta_origin = str(getattr(cfg, "meta_origin", "") or "").strip().upper()
    return meta_origin == "STANDBY"


def _standby_port(actor_obj: Any) -> int:
    raw_port = (os.environ.get("ACTOR_WEB_SERVER_PORT") or "").strip()
    if raw_port.isdigit():
        return int(raw_port)
    cfg = getattr(actor_obj, "configuration", None)
    cfg_port = getattr(cfg, "web_server_port", None)
    if isinstance(cfg_port, int) and cfg_port > 0:
        return cfg_port
    return 4321


def _normalize_tenancy(deployment: Any) -> str:
    txt = str(deployment or "").strip().upper()
    for label in ("MULTI_TENANT", "SINGLE_TENANT"):
        if txt.startswith(label):
            return label
    return "UNKNOWN"


def _fetch_run_tenancy() -> str:
    run_id = (os.environ.get("ACTOR_RUN_ID") or "").strip()
    token = (os.environ.get("APIFY_TOKEN") or "").strip()
    if not run_id or not token:
        return "UNKNOWN"
    base = (os.environ.get("APIFY_API_PUBLIC_BASE_URL") or "https://api.apify.com").strip().rstrip("/")
    req = urllib.request.Request(
        f"{base}/v2/actor-runs/{urllib.parse.quote(run_id, safe='')}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0, context=_SSL_CTX) as resp:  # noqa: S310
            doc = json.loads(resp.read().decode("utf-8", errors="replace"))
        standby = ((doc or {}).get("data") or {}).get("standby")
        return _normalize_tenancy(standby.get("deployment") if isinstance(standby, Mapping) else "")
    except Exception:  # noqa: BLE001
        return "UNKNOWN"


class _TenancyProbe:
    """Resolve run tenancy OFF the request path so /health stays O(1)."""

    def __init__(
        self,
        fetcher: Callable[[], str] | None = None,
        *,
        retry_secs: float = 20.0,
        initial_value: str = "UNKNOWN",
    ) -> None:
        self._fetcher = fetcher or _fetch_run_tenancy
        self._retry_secs = retry_secs
        norm_init = _normalize_tenancy(initial_value)
        self._value = norm_init if norm_init != "UNKNOWN" else "UNKNOWN"
        self._last_attempt = float("-inf")
        self._inflight = False
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        try:
            value = _normalize_tenancy(self._fetcher())
        except Exception:  # noqa: BLE001
            value = "UNKNOWN"
        with self._lock:
            if value != "UNKNOWN":
                self._value = value
            self._inflight = False

    def get(self) -> str:
        with self._lock:
            if self._value != "UNKNOWN":
                return self._value
            now = time.monotonic()
            if self._inflight or now - self._last_attempt < self._retry_secs:
                return self._value
            self._inflight = True
            self._last_attempt = now
        threading.Thread(target=self._refresh, name="tenancy-probe", daemon=True).start()
        return "UNKNOWN"


def build_standby_http_server(
    actor_obj: Any,
    *,
    host: str = "0.0.0.0",
    port: int = 4321,
    fetcher: HttpFetcher = default_http_fetcher,
    loop: asyncio.AbstractEventLoop | None = None,
    tenancy_probe: _TenancyProbe | None = None,
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer serving readiness probes and stateless /mcp Streamable HTTP."""
    (
        is_ppe,
        configured_events,
        event_prices,
        tier_priced_events,
        max_total_charge_usd,
        cm_is_multi_tenant,
    ) = _extract_standby_pricing_state(actor_obj)

    if tenancy_probe is not None:
        probe = tenancy_probe
    elif cm_is_multi_tenant is True:
        probe = _TenancyProbe(initial_value="MULTI_TENANT")
    else:
        probe = _TenancyProbe()

    billing = StandbyBilling(
        actor_obj,
        loop,
        required=hasattr(actor_obj, "charge") and is_ppe is True,
        configured_events=configured_events,
        event_prices=event_prices,
        tier_priced_events=tier_priced_events,
        max_total_charge_usd=max_total_charge_usd,
        tenancy_getter=probe.get,
    )
    tools_semaphore = threading.BoundedSemaphore(STANDBY_MAX_CONCURRENCY)

    class _StandbyMCPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def handle_one_request(self) -> None:
            try:
                super().handle_one_request()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, OSError):
                self.close_connection = True

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            data: bytes,
            *,
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                if data:
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            try:
                path = urllib.parse.urlparse(self.path).path
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Bad Request"}')
                return
            if "x-apify-container-server-readiness-probe" in {k.lower(): v for k, v in self.headers.items()}:
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok")
                return
            if path in ("/", "/health", "/healthz"):
                health = {
                    "status": "ok",
                    "mcp_path": "/mcp",
                    "billing_ready": bool(billing.is_ready()),
                    "billing_required": bool(billing.required),
                    "required": bool(billing.required),
                    "tenancy": probe.get(),
                }
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(health).encode("utf-8"))
                return
            if path == "/mcp":
                self._send_bytes(405, "application/json; charset=utf-8", b'{"error":"Method Not Allowed: POST /mcp"}')
                return
            self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_bytes(204, "text/plain; charset=utf-8", b"")

        def do_POST(self) -> None:  # noqa: N802
            try:
                path = urllib.parse.urlparse(self.path).path
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Bad Request"}')
                return
            if path not in ("/mcp", "/"):
                self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')
                return

            try:
                content_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Invalid Content-Length"}')
                return
            if content_len < 0 or content_len > MAX_HTTP_BODY_BYTES:
                self._send_bytes(413, "application/json; charset=utf-8", b'{"error":"Payload Too Large"}')
                return

            raw = self.rfile.read(content_len) if content_len > 0 else b""
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                err = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                self._send_bytes(200, "application/json; charset=utf-8", err.encode("utf-8"))
                return

            if isinstance(req_obj, list):
                err = json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: batches unsupported"}}
                )
                self._send_bytes(200, "application/json; charset=utf-8", err.encode("utf-8"))
                return

            is_tools_call = isinstance(req_obj, dict) and req_obj.get("method") == "tools/call"
            if not is_tools_call:
                resp_obj = handle_mcp_request(req_obj, fetcher=fetcher, billing=None)
                if resp_obj is None:
                    self._send_bytes(202, "application/json; charset=utf-8", b"")
                    return
                self._send_bytes(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"),
                )
                return

            if not tools_semaphore.acquire(blocking=False):
                busy_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_obj.get("id"),
                        "error": {
                            "code": -32000,
                            "message": f"Server busy: concurrency limit ({STANDBY_MAX_CONCURRENCY}) reached",
                        },
                    }
                ).encode("utf-8")
                self._send_bytes(
                    503,
                    "application/json; charset=utf-8",
                    busy_body,
                    extra_headers={"Retry-After": "2"},
                )
                return

            try:
                session = None
                if "id" in req_obj:
                    params = req_obj.get("params")
                    tname = str(params.get("name") or "") if isinstance(params, dict) else ""
                    if tname == TOOL_NAME:
                        if _is_at_home() and _is_standby_handler_context(actor_obj) and (
                            is_ppe is not True or not billing.is_ready()
                        ):
                            misconfigured = {
                                "error": "billing_misconfigured",
                                "message": "Pay-per-event billing is not properly configured for this Standby run; no data was fetched or delivered.",
                            }
                            body = json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_obj.get("id"),
                                    "result": _mcp_text_result(misconfigured, is_error=True),
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            self._send_bytes(200, "application/json; charset=utf-8", body)
                            return

                        if billing.required or billing.is_multi_tenant:
                            actor_request_id = (self.headers.get("X-Actor-Request-ID") or "").strip()
                            if not actor_request_id:
                                refusal = {
                                    "error": "missing_request_id",
                                    "message": "This pay-per-event tool requires the X-Actor-Request-ID header; no data was fetched or charged.",
                                }
                                body = json.dumps(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": req_obj.get("id"),
                                        "result": _mcp_text_result(refusal, is_error=True),
                                    },
                                    ensure_ascii=False,
                                ).encode("utf-8")
                                self._send_bytes(200, "application/json; charset=utf-8", body)
                                return
                            session = billing.session(actor_request_id)

                resp_obj = handle_mcp_request(req_obj, fetcher=fetcher, billing=session)
                if resp_obj is None:
                    self._send_bytes(202, "application/json; charset=utf-8", b"")
                    return
                self._send_bytes(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"),
                )
            finally:
                tools_semaphore.release()

    server = ThreadingHTTPServer((host, port), _StandbyMCPHandler)
    server.daemon_threads = True
    return server


async def _run_standby_session(
    actor_obj: Any,
    *,
    fetcher: HttpFetcher = default_http_fetcher,
) -> None:
    port = _standby_port(actor_obj)
    loop = asyncio.get_running_loop()
    server = build_standby_http_server(
        actor_obj,
        host="0.0.0.0",
        port=port,
        fetcher=fetcher,
        loop=loop,
    )
    log = getattr(actor_obj, "log", None)
    if log and hasattr(log, "info"):
        log.info(f"Starting Standby MCP Streamable HTTP server on 0.0.0.0:{port} (/mcp)")

    stop_event = asyncio.Event()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        await stop_event.wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


async def _run_actor_session(
    actor_obj: Any,
    *,
    audit_fn: Callable[..., dict[str, Any]],
    discover_fn: Callable[..., list[str]],
    fetcher: HttpFetcher = default_http_fetcher,
) -> None:
    if _is_standby_mode(actor_obj):
        await _run_standby_session(actor_obj, fetcher=fetcher)
        return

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
    fetcher: HttpFetcher | None = None,
) -> None:
    resolved_audit = audit_fn or audit_single_url
    resolved_discover = discover_fn or discover_sitemap_urls
    resolved_fetcher = fetcher or default_http_fetcher

    if actor is None:
        from apify import Actor as _default_actor  # type: ignore[import-not-found]

        async with _default_actor:
            await _run_actor_session(
                _default_actor,
                audit_fn=resolved_audit,
                discover_fn=resolved_discover,
                fetcher=resolved_fetcher,
            )
        return

    if hasattr(actor, "__aenter__"):
        async with actor:
            await _run_actor_session(
                actor,
                audit_fn=resolved_audit,
                discover_fn=resolved_discover,
                fetcher=resolved_fetcher,
            )
    else:
        await _run_actor_session(
            actor,
            audit_fn=resolved_audit,
            discover_fn=resolved_discover,
            fetcher=resolved_fetcher,
        )


def run_local_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local 0-credit CLI for AI-Readiness Drift Monitor")
    parser.add_argument("urls", nargs="*", default=["https://example.com"])
    parser.add_argument("--snapshot-dir", default="", help="Optional local folder for weekly diff snapshots")
    parser.add_argument("--standby", action="store_true", help="Run local Standby HTTP MCP server")
    parser.add_argument("--port", type=int, default=4321)
    args = parser.parse_args(argv)

    if args.standby:
        class _LocalActor:
            pass

        srv = build_standby_http_server(_LocalActor(), host="127.0.0.1", port=args.port)
        print(f"Standby MCP listening on http://127.0.0.1:{args.port}/mcp", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
            srv.server_close()
        return 0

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

        run_as_actor = len(sys.argv) <= 1 and (
            os.environ.get("APIFY_IS_AT_HOME") == "1"
            or (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper() == "STANDBY"
            or bool(os.environ.get("APIFY_LOCAL_STORAGE_DIR"))
            or bool(os.environ.get("ACTOR_TEST_PAY_PER_EVENT"))
        )
        if run_as_actor:
            asyncio.run(run_apify_actor())
        else:
            raise SystemExit(run_local_cli())
    except ImportError:
        raise SystemExit(run_local_cli())
