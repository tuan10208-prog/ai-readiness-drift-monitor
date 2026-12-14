#!/usr/bin/env python3
"""Deterministic tests for Multi-Tenant Standby MCP /health, /mcp billing, stateless isolation & .mcpb bundling."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.build_mcpb import FIXED_ZIP_TIME, build_mcpb  # noqa: E402
from src.main import _TenancyProbe, build_standby_http_server, run_apify_actor  # noqa: E402
from src.standby_billing import BILLABLE_EVENTS, BillingError, StandbyBilling, settle_audit_results  # noqa: E402


class _FakeChargingManager:
    def __init__(
        self,
        *,
        is_pay_per_event: bool = True,
        is_multi_tenant: bool | None = True,
        per_event_prices: dict[str, Decimal] | None = None,
        tier_priced_events: set[str] | None = None,
        max_total: Decimal | None = None,
    ) -> None:
        self._is_ppe = is_pay_per_event
        if is_multi_tenant is not None:
            self.is_multi_tenant = is_multi_tenant
        self._prices = per_event_prices if per_event_prices is not None else {"domain_audited": Decimal("0.01")}
        self._tier_priced_events = set(tier_priced_events or set())
        self._max_total = max_total

    def get_pricing_info(self) -> dict[str, object]:
        return {
            "is_pay_per_event": self._is_ppe,
            "per_event_prices": dict(self._prices),
            "max_total_charge_usd": self._max_total,
        }


class _FakeStandbyActor:
    def __init__(
        self,
        *,
        cm: _FakeChargingManager | None = None,
        charge_cap: int | None = None,
        raise_on_charge: bool = False,
        unreadable_charge: bool = False,
        meta_origin: str = "STANDBY",
    ) -> None:
        self._cm = cm
        self.charge_cap = charge_cap
        self.raise_on_charge = raise_on_charge
        self.unreadable_charge = unreadable_charge
        self.configuration = type("_Cfg", (), {"meta_origin": meta_origin, "web_server_port": 0})()
        self.charges: list[tuple[str, int, str | None, str | None]] = []
        self.pushed_items: list[object] = []
        self.kvs_opened: list[str] = []

    def get_charging_manager(self) -> _FakeChargingManager:
        if self._cm is None:
            raise RuntimeError("No charging manager")
        return self._cm

    async def push_data(self, item: object) -> None:
        self.pushed_items.append(item)

    async def open_key_value_store(self, name: str = "default") -> object:
        self.kvs_opened.append(name)
        return {}

    async def charge(
        self,
        event_name: str,
        count: int = 1,
        request_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> object:
        self.charges.append((event_name, count, request_id, idempotency_key))
        if self.raise_on_charge:
            raise RuntimeError("Apify charge failure")
        if self.unreadable_charge:
            return None
        if self.charge_cap is not None and count > self.charge_cap:
            return {"charged_count": self.charge_cap, "event_charge_limit_reached": True}
        return {"charged_count": count, "event_charge_limit_reached": False}


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, object] | str]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json, text/plain"}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            try:
                return resp.status, resp_hdrs, json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                return resp.status, resp_hdrs, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        try:
            return exc.code, resp_hdrs, json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return exc.code, resp_hdrs, raw


class StandbyBillingAndHttpTests(unittest.TestCase):
    def test_standby_billing_v2_supports_flat_and_tier_priced_domain_audited(self) -> None:
        self.assertEqual(BILLABLE_EVENTS, ("domain_audited",))

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            # 1. Flat price ready
            actor_flat = _FakeStandbyActor(cm=_FakeChargingManager(is_multi_tenant=True))
            b_flat = StandbyBilling(
                actor_flat,
                loop,
                required=True,
                configured_events={"domain_audited", "page_audited"},
                event_prices={"domain_audited": Decimal("0.01"), "page_audited": Decimal("0.001")},
                max_total_charge_usd=None,
            )
            self.assertTrue(b_flat.is_ready())

            # 2. Tier-priced (empty per_event_prices, domain_audited in _tier_priced_events + is_multi_tenant=True)
            actor_tier = _FakeStandbyActor(
                cm=_FakeChargingManager(
                    is_multi_tenant=True,
                    per_event_prices={},
                    tier_priced_events={"domain_audited"},
                )
            )
            b_tier = StandbyBilling(
                actor_tier,
                loop,
                required=True,
                configured_events={"domain_audited"},
                event_prices={},
                tier_priced_events={"domain_audited"},
                max_total_charge_usd=None,
            )
            self.assertTrue(b_tier.is_ready())

            # 3. Missing domain_audited (only page_audited present) -> NOT ready
            b_missing = StandbyBilling(
                actor_flat,
                loop,
                required=True,
                configured_events={"page_audited"},
                event_prices={"page_audited": Decimal("0.001")},
                max_total_charge_usd=None,
            )
            self.assertFalse(b_missing.is_ready())

            # 4. Free tier (required=False) -> NOT ready
            b_free = StandbyBilling(
                actor_flat,
                loop,
                required=False,
                configured_events=set(),
                event_prices={},
                max_total_charge_usd=None,
            )
            self.assertFalse(b_free.is_ready())

            # 5. Domain deduplication in settle_audit_results + $0.00 error statuses + fail-closed BillingError
            mixed = [
                {"url": "https://acme.dev/docs", "domain": "acme.dev", "status": "audited", "http_status": 200},
                {"url": "https://www.acme.dev/api", "domain": "www.acme.dev", "status": "audited", "http_status": 200},
                {"url": "https://docs.acme.dev/guide", "domain": "docs.acme.dev", "status": "audited", "http_status": 200},
                {"url": "https://waf.example", "domain": "waf.example", "status": "blocked_by_waf_or_captcha", "http_status": 403},
                {"url": "http://127.0.0.1/admin", "domain": "127.0.0.1", "status": "ssrf_blocked", "http_status": 0},
                {"url": "https://dead.invalid", "domain": "dead.invalid", "status": "dns_error", "http_status": 0},
            ]
            settled, limit_reached = settle_audit_results(mixed, b_tier.session("req-dedup-1"))
            self.assertFalse(limit_reached)
            self.assertEqual(len(actor_tier.charges), 1)
            self.assertEqual(actor_tier.charges[0][:3], ("domain_audited", 1, "req-dedup-1"))
            self.assertTrue(all(settled[i]["charged"] is True for i in range(3)))
            self.assertTrue(all(settled[i]["charged"] is False for i in range(3, 6)))

            # Fail closed on unreadable or raising charge in multi-tenant mode
            actor_err = _FakeStandbyActor(cm=_FakeChargingManager(is_multi_tenant=True), raise_on_charge=True)
            b_err = StandbyBilling(
                actor_err,
                loop,
                required=True,
                configured_events={"domain_audited"},
                event_prices={"domain_audited": Decimal("0.01")},
                max_total_charge_usd=None,
            )
            with self.assertRaises(BillingError):
                settle_audit_results([mixed[0]], b_err.session("req-fail"))

            actor_unreadable = _FakeStandbyActor(cm=_FakeChargingManager(is_multi_tenant=True), unreadable_charge=True)
            b_unreadable = StandbyBilling(
                actor_unreadable,
                loop,
                required=True,
                configured_events={"domain_audited"},
                event_prices={"domain_audited": Decimal("0.01")},
                max_total_charge_usd=None,
            )
            with self.assertRaises(BillingError):
                settle_audit_results([mixed[0]], b_unreadable.session("req-unreadable"))
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_standby_http_server_health_tenancy_probe_concurrency_and_domain_dedup(self) -> None:
        fetch_lock = threading.Lock()
        fetched_urls: list[str] = []
        active_slow = 0
        slow_gate = threading.Event()
        slow_entered = threading.Barrier(5, timeout=5.0)

        def fake_fetch(url: str, timeout: float = 10.0, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
            nonlocal active_slow
            with fetch_lock:
                fetched_urls.append(url)
            if "slow.example" in url and not url.endswith(("/robots.txt", "/llms.txt", "/.well-known/llms.txt")) and not (headers and "text/markdown" in headers.get("Accept", "")):
                with fetch_lock:
                    active_slow += 1
                slow_entered.wait(timeout=3.0)
                slow_gate.wait(timeout=5.0)
                return 200, {"content-type": "text/html"}, "<html><title>Slow</title><body><p>OK</p></body></html>"
            if "waf.example" in url and not url.endswith("/robots.txt"):
                return 403, {"server": "cloudflare", "cf-mitigated": "challenge"}, "<html>Just a moment...</html>"
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return (
                200,
                {"content-type": "text/html"},
                "<html><head><title>Standby OK</title><meta name='description' content='Test'/></head>"
                "<body><h1>Main</h1><p>" + ("Clean technical docs prose. " * 10) + "</p></body></html>",
            )

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            # Tier-priced multi-tenant actor -> _TenancyProbe initializes to MULTI_TENANT at t=0 without external network!
            actor = _FakeStandbyActor(
                cm=_FakeChargingManager(
                    is_multi_tenant=True,
                    per_event_prices={},
                    tier_priced_events={"domain_audited"},
                )
            )
            srv = build_standby_http_server(actor, host="127.0.0.1", port=0, fetcher=fake_fetch, loop=loop)
            port = srv.server_address[1]
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1. Apify readiness probe
                code_probe, _, body_probe = _http_json(
                    f"{base}/",
                    headers={"x-apify-container-server-readiness-probe": "1"},
                )
                self.assertEqual(code_probe, 200)
                self.assertEqual(body_probe, "ok")

                # 2. GET /health immediately returns MULTI_TENANT & billing_ready=True at t=0
                code_h, _, body_h = _http_json(f"{base}/health")
                self.assertEqual(code_h, 200)
                assert isinstance(body_h, dict)
                self.assertEqual(body_h["status"], "ok")
                self.assertEqual(body_h["mcp_path"], "/mcp")
                self.assertIs(body_h["billing_ready"], True)
                self.assertEqual(body_h["tenancy"], "MULTI_TENANT")

                # 3. initialize negotiates 2025-03-26 cleanly
                code_init, _, body_init = _http_json(
                    f"{base}/mcp",
                    method="POST",
                    payload={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
                    },
                )
                self.assertEqual(code_init, 200)
                assert isinstance(body_init, dict)
                self.assertEqual(body_init["result"]["protocolVersion"], "2025-03-26")
                self.assertEqual(body_init["result"]["serverInfo"]["version"], "1.3.0")

                # 4. Missing X-Actor-Request-ID fails closed without fetching or charging
                before_fetches = len(fetched_urls)
                code_no_id, _, body_no_id = _http_json(
                    f"{base}/mcp",
                    method="POST",
                    payload={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "audit_ai_readiness", "arguments": {"url": "https://acme.dev"}},
                    },
                )
                self.assertEqual(code_no_id, 200)
                assert isinstance(body_no_id, dict)
                self.assertTrue(body_no_id["result"]["isError"])
                self.assertEqual(len(fetched_urls), before_fetches)
                self.assertEqual(actor.charges, [])

                # 5. 3 URLs on same registrable domain -> billed ONCE ($0.01) & returns results + items_count
                code_3, _, body_3 = _http_json(
                    f"{base}/mcp",
                    method="POST",
                    headers={"X-Actor-Request-ID": "tenant-a-1"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "audit_ai_readiness",
                            "arguments": {
                                "urls": [
                                    "https://acme.dev",
                                    "https://www.acme.dev/pricing",
                                    "https://docs.acme.dev/api",
                                ],
                                "generate_llms_txt": False,
                                "include_clean_markdown": False,
                            },
                        },
                    },
                )
                self.assertEqual(code_3, 200)
                assert isinstance(body_3, dict)
                self.assertFalse(body_3["result"]["isError"])
                inner_3 = json.loads(body_3["result"]["content"][0]["text"])
                self.assertEqual(inner_3["items_count"], 3)
                self.assertEqual(len(inner_3["results"]), 3)
                self.assertEqual(inner_3["summary"]["unique_billed_domains"], 1)
                self.assertEqual(len(actor.charges), 1)
                self.assertEqual(actor.charges[0][:3], ("domain_audited", 1, "tenant-a-1"))

                # 6. Ephemeral HostBootstrapCache: second call to acme.dev re-fetches robots.txt (no cross-tenant cache)
                robots_before = sum(1 for u in fetched_urls if u == "https://acme.dev/robots.txt")
                code_single, _, body_single = _http_json(
                    f"{base}/mcp",
                    method="POST",
                    headers={"X-Actor-Request-ID": "tenant-b-1"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "audit_ai_readiness",
                            "arguments": {"url": "https://acme.dev/other", "generate_llms_txt": False},
                        },
                    },
                )
                self.assertEqual(code_single, 200)
                robots_after = sum(1 for u in fetched_urls if u == "https://acme.dev/robots.txt")
                self.assertEqual(robots_after, robots_before + 1)
                assert isinstance(body_single, dict)
                inner_single = json.loads(body_single["result"]["content"][0]["text"])
                self.assertEqual(inner_single["status"], "audited")
                self.assertIn("raw_html_metadata", inner_single)
                self.assertIn("ai_bots_allowed", inner_single)
                self.assertEqual(inner_single["items_count"], 1)
                self.assertEqual(len(actor.charges), 2)

                # 7. WAF + SSRF URLs incur $0.00 (zero Actor.charge calls)
                charges_before_free = len(actor.charges)
                code_waf, _, body_waf = _http_json(
                    f"{base}/mcp",
                    method="POST",
                    headers={"X-Actor-Request-ID": "tenant-c-1"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "audit_ai_readiness",
                            "arguments": {"urls": ["https://waf.example", "http://127.0.0.1/secret", "http://[::1"]},
                        },
                    },
                )
                self.assertEqual(code_waf, 200)
                assert isinstance(body_waf, dict)
                inner_waf = json.loads(body_waf["result"]["content"][0]["text"])
                self.assertEqual(
                    [r["status"] for r in inner_waf["results"]],
                    ["blocked_by_waf_or_captcha", "ssrf_blocked", "ssrf_blocked"],
                )
                self.assertEqual(len(actor.charges), charges_before_free)

                # 7b. 4 items in urls (even with duplicates) violates maxItems: 3 (-32602)
                code_4urls, _, body_4urls = _http_json(
                    f"{base}/mcp",
                    method="POST",
                    headers={"X-Actor-Request-ID": "tenant-c-2"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 50,
                        "method": "tools/call",
                        "params": {
                            "name": "audit_ai_readiness",
                            "arguments": {
                                "urls": [
                                    "https://acme.dev",
                                    "https://acme.dev",
                                    "https://docs.acme.dev",
                                    "https://pricing.acme.dev",
                                ]
                            },
                        },
                    },
                )
                self.assertEqual(code_4urls, 200)
                assert isinstance(body_4urls, dict)
                self.assertEqual(body_4urls["error"]["code"], -32602)
                self.assertEqual(len(actor.charges), charges_before_free)

                # 8. Concurrency limit > 4 returns HTTP 503 + Retry-After: 2
                def _call_slow(idx: int) -> tuple[int, dict[str, str], object]:
                    return _http_json(
                        f"{base}/mcp",
                        method="POST",
                        headers={"X-Actor-Request-ID": f"slow-{idx}"},
                        payload={
                            "jsonrpc": "2.0",
                            "id": 100 + idx,
                            "method": "tools/call",
                            "params": {"name": "audit_ai_readiness", "arguments": {"url": f"https://slow.example/{idx}"}},
                        },
                    )

                with ThreadPoolExecutor(max_workers=5) as pool:
                    futs = [pool.submit(_call_slow, i) for i in range(4)]
                    # Wait until all 4 slow workers have entered the target fetch
                    deadline = time.monotonic() + 3.0
                    while active_slow < 4 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertEqual(active_slow, 4)

                    # 5th concurrent tools/call must be rejected immediately with 503 + Retry-After: 2
                    code_503, hdrs_503, body_503 = _http_json(
                        f"{base}/mcp",
                        method="POST",
                        headers={"X-Actor-Request-ID": "slow-overflow"},
                        payload={
                            "jsonrpc": "2.0",
                            "id": 199,
                            "method": "tools/call",
                            "params": {"name": "audit_ai_readiness", "arguments": {"url": "https://acme.dev/overflow"}},
                        },
                    )
                    self.assertEqual(code_503, 503)
                    self.assertEqual(hdrs_503.get("retry-after"), "2")
                    assert isinstance(body_503, dict)
                    self.assertEqual(body_503["error"]["code"], -32000)

                    # Unblock barrier + gate for the 4 active requests
                    try:
                        slow_entered.wait(timeout=0.5)
                    except threading.BrokenBarrierError:
                        pass
                    slow_gate.set()
                    for fut in futs:
                        st, _, _ = fut.result(timeout=5.0)
                        self.assertEqual(st, 200)

                # Zero Dataset push_data or KVS touches on /mcp
                self.assertEqual(actor.pushed_items, [])
                self.assertEqual(actor.kvs_opened, [])
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2.0)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_at_home_standby_billing_misconfigured_fails_closed(self) -> None:
        called = False

        def guard_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            nonlocal called
            called = True
            return 200, {"content-type": "text/html"}, "<html></html>"

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            free_actor = _FakeStandbyActor(cm=_FakeChargingManager(is_pay_per_event=False, is_multi_tenant=True))
            srv = build_standby_http_server(
                free_actor,
                host="127.0.0.1",
                port=0,
                fetcher=guard_fetch,
                loop=loop,
                tenancy_probe=_TenancyProbe(initial_value="MULTI_TENANT"),
            )
            port = srv.server_address[1]
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                with patch.dict(os.environ, {"APIFY_IS_AT_HOME": "1", "APIFY_META_ORIGIN": "STANDBY"}):
                    code, _, body = _http_json(
                        f"http://127.0.0.1:{port}/mcp",
                        method="POST",
                        headers={"X-Actor-Request-ID": "req-free-fail"},
                        payload={
                            "jsonrpc": "2.0",
                            "id": 77,
                            "method": "tools/call",
                            "params": {"name": "audit_ai_readiness", "arguments": {"url": "https://acme.dev"}},
                        },
                    )
                self.assertEqual(code, 200)
                assert isinstance(body, dict)
                self.assertTrue(body["result"]["isError"])
                inner = json.loads(body["result"]["content"][0]["text"])
                self.assertEqual(inner["error"], "billing_misconfigured")
                self.assertFalse(called)
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2.0)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_single_tenant_budget_exhaustion_redacts_unbilled_second_domain(self) -> None:
        def ok_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return 200, {"content-type": "text/html"}, "<html><title>Page</title><body><h1>Body</h1></body></html>"

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            actor = _FakeStandbyActor(
                cm=_FakeChargingManager(is_pay_per_event=True, is_multi_tenant=False, max_total=Decimal("0.01")),
                charge_cap=1,
                meta_origin="STANDBY",
            )
            srv = build_standby_http_server(
                actor,
                host="127.0.0.1",
                port=0,
                fetcher=ok_fetch,
                loop=loop,
                tenancy_probe=_TenancyProbe(initial_value="SINGLE_TENANT"),
            )
            port = srv.server_address[1]
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                code, _, body = _http_json(
                    f"http://127.0.0.1:{port}/mcp",
                    method="POST",
                    headers={"X-Actor-Request-ID": "st-1"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {
                            "name": "audit_ai_readiness",
                            "arguments": {"urls": ["https://alpha.dev", "https://beta.dev"]},
                        },
                    },
                )
                self.assertEqual(code, 200)
                assert isinstance(body, dict)
                inner = json.loads(body["result"]["content"][0]["text"])
                self.assertTrue(inner["charge_limit_reached"])
                self.assertEqual(inner["results"][0]["status"], "audited")
                self.assertTrue(inner["results"][0]["charged"])
                self.assertEqual(inner["results"][1]["status"], "charge_limit_reached")
                self.assertFalse(inner["results"][1]["charged"])
                self.assertNotIn("clean_markdown", inner["results"][1])
                self.assertNotIn("ai_bots_allowed", inner["results"][1])
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2.0)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_mcpb_deterministic_allowlist_excludes_specs_venv_and_server_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shutil.copytree(
                ROOT,
                proj,
                ignore=shutil.ignore_patterns(".venv", ".git", "dist", "__pycache__", ".pytest_cache", "storage"),
            )
            # Inject decoy noise files that MUST NOT enter .mcpb or change its SHA-256
            (proj / "WAR_ROOM_SPEC_decoy.md").write_text("# secret spec\n", encoding="utf-8")
            (proj / ".venv" / "Lib").mkdir(parents=True)
            (proj / ".venv" / "Lib" / "noise.py").write_text("x = 1\n", encoding="utf-8")
            (proj / "server.json").write_text('{"modified": true}\n', encoding="utf-8")

            out1 = Path(tmp) / "out1.mcpb"
            out2 = Path(tmp) / "out2.mcpb"
            res1 = build_mcpb(project_root=proj, output_path=out1)
            time.sleep(0.05)
            (proj / "WAR_ROOM_SPEC_decoy.md").write_text("# changed spec\n", encoding="utf-8")
            res2 = build_mcpb(project_root=proj, output_path=out2)

            self.assertEqual(res1["sha256"], res2["sha256"])
            self.assertEqual(out1.read_bytes(), out2.read_bytes())

            with zipfile.ZipFile(out1, "r") as zf:
                names = zf.namelist()
                self.assertIn("manifest.json", names)
                self.assertIn("assets/icon.png", names)
                self.assertIn("src/standby_billing.py", names)
                self.assertNotIn("server.json", names)
                self.assertFalse(any("WAR_ROOM_SPEC" in n for n in names))
                self.assertFalse(any(".venv" in n for n in names))
                for info in zf.infolist():
                    self.assertEqual(info.date_time, FIXED_ZIP_TIME)
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(manifest["manifest_version"], "0.4")
                self.assertEqual(manifest["version"], "1.3.0")
                self.assertEqual(manifest["server"]["type"], "uv")
                self.assertEqual(manifest["tools"][0]["name"], "audit_ai_readiness")

        # Verify .gitignore covers build/dist/.mcpb/egg-info
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for pat in ("dist/", "*.mcpb", "build/", "*.egg-info/"):
            self.assertIn(pat, gitignore)

        # Verify server.json fileSha256 matches real repo build_mcpb()
        real_built = build_mcpb(project_root=ROOT)
        server_json = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server_json["packages"][0]["fileSha256"], real_built["sha256"])


if __name__ == "__main__":
    unittest.main()
