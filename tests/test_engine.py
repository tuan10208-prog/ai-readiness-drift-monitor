#!/usr/bin/env python3
"""Deterministic local unit tests ($0 cloud credits) for AI-Readiness Drift Monitor v1.3.0 & MCP Server."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.engine import (  # noqa: E402
    AI_BOTS,
    MAX_CLEAN_MARKDOWN_CHARS,
    MAX_LLMS_FULL_BYTES,
    HostBootstrapCache,
    PinnedHTTPSConnection,
    audit_single_url,
    audit_urls_concurrent,
    build_agency_geo_report,
    build_kv_llms_full_txt,
    build_kv_llms_txt,
    compute_snapshot_diff,
    default_http_fetcher,
    discover_sitemap_urls,
    is_safe_public_url,
    resolve_safe_public_url,
)
from src.mcp_server import handle_mcp_request  # noqa: E402


class AiReadinessMonitorTests(unittest.TestCase):
    def test_audit_drift_detection_and_llms_txt_generation(self) -> None:
        routes = {
            "https://acme.dev/robots.txt": (
                200,
                {"content-type": "text/plain"},
                "User-agent: GPTBot\nAllow: /\nUser-agent: Google-Extended\nDisallow: /\n",
            ),
            "https://acme.dev": (
                200,
                {"content-type": "text/html"},
                "<html><head><title>Acme Docs</title>"
                "<meta name='description' content='Developer API documentation for Acme.'/>"
                "<script type='application/ld+json'>{\"@type\":\"TechArticle\"}</script></head>"
                "<body><h1>Quickstart</h1><p>" + ("Clean indexable technical documentation prose. " * 8) + "</p>"
                "<a href='/api'>API Reference</a></body></html>",
            ),
            "https://acme.dev/llms.txt": (
                200,
                {"content-type": "text/plain"},
                "# Acme Docs\n\n> Official docs\n\n- [API](https://acme.dev/api)\n",
            ),
        }

        def fake_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            return routes.get(url, (404, {}, "Not Found"))

        run1 = audit_single_url("https://acme.dev", fetcher=fake_fetch)
        self.assertEqual(run1["status"], "audited")
        self.assertEqual(len(AI_BOTS), 20)
        self.assertEqual(len(run1["ai_bots_allowed"]), 20)
        self.assertTrue(run1["ai_bots_allowed"]["GPTBot"])
        self.assertFalse(run1["ai_bots_allowed"]["Google-Extended"])
        self.assertTrue(run1["llms_txt"]["valid_spec"])
        self.assertIn("TechArticle", run1["raw_html_metadata"]["json_ld_types"])
        self.assertIn("# Acme Docs", run1["generated_llms_txt"])
        self.assertFalse(run1["drift"]["drift_detected"])

        # Simulate week-2 regression: dev accidentally blocks GPTBot and deletes llms.txt
        routes["https://acme.dev/robots.txt"] = (
            200,
            {"content-type": "text/plain"},
            "User-agent: GPTBot\nDisallow: /\nUser-agent: Google-Extended\nDisallow: /\n",
        )
        routes["https://acme.dev/llms.txt"] = (404, {}, "Not Found")

        prev_snap = {
            "checked_at": run1["checked_at"],
            "http_status": run1["http_status"],
            "ai_bots_allowed": run1["ai_bots_allowed"],
            "llms_txt_present": True,
            "noai_directive_active": False,
        }
        run2 = audit_single_url("https://acme.dev", fetcher=fake_fetch, previous_snapshot=prev_snap)
        self.assertTrue(run2["drift"]["drift_detected"])
        self.assertEqual(len(run2["drift"]["changes"]), 2)

    def test_2026_ai_bots_and_backward_compatible_v11_snapshot(self) -> None:
        robots = (
            "User-agent: Claude-SearchBot\nAllow: /\n"
            "User-agent: Meta-ExternalAgent\nDisallow: /\n"
            "User-agent: Amazonbot\nDisallow: /\n"
            "User-agent: Bytespider\nDisallow: /\n"
            "User-agent: GPTBot\nAllow: /\n"
        )

        def fake_fetch(url: str, timeout: float = 10.0, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, robots
            if url.endswith("/.well-known/llms.txt"):
                return 200, {"content-type": "text/plain"}, "# WellKnown\n\n> Desc\n\n- [Docs](https://ai2026.dev/docs)\n"
            if url.endswith("/llms.txt"):
                return 404, {}, ""
            if headers and "text/markdown" in headers.get("Accept", ""):
                return 200, {"content-type": "text/markdown; charset=utf-8", "x-markdown-tokens": "312", "vary": "Accept"}, "# Docs\n"
            return 200, {"content-type": "text/html"}, "<html><head><title>AI 2026</title></head><body><h1>Hello</h1></body></html>"

        res = audit_single_url("https://ai2026.dev", fetcher=fake_fetch)
        self.assertTrue(res["ai_bots_allowed"]["Claude-SearchBot"])
        self.assertFalse(res["ai_bots_allowed"]["Meta-ExternalAgent"])
        self.assertFalse(res["ai_bots_allowed"]["Amazonbot"])
        self.assertFalse(res["ai_bots_allowed"]["Bytespider"])
        self.assertEqual(res["llms_txt"]["location"], "/.well-known/llms.txt")
        self.assertTrue(res["llms_txt"]["valid_spec"])
        self.assertTrue(res["accept_markdown"]["checked"])
        self.assertTrue(res["accept_markdown"]["supported"])
        self.assertEqual(res["accept_markdown"]["x_markdown_tokens"], 312)
        self.assertTrue(res["accept_markdown"]["vary_accept"])

        # Legacy v1.1 snapshot only had 8 bots and lacked accept_markdown_supported -> ZERO false drift!
        legacy_v11_snap = {
            "checked_at": "2026-12-01T00:00:00Z",
            "http_status": 200,
            "ai_bots_allowed": {
                "GPTBot": True,
                "OAI-SearchBot": True,
                "ChatGPT-User": True,
                "ClaudeBot": True,
                "PerplexityBot": True,
                "Google-Extended": True,
                "CCBot": True,
                "Applebot-Extended": True,
            },
            "llms_txt_present": True,
            "noai_directive_active": False,
        }
        diff_no_false = compute_snapshot_diff(legacy_v11_snap, {**res, "llms_txt_present": True})
        self.assertFalse(diff_no_false["drift_detected"])
        self.assertEqual(diff_no_false["changes"], [])

        # Real change on legacy bot IS detected cleanly
        legacy_blocked_gpt = {
            **legacy_v11_snap,
            "ai_bots_allowed": {**legacy_v11_snap["ai_bots_allowed"], "GPTBot": False},
        }
        diff_real = compute_snapshot_diff(legacy_blocked_gpt, {**res, "llms_txt_present": True})
        self.assertTrue(diff_real["drift_detected"])
        self.assertEqual(diff_real["changes"], ["robots.txt changed for GPTBot: now ALLOWED"])

    def test_host_bootstrap_cache_singleflight_and_semaphore_concurrency(self) -> None:
        lock = threading.Lock()
        counts: dict[str, int] = {}
        active_page_fetches = 0
        max_active_page_fetches = 0

        def slow_fetch(url: str, timeout: float = 10.0, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
            nonlocal active_page_fetches, max_active_page_fetches
            is_accept_probe = bool(headers and "text/markdown" in headers.get("Accept", ""))
            key = f"ACCEPT:{url}" if is_accept_probe else url
            with lock:
                counts[key] = counts.get(key, 0) + 1
            if url.endswith(("/robots.txt", "/llms.txt", "/.well-known/llms.txt")) or is_accept_probe:
                time.sleep(0.02)
                if url.endswith("/robots.txt"):
                    return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
                if url.endswith("/llms.txt"):
                    return 404, {}, ""
                if url.endswith("/.well-known/llms.txt"):
                    return 200, {"content-type": "text/plain"}, "# Concurrent\n\n> OK\n\n- [Home](https://conc.dev)\n"
                return 200, {"content-type": "text/html"}, "<html></html>"

            with lock:
                active_page_fetches += 1
                if active_page_fetches > max_active_page_fetches:
                    max_active_page_fetches = active_page_fetches
            try:
                time.sleep(0.03)
                return 200, {"content-type": "text/html"}, f"<html><head><title>{url}</title></head><body><h1>{url}</h1><p>Body prose</p></body></html>"
            finally:
                with lock:
                    active_page_fetches -= 1

        urls = [f"https://conc.dev/page-{i}" for i in range(10)]
        cache = HostBootstrapCache()
        results = audit_urls_concurrent(urls, fetcher=slow_fetch, host_cache=cache, max_workers=8, max_per_host=2)

        self.assertEqual([r["url"] for r in results], urls)
        self.assertTrue(all(r["status"] == "audited" for r in results))
        # Singleflight guarantees 1 fetch per origin even under concurrent workers
        self.assertEqual(counts.get("https://conc.dev/robots.txt"), 1)
        self.assertEqual(counts.get("https://conc.dev/llms.txt"), 1)
        self.assertEqual(counts.get("https://conc.dev/.well-known/llms.txt"), 1)
        accept_calls = sum(v for k, v in counts.items() if k.startswith("ACCEPT:"))
        self.assertEqual(accept_calls, 1)
        self.assertEqual(cache.stats(), {"robots": 1, "llms": 1, "accept_md": 1})
        # Per-host Semaphore(2) strictly throttles page concurrency <= 2 while remaining parallel (== 2)
        self.assertLessEqual(max_active_page_fetches, 2)
        self.assertEqual(max_active_page_fetches, 2)

    def test_clean_markdown_capped_at_6000_chars(self) -> None:
        long_para = "Tokenization benchmark sentence with structured words. " * 300
        html = f"<html><head><title>Long</title></head><body><h1>Main</h1><p>{long_para}</p></body></html>"

        def fake_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, ""
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return 200, {"content-type": "text/html"}, html

        res = audit_single_url("https://long.example/doc", fetcher=fake_fetch)
        self.assertLessEqual(len(res["clean_markdown"]), MAX_CLEAN_MARKDOWN_CHARS)
        self.assertEqual(len(res["clean_markdown"]), 6000)

    def test_waf_or_captcha_exits_cleanly_without_bypass(self) -> None:
        calls = {"n": 0}

        def waf_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            calls["n"] += 1
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            return 403, {"server": "cloudflare", "cf-mitigated": "challenge"}, "<html>Just a moment...</html>"

        res = audit_single_url("https://protected.example", fetcher=waf_fetch)
        self.assertEqual(res["status"], "blocked_by_waf_or_captcha")
        self.assertEqual(calls["n"], 2)  # Zero bypass retry attempts!

    def test_mcp_json_rpc_initialize_list_and_call(self) -> None:
        def fake_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return 200, {"content-type": "text/html"}, "<html><head><title>MCP Test</title></head><body><h1>Hello</h1></body></html>"

        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, fetcher=fake_fetch)
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "ai-readiness-drift-monitor")
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "1.3.0")

        init_v25 = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
            },
            fetcher=fake_fetch,
        )
        assert init_v25 is not None
        self.assertEqual(init_v25["result"]["protocolVersion"], "2025-03-26")

        list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, fetcher=fake_fetch)
        assert list_resp is not None
        self.assertEqual(list_resp["result"]["tools"][0]["name"], "audit_ai_readiness")

        call_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "audit_ai_readiness", "arguments": {"url": "https://mcp.example"}},
            },
            fetcher=fake_fetch,
        )
        assert call_resp is not None
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["status"], "audited")
        self.assertEqual(payload["raw_html_metadata"]["title"], "MCP Test")
        self.assertEqual(len(payload["ai_bots_allowed"]), 20)
        self.assertEqual(payload["items_count"], 1)
        self.assertEqual(len(payload["results"]), 1)

        multi_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "audit_ai_readiness",
                    "arguments": {"urls": ["https://mcp.example/a", "https://mcp.example/b", "https://other.example/c"]},
                },
            },
            fetcher=fake_fetch,
        )
        assert multi_resp is not None
        multi_payload = json.loads(multi_resp["result"]["content"][0]["text"])
        self.assertEqual(multi_payload["items_count"], 3)
        self.assertEqual(len(multi_payload["results"]), 3)

        over_cap = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "audit_ai_readiness",
                    "arguments": {"urls": ["https://a.com", "https://b.com", "https://c.com", "https://d.com"]},
                },
            },
            fetcher=fake_fetch,
        )
        assert over_cap is not None
        self.assertEqual(over_cap["error"]["code"], -32602)

    def test_ssrf_is_global_blocks_private_cgnat_multicast_ipv6_and_rebind(self) -> None:
        bad_urls = (
            "http://localhost:8765/",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://172.16.0.5/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://224.0.0.1/",
            "http://192.0.2.1/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://metadata.internal/token",
            "http://user:pass@8.8.8.8/",
            "file:///etc/passwd",
            "ftp://example.com/resource",
            "localhost:8765",
        )
        for bad in bad_urls:
            ok, _ = is_safe_public_url(bad)
            self.assertFalse(ok, msg=f"Expected SSRF block for {bad}")
            res = audit_single_url(bad)
            self.assertEqual(res["status"], "ssrf_blocked", msg=f"Expected ssrf_blocked for {bad}")

        # Mixed DNS answer (1 public + 1 internal IP) must fail closed
        mixed_dns = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443)),
        ]
        with patch("src.engine.socket.getaddrinfo", return_value=mixed_dns):
            ok, reason, targets = resolve_safe_public_url("https://rebind.example/")
            self.assertFalse(ok)
            self.assertIn("10.0.0.8", reason)
            self.assertEqual(targets, ())

    def test_pinned_https_connection_keeps_sni_and_host_and_connects_to_pinned_ip(self) -> None:
        fake_ctx = MagicMock()
        raw_sock = MagicMock()
        wrapped_sock = MagicMock()
        fake_ctx.wrap_socket.return_value = wrapped_sock
        pinned = ((socket.AF_INET, socket.SOCK_STREAM, 6, ("93.184.216.34", 443)),)

        with patch("src.engine.socket.socket", return_value=raw_sock) as sock_ctor:
            conn = PinnedHTTPSConnection("api.example.com", port=443, context=fake_ctx, pinned_targets=pinned, timeout=5.0)
            conn.connect()

        sock_ctor.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, 6)
        raw_sock.connect.assert_called_once_with(("93.184.216.34", 443))
        fake_ctx.wrap_socket.assert_called_once_with(raw_sock, server_hostname="api.example.com")
        self.assertEqual(conn.host, "api.example.com")

    def test_redirect_validation_and_max_3_hops_on_real_http_server(self) -> None:
        recorded_hosts: list[str] = []

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                recorded_hosts.append(self.headers.get("Host", ""))
                if self.path == "/hop0":
                    self.send_response(302)
                    self.send_header("Location", "/hop1")
                    self.end_headers()
                elif self.path == "/hop1":
                    self.send_response(301)
                    self.send_header("Location", "/hop2")
                    self.end_headers()
                elif self.path == "/hop2":
                    self.send_response(307)
                    self.send_header("Location", "/final")
                    self.end_headers()
                elif self.path == "/final":
                    body = b"ok-3-hops"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/hop-over":
                    self.send_response(302)
                    self.send_header("Location", "/hop0")
                    self.end_headers()
                elif self.path == "/to-ssrf":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        real_resolve = resolve_safe_public_url

        def fake_resolve(url: str):
            if url.startswith(f"http://public-test.example:{port}"):
                return True, "", ((socket.AF_INET, socket.SOCK_STREAM, 6, ("127.0.0.1", port)),)
            return real_resolve(url)

        try:
            with patch("src.engine.resolve_safe_public_url", side_effect=fake_resolve):
                # 3 redirects (hop0 -> hop1 -> hop2 -> final) succeeds and preserves Host header
                status, _, body = default_http_fetcher(f"http://public-test.example:{port}/hop0", timeout=5.0)
                self.assertEqual(status, 200)
                self.assertEqual(body, "ok-3-hops")
                self.assertTrue(all(h == f"public-test.example:{port}" for h in recorded_hosts))

                # 4 redirects (/hop-over -> /hop0 -> /hop1 -> /hop2 -> /final) exceeds max 3 hops
                status4, hdrs4, _ = default_http_fetcher(f"http://public-test.example:{port}/hop-over", timeout=5.0)
                self.assertEqual(status4, 0)
                self.assertIn("Too many redirects", hdrs4.get("x-fetch-error", ""))

                # Redirect to metadata IP is blocked immediately before TCP connect
                status_ssrf, hdrs_ssrf, _ = default_http_fetcher(f"http://public-test.example:{port}/to-ssrf", timeout=5.0)
                self.assertEqual(status_ssrf, 0)
                self.assertIn("x-ssrf-blocked", hdrs_ssrf)
        finally:
            server.shutdown()
            server.server_close()

    def test_kv_builders_and_15mb_cap(self) -> None:
        sample_results = [
            {
                "url": "https://acme.dev",
                "domain": "acme.dev",
                "status": "audited",
                "ai_readiness_score_100": 90,
                "robots_txt_present": True,
                "ai_bots_allowed": {b: (b != "Bytespider") for b in AI_BOTS},
                "noai_directive_active": False,
                "llms_txt": {"present": True, "valid_spec": True, "location": "/llms.txt"},
                "accept_markdown": {"checked": True, "supported": True},
                "raw_html_metadata": {
                    "title": "Acme Docs",
                    "meta_description": "Developer docs",
                    "json_ld_types": ["TechArticle"],
                    "js_only_empty_shell_warning": False,
                },
                "estimated_llm_tokens": 250,
                "clean_markdown": "# Acme\n\nNội dung tiếng Việt UTF-8 đầy đủ " * 40,
                "drift": {"has_previous": True, "drift_detected": True, "changes": ["robots.txt changed for Bytespider: now BLOCKED"]},
            },
            {
                "url": "https://acme.dev/pricing",
                "domain": "acme.dev",
                "status": "audited",
                "ai_readiness_score_100": 80,
                "robots_txt_present": True,
                "ai_bots_allowed": {b: (b != "Bytespider") for b in AI_BOTS},
                "noai_directive_active": False,
                "llms_txt": {"present": True, "valid_spec": True, "location": "/llms.txt"},
                "accept_markdown": {"checked": True, "supported": True},
                "raw_html_metadata": {
                    "title": "Pricing",
                    "meta_description": "Plans",
                    "json_ld_types": [],
                    "js_only_empty_shell_warning": False,
                },
                "estimated_llm_tokens": 120,
                "clean_markdown": "# Pricing\n\nSimple transparent plans " * 30,
                "drift": {"has_previous": False, "drift_detected": False, "changes": []},
            },
        ]

        llms_txt = build_kv_llms_txt(sample_results)
        self.assertIn("# Acme Docs", llms_txt)
        self.assertIn("https://acme.dev/pricing", llms_txt)

        # Verify strict <= 1.5MB cap and small-cap UTF-8 boundary truncation
        full_default = build_kv_llms_full_txt(sample_results, max_bytes=MAX_LLMS_FULL_BYTES)
        self.assertLessEqual(len(full_default.encode("utf-8")), MAX_LLMS_FULL_BYTES)
        self.assertIn("# Full LLM Context Corpus", full_default)

        full_capped = build_kv_llms_full_txt(sample_results, max_bytes=512)
        self.assertLessEqual(len(full_capped.encode("utf-8")), 512)
        self.assertIn("Truncated at 512 byte cap", full_capped)

        report = build_agency_geo_report(sample_results, monitor_key="weekly-client")
        self.assertIn("# Agency GEO & AI-Readiness Report", report)
        self.assertIn("19/20", report)
        self.assertIn("Bytespider", report)
        self.assertIn("## Drift Alerts", report)
        self.assertIn("Supported", report)

    def test_sitemap_url_discovery_same_host_cap(self) -> None:
        xml = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            "<urlset><url><loc>https://acme.dev/docs</loc></url>"
            "<url><loc>https://acme.dev/pricing</loc></url>"
            "<url><loc>https://evil-other-host.com/leak</loc></url></urlset>"
        )

        def fake_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url == "https://acme.dev/sitemap.xml":
                return 200, {"content-type": "application/xml"}, xml
            return 404, {}, ""

        urls = discover_sitemap_urls("https://acme.dev", max_urls=10, fetcher=fake_fetch)
        self.assertEqual(urls, ["https://acme.dev", "https://acme.dev/docs", "https://acme.dev/pricing"])

    def test_native_text_markdown_response_parsed_without_html_corruption_and_scores_100(self) -> None:
        md_doc = (
            "# Apify Documentation\n\n"
            "> Apify is the cloud platform for web scraping, browser automation, and AI agent infrastructure.\n\n"
            "## Apify API\n\n"
            "- [API Reference](/api/v2): Manage Actors, runs, datasets, and key-value stores.\n"
            "- [JavaScript Client](https://docs.apify.dev/sdk/js): Official Node.js & TypeScript SDK.\n\n"
            "### Python Example\n\n"
            "```python\n"
            "# Python comment inside code fence must NOT be counted as an H1 heading\n"
            "client = ApifyClient('TOKEN')\n"
            "```\n\n"
            + ("Detailed machine-readable documentation paragraph for AI agents. " * 140)
        )

        def fake_fetch(
            url: str,
            timeout: float = 10.0,
            headers: dict[str, str] | None = None,
        ) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            if url.endswith("/llms.txt"):
                return (
                    200,
                    {"content-type": "text/plain; charset=utf-8"},
                    "# Apify Docs\n\n> Summary\n\n- [API](https://docs.apify.dev/api/v2)\n",
                )
            return 200, {"content-type": "text/markdown; charset=utf-8"}, md_doc

        res = audit_single_url("https://docs.apify.dev", fetcher=fake_fetch)
        self.assertEqual(res["status"], "audited")
        self.assertEqual(res["ai_readiness_score_100"], 100)
        self.assertEqual(res["raw_html_metadata"]["title"], "Apify Documentation")
        self.assertIn("cloud platform for web scraping", res["raw_html_metadata"]["meta_description"])
        self.assertEqual(res["raw_html_metadata"]["h1_h3_count"], 3)
        self.assertFalse(res["raw_html_metadata"]["js_only_empty_shell_warning"])
        self.assertGreater(res["estimated_llm_tokens"], 1500)
        self.assertEqual(len(res["clean_markdown"]), MAX_CLEAN_MARKDOWN_CHARS)
        self.assertGreater(len(res["clean_markdown"].splitlines()), 8)
        self.assertIn("## Apify API", res["clean_markdown"])
        self.assertIn("[API Reference](https://docs.apify.dev/api/v2)", res["generated_llms_txt"])
        self.assertIn("[JavaScript Client](https://docs.apify.dev/sdk/js)", res["generated_llms_txt"])

        report = build_agency_geo_report([res])
        self.assertNotIn("Add Schema.org JSON-LD", report)

    def test_native_x_markdown_frontmatter_title_and_description(self) -> None:
        md_frontmatter = (
            "---\n"
            'title: "Mintlify Agent Guide"\n'
            "description: 'Build reliable tool-calling workflows with native Markdown.'\n"
            "canonical: /guides/agents\n"
            "---\n\n"
            "## Quickstart\n\n"
            "Connect your agent to [Remote MCP](/mcp/quickstart) in under two minutes.\n"
        )

        def fake_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return 200, {"content-type": "text/x-markdown"}, md_frontmatter

        res = audit_single_url("https://mint.example/docs", fetcher=fake_fetch)
        self.assertEqual(res["raw_html_metadata"]["title"], "Mintlify Agent Guide")
        self.assertEqual(
            res["raw_html_metadata"]["meta_description"],
            "Build reliable tool-calling workflows with native Markdown.",
        )
        self.assertEqual(res["raw_html_metadata"]["canonical_url"], "https://mint.example/guides/agents")
        self.assertEqual(res["raw_html_metadata"]["h1_h3_count"], 1)
        self.assertTrue(res["accept_markdown"]["supported"])
        self.assertNotIn("title:", res["clean_markdown"])
        self.assertIn("## Quickstart", res["clean_markdown"])
        self.assertIn("[Remote MCP](https://mint.example/mcp/quickstart)", res["generated_llms_txt"])

    def test_html_chrome_stripping_preserves_head_metadata_main_article_links_and_lists(self) -> None:
        html = (
            "<!doctype html><html><head>"
            "<title>Cloud Platform Docs</title>"
            "<meta name='description' content='Production cloud documentation for AI engineers.'/>"
            "<link rel='canonical' href='/docs/overview'/>"
            "<script type='application/ld+json'>{\"@type\":\"TechArticle\"}</script>"
            "</head><body>"
            "<header class='site-header'><nav><a href='/login'>Login</a><button>Under attack?</button></nav>"
            "<div>English español français Deutsch 日本語</div></header>"
            "<div role='navigation'><h3>Navigation</h3><ul><li>Theme Auto Light Dark</li></ul></div>"
            "<aside class='sidebar'>Sidebar promo noise</aside>"
            "<main><article>"
            "<header><h1>Platform Overview</h1><nav>Breadcrumb Home &gt; Docs</nav></header>"
            "<p>Deploy globally with <a href='/workers'>Edge Workers</a> and zero cold starts.</p>"
            "<ul>"
            "<li><a href='/kv'>KV Storage</a>: Low-latency global key-value state</li>"
            "<li><a href='https://cloud.example/queues'>Queues</a>: Guaranteed background delivery</li>"
            "</ul>"
            "<form action='/subscribe'><input type='email'/><button>Subscribe Newsletter</button></form>"
            "</article></main>"
            "<footer><p>Copyright 2026 Cloud Example Inc. All rights reserved.</p></footer>"
            "</body></html>"
        )

        def fake_fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return 200, {"content-type": "text/html; charset=utf-8"}, html

        res = audit_single_url("https://cloud.example", fetcher=fake_fetch)
        meta = res["raw_html_metadata"]
        self.assertEqual(meta["title"], "Cloud Platform Docs")
        self.assertEqual(meta["meta_description"], "Production cloud documentation for AI engineers.")
        self.assertEqual(meta["canonical_url"], "https://cloud.example/docs/overview")
        self.assertEqual(meta["json_ld_types"], ["TechArticle"])

        md = res["clean_markdown"]
        for noise in (
            "Under attack?",
            "English español",
            "Theme Auto Light Dark",
            "Sidebar promo noise",
            "Breadcrumb Home",
            "Subscribe Newsletter",
            "Copyright 2026",
        ):
            self.assertNotIn(noise, md)

        self.assertIn("# Platform Overview", md)
        self.assertIn("Deploy globally with [Edge Workers](https://cloud.example/workers) and zero cold starts.", md)
        self.assertIn(
            "- [KV Storage](https://cloud.example/kv): Low-latency global key-value state\n"
            "- [Queues](https://cloud.example/queues): Guaranteed background delivery",
            md,
        )

    def test_full_token_estimate_above_1500_and_distinct_snapshot_sha256_across_domains(self) -> None:
        big_prose = "Deterministic token estimation sentence before 6000 character truncation. " * 220

        def make_fetcher(brand: str, *, support_md: bool):
            def _fetch(
                url: str,
                timeout: float = 10.0,
                headers: dict[str, str] | None = None,
            ) -> tuple[int, dict[str, str], str]:
                if url.endswith("/robots.txt"):
                    return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
                if url.endswith("/llms.txt"):
                    return 200, {"content-type": "text/plain"}, f"# {brand}\n\n> Summary\n\n- [Docs]({url})\n"
                if headers and "text/markdown" in headers.get("Accept", "") and support_md:
                    return 200, {"content-type": "text/markdown"}, f"# {brand}\n"
                return (
                    200,
                    {"content-type": "text/html"},
                    f"<html><head><title>{brand}</title><meta name='description' content='{brand} docs'/></head>"
                    f"<body><main><h1>{brand}</h1><p>{big_prose}</p></main></body></html>",
                )

            return _fetch

        r_alpha = audit_single_url("https://alpha.example", fetcher=make_fetcher("Alpha", support_md=True))
        r_beta = audit_single_url("https://beta.example", fetcher=make_fetcher("Beta", support_md=True))
        r_alpha_no_md = audit_single_url("https://alpha.example", fetcher=make_fetcher("Alpha", support_md=False))

        self.assertEqual(len(r_alpha["clean_markdown"]), MAX_CLEAN_MARKDOWN_CHARS)
        self.assertGreater(r_alpha["estimated_llm_tokens"], 3500)
        self.assertNotEqual(r_alpha["snapshot_sha256"], r_beta["snapshot_sha256"])
        self.assertNotEqual(r_alpha["snapshot_sha256"], r_alpha_no_md["snapshot_sha256"])

    def test_readme_uses_only_absolute_links_for_apify_store_rendering(self) -> None:
        import re

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        targets = re.findall(r"\[[^\]]+\]\(([^)]+)\)", readme)
        self.assertGreater(len(targets), 10)
        for link in targets:
            self.assertTrue(
                link.startswith(("https://", "#")),
                msg=f"Relative link in README.md breaks on Apify Store: {link!r}",
            )


if __name__ == "__main__":
    unittest.main()
