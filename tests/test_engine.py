#!/usr/bin/env python3
"""Deterministic local unit tests ($0 cloud credits) for AI-Readiness Drift Monitor & MCP Server."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.engine import audit_single_url  # noqa: E402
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
            if url.endswith("/llms.txt"):
                return 404, {}, ""
            return 200, {"content-type": "text/html"}, "<html><head><title>MCP Test</title></head><body><h1>Hello</h1></body></html>"

        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, fetcher=fake_fetch)
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "ai-readiness-drift-monitor")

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

    def test_ssrf_localhost_and_cloud_metadata_blocked(self) -> None:
        from src.engine import is_safe_public_url

        for bad in ("http://localhost:8765/", "http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/"):
            ok, _ = is_safe_public_url(bad)
            self.assertFalse(ok)
            res = audit_single_url(bad)
            self.assertEqual(res["status"], "ssrf_blocked")

    def test_sitemap_url_discovery_same_host_cap(self) -> None:
        from src.engine import discover_sitemap_urls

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


if __name__ == "__main__":
    unittest.main()
