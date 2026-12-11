#!/usr/bin/env python3
"""Deterministic offline tests for bot-wall / WAF detection and DNS hook in `src.engine`."""

from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import src.engine as engine  # noqa: E402
from src.engine import _detect_waf_or_captcha, audit_single_url  # noqa: E402

AKAMAI_DENY = (
    "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>"
    "You don't have permission to access \"http://www.example.com/\" on this server."
    "<P>Reference #18.2d351ab8.1557333295.a4e16ab</BODY></HTML>"
)
REAL_PAGE = "<html><head><title>Hi</title></head><body><h1>Hello</h1></body></html>"


class WafDetectionTests(unittest.TestCase):
    def test_datadome_403_by_server_header(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(403, {"server": "DataDome"}, ""))

    def test_datadome_by_x_datadome_header_and_cookie_and_body(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(403, {"x-datadome": "protected"}, "<html></html>"))
        self.assertTrue(_detect_waf_or_captcha(403, {"x-datadome-cid": "abc"}, "x"))
        self.assertTrue(_detect_waf_or_captcha(405, {"set-cookie": "datadome=abc; Max-Age=31536000"}, "x"))
        self.assertTrue(
            _detect_waf_or_captcha(404, {}, "<script src='https://geo.captcha-delivery.com/captcha/?initialCid=1'></script>")
        )

    def test_empty_body_403_is_blocked(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(403, {}, ""))
        self.assertTrue(_detect_waf_or_captcha(403, {"content-type": "text/html"}, ""))

    def test_401_and_429_are_blocked_even_without_fingerprint(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(401, {}, ""))
        self.assertTrue(_detect_waf_or_captcha(429, {"retry-after": "30"}, "Too Many Requests"))

    def test_akamai_access_denied_reference_page(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(403, {"server": "AkamaiGHost"}, AKAMAI_DENY))
        # Non-403 status but Akamai deny page body still recognised.
        self.assertTrue(_detect_waf_or_captcha(400, {}, AKAMAI_DENY))

    def test_perimeterx_and_imperva_and_sucuri_and_aws_waf(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(403, {}, "<div id='px-captcha'>Press & Hold to confirm you are a human</div>"))
        self.assertTrue(_detect_waf_or_captcha(406, {"x-px-blocked": "1"}, "x"))
        self.assertTrue(_detect_waf_or_captcha(406, {"set-cookie": "_pxhd=abc"}, "x"))
        self.assertTrue(_detect_waf_or_captcha(406, {"x-iinfo": "1-2-3"}, "x"))
        self.assertTrue(_detect_waf_or_captcha(406, {"x-sucuri-id": "1"}, "x"))
        self.assertTrue(_detect_waf_or_captcha(405, {"x-amzn-waf-action": "captcha"}, ""))

    def test_cloudflare_challenge_and_503_edge_wall(self) -> None:
        self.assertTrue(_detect_waf_or_captcha(403, {"cf-mitigated": "challenge"}, ""))
        self.assertTrue(_detect_waf_or_captcha(503, {"server": "cloudflare"}, "x"))

    def test_normal_responses_are_not_flagged(self) -> None:
        self.assertFalse(_detect_waf_or_captcha(200, {"server": "cloudflare"}, REAL_PAGE))
        self.assertFalse(_detect_waf_or_captcha(200, {}, "<form class='g-recaptcha'></form>"))  # normal 2xx with captcha widget
        self.assertFalse(_detect_waf_or_captcha(404, {"server": "nginx"}, "<h1>Not Found</h1>"))
        self.assertFalse(_detect_waf_or_captcha(404, {"server": "cloudflare"}, "<h1>Not Found</h1>"))
        self.assertFalse(_detect_waf_or_captcha(500, {"server": "nginx"}, "Internal Server Error"))
        self.assertFalse(_detect_waf_or_captcha(503, {"server": "nginx"}, "Service Unavailable"))

    def test_audit_single_url_marks_datadome_403_blocked_and_does_not_retry(self) -> None:
        calls = {"n": 0}

        def fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            calls["n"] += 1
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
            return 403, {"server": "DataDome", "x-datadome": "protected"}, ""

        res = audit_single_url("https://news.example", fetcher=fetch)
        self.assertEqual(res["status"], "blocked_by_waf_or_captcha")
        self.assertEqual(res["http_status"], 403)
        self.assertEqual(res["ai_readiness_score_100"], 0)
        self.assertTrue(res["robots_txt_present"])
        self.assertEqual(res["robots_http_status"], 200)
        self.assertEqual(calls["n"], 2)  # robots.txt + homepage only; zero bypass retries

    def test_audit_single_url_empty_body_403_is_blocked_not_audited(self) -> None:
        def fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 403, {}, ""
            return 403, {}, ""

        res = audit_single_url("https://wall.example", fetcher=fetch)
        self.assertEqual(res["status"], "blocked_by_waf_or_captcha")
        self.assertFalse(res["robots_txt_present"])
        self.assertEqual(res["robots_http_status"], 403)

    def test_audit_result_reports_robots_http_status(self) -> None:
        def fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
            if url.endswith("/robots.txt"):
                return 404, {}, ""
            if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                return 404, {}, ""
            return 200, {"content-type": "text/html"}, REAL_PAGE

        res = audit_single_url("https://ok.example", fetcher=fetch)
        self.assertEqual(res["status"], "audited")
        self.assertFalse(res["robots_txt_present"])
        self.assertEqual(res["robots_http_status"], 404)


class DnsResolverHookTests(unittest.TestCase):
    def test_dns_resolver_hook_is_used_and_still_ssrf_validated(self) -> None:
        def sinkhole(host: str, port: int, family: int = 0, socktype: int = 0, *a: object, **k: object):
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0))]

        def clean(host: str, port: int, family: int = 0, socktype: int = 0, *a: object, **k: object):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        with patch.object(engine, "DNS_RESOLVER", sinkhole):
            ok, reason, _ = engine.resolve_safe_public_url("https://example.com/")
        self.assertFalse(ok)
        self.assertIn("Blocked non-public IP", reason)

        with patch.object(engine, "DNS_RESOLVER", clean):
            ok, reason, targets = engine.resolve_safe_public_url("https://example.com/")
        self.assertTrue(ok, reason)
        self.assertEqual(targets[0][3][0], "93.184.216.34")


if __name__ == "__main__":
    unittest.main()
