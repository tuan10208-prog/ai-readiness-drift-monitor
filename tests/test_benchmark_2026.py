#!/usr/bin/env python3
"""Deterministic local unit tests ($0 network calls to internet) for Top-100 AI-Readiness 2026 Benchmark."""

from __future__ import annotations

import csv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import sys
import tempfile
import threading
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.benchmark_2026 import (  # noqa: E402
    APIFY_STORE_URL,
    BENCHMARK_USER_AGENT,
    TOP_100_BENCHMARK_TARGETS,
    BenchmarkTarget,
    DohResolver,
    PerHostRateLimiter,
    RateLimitedHttpFetcher,
    build_benchmark_markdown,
    classify_status,
    csv_fieldnames,
    detect_local_dns_filtering,
    flatten_audit_result,
    main as benchmark_main,
    run_benchmark,
    write_benchmark_csv,
)
from src.engine import AI_BOTS, default_http_fetcher, resolve_safe_public_url  # noqa: E402
from src.main import extract_registrable_domain  # noqa: E402


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self._lock = threading.Lock()
        self._now = start

    def now(self) -> float:
        with self._lock:
            return self._now

    def sleep(self, secs: float) -> None:
        with self._lock:
            self._now += max(0.0, secs)


class Benchmark2026Tests(unittest.TestCase):
    def test_top_100_cohort_has_100_unique_domains_and_categories(self) -> None:
        self.assertEqual(len(TOP_100_BENCHMARK_TARGETS), 100)
        urls = [t.url for t in TOP_100_BENCHMARK_TARGETS]
        self.assertEqual(len(set(urls)), 100)
        self.assertTrue(all(u.startswith("https://") for u in urls))

        reg_domains = [extract_registrable_domain(u) for u in urls]
        self.assertEqual(len(set(reg_domains)), 100, "All 100 targets must map to distinct registrable domains")

        cat_counts: dict[str, int] = {}
        for t in TOP_100_BENCHMARK_TARGETS:
            cat_counts[t.category] = cat_counts.get(t.category, 0) + 1
        self.assertEqual(len(cat_counts), 10)
        self.assertTrue(all(cnt == 10 for cnt in cat_counts.values()))

    def test_per_host_rate_limiter_enforces_at_most_1_rps_per_host(self) -> None:
        clock = _FakeClock(start=1000.0)
        limiter = PerHostRateLimiter(min_interval_secs=1.05, clock=clock.now, sleep_fn=clock.sleep)

        # Same host called 5 times must always space >= 1.05s apart
        for _ in range(5):
            limiter.wait_for_url("https://docs.python.org/robots.txt")
        # Different host should start immediately on first call without extra delay
        limiter.wait_for_url("https://nodejs.org/robots.txt")
        limiter.wait_for_url("https://nodejs.org/llms.txt")

        stats = limiter.snapshot_stats()
        self.assertEqual(stats["total_requests"], 7)
        self.assertEqual(stats["unique_hosts_contacted"], 2)
        self.assertGreaterEqual(stats["min_interval_observed_secs"], 1.05)
        self.assertLessEqual(stats["max_rps_observed_per_host"], 1.0)

    def test_rate_limited_fetcher_sets_ua_blocks_sitemap_and_throttles_real_redirects(self) -> None:
        seen_uas: list[str] = []
        seen_accepts: list[str] = []
        hit_times: list[float] = []

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                seen_uas.append(self.headers.get("User-Agent", ""))
                seen_accepts.append(self.headers.get("Accept", ""))
                hit_times.append(float(__import__("time").monotonic()))
                if self.path == "/redirect-me":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.end_headers()
                    return
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        real_resolve = resolve_safe_public_url

        def fake_resolve(url: str):
            if url.startswith(f"http://bench-test.example:{port}"):
                return True, "", ((socket.AF_INET, socket.SOCK_STREAM, 6, ("127.0.0.1", port)),)
            return real_resolve(url)

        limiter = PerHostRateLimiter(min_interval_secs=0.25)
        fetcher = RateLimitedHttpFetcher(rate_limiter=limiter, base_fetcher=default_http_fetcher)

        try:
            with patch("src.engine.resolve_safe_public_url", side_effect=fake_resolve):
                st1, _, b1 = fetcher(f"http://bench-test.example:{port}/redirect-me", timeout=5.0)
                self.assertEqual(st1, 200)
                self.assertEqual(b1, "ok")

                st2, _, _ = fetcher(
                    f"http://bench-test.example:{port}/",
                    timeout=5.0,
                    headers={"Accept": "text/markdown, text/html;q=0.5"},
                )
                self.assertEqual(st2, 200)

                with self.assertRaises(ValueError):
                    fetcher(f"http://bench-test.example:{port}/sitemap.xml", timeout=5.0)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(hit_times), 3)
        self.assertTrue(all(ua == BENCHMARK_USER_AGENT for ua in seen_uas))
        self.assertIn("text/markdown", seen_accepts[-1])
        # Hop 0 -> Hop 1 -> subsequent request all spaced >= 0.24s even across redirects
        self.assertGreaterEqual(hit_times[1] - hit_times[0], 0.22)
        self.assertGreaterEqual(hit_times[2] - hit_times[1], 0.22)

    def test_end_to_end_benchmark_summary_csv_and_markdown_generation(self) -> None:
        clock = _FakeClock(start=500.0)
        targets = (
            BenchmarkTarget("https://leader.dev", "AI Labs & Models"),
            BenchmarkTarget("https://walled.example", "Fintech & Commerce"),
            BenchmarkTarget("https://down.example", "Cloud & Edge Infra"),
            BenchmarkTarget("https://sinkholed.example", "Media & Communities"),
        )

        def fake_base_fetcher(
            url: str,
            timeout: float = 10.0,
            *,
            headers: dict[str, str] | None = None,
            max_redirects: int = 3,
            on_before_request=None,
        ) -> tuple[int, dict[str, str], str]:
            if on_before_request is not None:
                on_before_request(url)
            assert headers is not None
            assert headers.get("User-Agent") == BENCHMARK_USER_AGENT

            if "leader.dev" in url:
                if url.endswith("/robots.txt"):
                    return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\nUser-agent: Bytespider\nDisallow: /\n"
                if url.endswith("/llms.txt"):
                    return 200, {"content-type": "text/plain"}, "# Leader\n\n> Docs\n\n- [API](https://leader.dev/api)\n"
                if "text/markdown" in headers.get("Accept", ""):
                    return 200, {"content-type": "text/markdown; charset=utf-8", "x-markdown-tokens": "150", "vary": "Accept"}, "# Leader\n"
                html = (
                    "<html><head><title>Leader Docs</title>"
                    "<meta name='description' content='AI-ready documentation.'/>"
                    "<script type='application/ld+json'>{\"@type\":\"TechArticle\"}</script></head>"
                    "<body><h1>Leader</h1><p>" + ("Structured technical prose for AI crawlers. " * 8) + "</p></body></html>"
                )
                return 200, {"content-type": "text/html"}, html

            if "walled.example" in url:
                if url.endswith("/robots.txt"):
                    return 200, {"content-type": "text/plain"}, "User-agent: GPTBot\nDisallow: /\n"
                return 403, {"server": "cloudflare", "cf-mitigated": "challenge"}, "<html>Just a moment...</html>"

            if "sinkholed.example" in url:
                return 0, {"x-ssrf-blocked": "Blocked non-public IP: ::1"}, ""

            return 0, {"x-fetch-error": "timed out"}, ""

        rows, summary, _ = run_benchmark(
            targets,
            min_interval_secs=1.05,
            max_workers=4,
            base_fetcher=fake_base_fetcher,
            clock=clock.now,
            sleep_fn=clock.sleep,
        )

        self.assertEqual(summary["total_domains"], 4)
        self.assertEqual(summary["audited_count"], 1)
        self.assertEqual(summary["waf_blocked_count"], 1)
        self.assertEqual(summary["network_error_count"], 1)
        self.assertEqual(summary["ssrf_blocked_count"], 1)
        self.assertEqual(summary["llms_present_count"], 1)
        self.assertEqual(summary["llms_valid_count"], 1)
        self.assertEqual(summary["accept_md_supported_count"], 1)
        self.assertEqual(summary["telemetry"]["sitemap_requests_attempted"], 0)
        self.assertLessEqual(summary["telemetry"]["max_rps_observed_per_host"], 1.0)

        self.assertEqual(rows[0]["domain"], "leader.dev")
        self.assertEqual(rows[0]["bots_allowed_count"], len(AI_BOTS) - 1)
        self.assertFalse(rows[0]["allow_Bytespider"])
        self.assertTrue(rows[0]["allow_GPTBot"])
        self.assertEqual(rows[1]["status"], "blocked_by_waf_or_captcha")
        self.assertEqual(rows[2]["status"], "network_error")
        self.assertEqual(rows[3]["status"], "ssrf_blocked")

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "BENCHMARK_2026.csv"
            md_path = Path(tmp) / "BENCHMARK_2026.md"
            write_benchmark_csv(csv_path, rows)
            md_text = build_benchmark_markdown(rows, summary, csv_filename=csv_path.name)
            md_path.write_text(md_text, encoding="utf-8")

            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                parsed_rows = list(csv.DictReader(fh))
            self.assertEqual(len(parsed_rows), 4)
            self.assertEqual(list(parsed_rows[0].keys()), csv_fieldnames())
            self.assertEqual(parsed_rows[0]["domain"], "leader.dev")
            self.assertEqual(parsed_rows[0]["accept_markdown_tokens"], "150")

            self.assertIn(APIFY_STORE_URL, md_text)
            self.assertIn("BENCHMARK_2026.csv", md_text)
            self.assertIn("sitemap_requests_attempted = 0", md_text)
            self.assertIn("`leader.dev`", md_text)
            self.assertIn("Excluded Domains Detail", md_text)
            self.assertIn("Blocked non-public IP: ::1", md_text)
            self.assertIn("Cohort & Limitations", md_text)
            self.assertIn("not a traffic-ranked", md_text.lower().replace("**", "").replace("this is ", ""))
            self.assertNotIn("# Top-100 AI-Readiness Benchmark", md_text)

    def test_blocked_rows_never_look_like_allow_all(self) -> None:
        target = BenchmarkTarget("https://walled.example", "Fintech & Commerce")
        # WAF-blocked homepage AND robots.txt also blocked (never read): per-bot fields must stay empty.
        blocked = {
            "url": target.url,
            "domain": "walled.example",
            "checked_at": "2026-12-11T00:00:00Z",
            "status": "blocked_by_waf_or_captcha",
            "http_status": 403,
            "ai_readiness_score_100": 0,
            "robots_txt_present": False,
            "robots_http_status": 403,
            "ai_bots_allowed": {bot: True for bot in AI_BOTS},  # engine's unverified allow-all default
            "llms_txt_present": False,
            "noai_directive_active": False,
            "note": "wall",
        }
        row = flatten_audit_result(target, blocked)
        self.assertEqual(row["status"], "blocked_by_waf_or_captcha")
        self.assertEqual(row["bots_allowed_count"], "")
        self.assertEqual(row["bots_total_checked"], 0)
        self.assertTrue(all(row[f"allow_{bot}"] == "" for bot in AI_BOTS))
        self.assertEqual(row["llms_txt_present"], "")
        self.assertEqual(row["noai_directive_active"], "")
        self.assertEqual(row["ai_readiness_score_100"], 0)

        # Blocked homepage but robots.txt genuinely read (200): policy is verified, so it may be shown.
        read = dict(blocked, robots_txt_present=True, robots_http_status=200)
        read["ai_bots_allowed"] = {bot: bot != "GPTBot" for bot in AI_BOTS}
        row2 = flatten_audit_result(target, read)
        self.assertEqual(row2["bots_allowed_count"], len(AI_BOTS) - 1)
        self.assertEqual(row2["allow_GPTBot"], False)

    def test_audited_with_unreachable_robots_has_empty_bot_columns(self) -> None:
        target = BenchmarkTarget("https://odd.example", "AI Labs & Models")
        res = {
            "url": target.url,
            "domain": "odd.example",
            "checked_at": "2026-12-11T00:00:00Z",
            "status": "audited",
            "http_status": 200,
            "ai_readiness_score_100": 70,
            "robots_txt_present": False,
            "robots_http_status": 500,
            "ai_bots_allowed": {bot: True for bot in AI_BOTS},
        }
        row = flatten_audit_result(target, res)
        self.assertEqual(row["status"], "audited")
        self.assertEqual(row["bots_allowed_count"], "")
        self.assertIn("not verified", row["error_or_note"])
        # 404 is an authoritative "no robots.txt" answer (RFC 9309) -> allow-all is verified.
        row404 = flatten_audit_result(target, dict(res, robots_http_status=404))
        self.assertEqual(row404["bots_allowed_count"], len(AI_BOTS))

    def test_classify_status_http_error_and_environment_error(self) -> None:
        non2xx = {"status": "audited", "http_status": 404}
        self.assertEqual(classify_status(non2xx), "http_error")
        self.assertEqual(classify_status({"status": "audited", "http_status": 200}), "audited")

        sink = {"status": "ssrf_blocked", "http_status": 0, "error": "Blocked non-public IP: ::1"}
        # On clean DoH DNS a non-public answer is a genuine site outcome; on the system resolver it is local tainting.
        self.assertEqual(classify_status(sink, dns_mode="doh"), "ssrf_blocked")
        self.assertEqual(classify_status(sink, dns_mode="system"), "environment_error")
        row = flatten_audit_result(BenchmarkTarget("https://bbc.example", "Media & Communities"), sink, dns_mode="system")
        self.assertEqual(row["status"], "environment_error")
        self.assertEqual(row["ai_readiness_score_100"], 0)
        self.assertIn("excluded from all statistics", row["error_or_note"])

    def test_excluded_statuses_never_enter_score_statistics(self) -> None:
        targets = (
            BenchmarkTarget("https://ok.example", "AI Labs & Models"),
            BenchmarkTarget("https://datadome.example", "Media & Communities"),
            BenchmarkTarget("https://empty403.example", "Fintech & Commerce"),
            BenchmarkTarget("https://missing.example", "Cloud & Edge Infra"),
            BenchmarkTarget("https://local-sinkhole.example", "Media & Communities"),
        )
        clock = _FakeClock(start=10.0)

        def fake(url: str, timeout: float = 10.0, *, headers=None, max_redirects: int = 3, on_before_request=None):
            if on_before_request is not None:
                on_before_request(url)
            if "ok.example" in url:
                if url.endswith("/robots.txt"):
                    return 200, {"content-type": "text/plain"}, "User-agent: *\nAllow: /\n"
                if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                    return 404, {}, ""
                return 200, {"content-type": "text/html"}, "<html><title>t</title><body><h1>x</h1><p>" + ("prose " * 60) + "</p></body></html>"
            if "datadome.example" in url:
                return 403, {"server": "DataDome"}, ""
            if "empty403.example" in url:
                return 403, {}, ""
            if "missing.example" in url:
                if url.endswith("/robots.txt"):
                    return 404, {}, ""
                if url.endswith(("/llms.txt", "/.well-known/llms.txt")):
                    return 404, {}, ""
                return 404, {"server": "nginx"}, "<h1>Not Found</h1>"
            return 0, {"x-ssrf-blocked": "Blocked non-public IP: ::1"}, ""

        rows, summary, _ = run_benchmark(
            targets,
            base_fetcher=fake,
            clock=clock.now,
            sleep_fn=clock.sleep,
            dns_mode="system",
            max_workers=2,
        )
        by_domain = {r["domain"]: r for r in rows}
        self.assertEqual(by_domain["ok.example"]["status"], "audited")
        self.assertEqual(by_domain["datadome.example"]["status"], "blocked_by_waf_or_captcha")
        self.assertEqual(by_domain["empty403.example"]["status"], "blocked_by_waf_or_captcha")
        self.assertEqual(by_domain["missing.example"]["status"], "http_error")
        self.assertEqual(by_domain["local-sinkhole.example"]["status"], "environment_error")

        self.assertEqual(summary["audited_count"], 1)
        self.assertEqual(summary["waf_blocked_count"], 2)
        self.assertEqual(summary["http_error_count"], 1)
        self.assertEqual(summary["environment_error_count"], 1)
        self.assertEqual(summary["excluded_count"], 4)
        self.assertEqual(summary["avg_score"], float(by_domain["ok.example"]["ai_readiness_score_100"]))
        self.assertEqual(summary["median_score"], summary["avg_score"])
        self.assertEqual(summary["telemetry"]["dns_mode"], "system")
        self.assertTrue(all(by_domain[d]["ai_readiness_score_100"] == 0 for d in by_domain if d != "ok.example"))
        # Bot stats evaluated only over the single scored domain.
        self.assertTrue(all(b["evaluated"] == 1 for b in summary["bot_stats"]))
        md = build_benchmark_markdown(rows, summary)
        self.assertIn("`environment_error`", md)
        self.assertIn("Survivorship bias", md)

    def test_local_dns_sinkhole_vs_genuine_site_failure_on_clean_dns(self) -> None:
        def sys_resolver(host: str, port: int, family: int = 0, socktype: int = 0):  # type: ignore[no-untyped-def]
            if host == "sinkholed.example":
                return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        self.assertEqual(detect_local_dns_filtering("sinkholed.example", sys_resolver), "::1")
        self.assertEqual(detect_local_dns_filtering("fine.example", sys_resolver), "")

        def failing_resolver(*_a: object, **_k: object):  # type: ignore[no-untyped-def]
            raise socket.gaierror("no such host")

        self.assertEqual(detect_local_dns_filtering("gone.example", failing_resolver), "")

        targets = (
            BenchmarkTarget("https://sinkholed.example", "Media & Communities"),
            BenchmarkTarget("https://badcert.example", "Media & Communities"),
        )
        clock = _FakeClock(start=1.0)

        def reset_fetch(url: str, timeout: float = 10.0, *, headers=None, max_redirects: int = 3, on_before_request=None):
            if on_before_request is not None:
                on_before_request(url)
            if "sinkholed.example" in url:
                return 0, {"x-fetch-error": "[WinError 10054] connection reset"}, ""
            return 0, {"x-fetch-error": "[SSL: CERTIFICATE_VERIFY_FAILED] Hostname mismatch"}, ""

        rows, summary, _ = run_benchmark(
            targets,
            base_fetcher=reset_fetch,
            clock=clock.now,
            sleep_fn=clock.sleep,
            dns_mode="doh",
            doh_resolver=DohResolver(opener=lambda req, timeout: b'{"Status": 0, "Answer": []}'),
            system_resolver=sys_resolver,
            max_workers=2,
        )
        by_domain = {r["domain"]: r for r in rows}
        self.assertEqual(by_domain["sinkholed.example"]["status"], "environment_error")
        self.assertIn("sinkholes", by_domain["sinkholed.example"]["error_or_note"])
        self.assertIn("::1", by_domain["sinkholed.example"]["error_or_note"])
        # A failure with a clean local resolver is a genuine site outcome and stays a `network_error`.
        self.assertEqual(by_domain["badcert.example"]["status"], "network_error")
        self.assertEqual(summary["environment_error_count"], 1)
        self.assertEqual(summary["network_error_count"], 1)
        self.assertEqual(summary["audited_count"], 0)

    def test_doh_resolver_parses_json_caches_and_feeds_ssrf_guard(self) -> None:
        import json as _json

        seen: list[str] = []

        def opener(req, timeout):  # type: ignore[no-untyped-def]
            seen.append(req.full_url)
            if "type=AAAA" in req.full_url:
                return _json.dumps({"Status": 0, "Answer": [{"type": 28, "data": "2606:4700::6810:84e5"}]}).encode()
            return _json.dumps(
                {
                    "Status": 0,
                    "Answer": [
                        {"type": 5, "data": "alias.example."},
                        {"type": 1, "data": "151.101.0.81"},
                    ],
                }
            ).encode()

        resolver = DohResolver("https://doh.example/dns-query", opener=opener)
        infos = resolver("bbc.example", 443, 0, socket.SOCK_STREAM)
        self.assertEqual([i[4][0] for i in infos], ["151.101.0.81", "2606:4700::6810:84e5"])
        self.assertEqual(infos[0][0], socket.AF_INET)
        self.assertEqual(infos[1][4], ("2606:4700::6810:84e5", 443, 0, 0))
        resolver("bbc.example", 443, 0, socket.SOCK_STREAM)
        self.assertEqual(resolver.queries, 2, "second lookup must be served from cache")
        self.assertTrue(all(u.startswith("https://doh.example/dns-query?") for u in seen))

        empty = DohResolver(opener=lambda req, timeout: b'{"Status": 3}')
        with self.assertRaises(socket.gaierror):
            empty("nxdomain.example", 443)

        # DoH answers still go through the SSRF guard.
        sinkhole = DohResolver(
            opener=lambda req, timeout: _json.dumps({"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.1"}]}).encode()
        )
        with patch("src.engine.DNS_RESOLVER", sinkhole):
            ok, reason, _ = resolve_safe_public_url("https://sinkhole.example/")
        self.assertFalse(ok)
        self.assertIn("Blocked non-public IP", reason)

    def test_cli_rejects_min_interval_below_1_second(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            benchmark_main(["--min-interval", "0.5"])
        self.assertEqual(ctx.exception.code, 2)

    def test_committed_benchmark_artifacts_match_csv_and_methodology(self) -> None:
        csv_path = ROOT / "BENCHMARK_2026.csv"
        md_path = ROOT / "BENCHMARK_2026.md"
        readme_path = ROOT / "README.md"

        self.assertTrue(csv_path.is_file(), "BENCHMARK_2026.csv must exist in repo root")
        self.assertTrue(md_path.is_file(), "BENCHMARK_2026.md must exist in repo root")

        with csv_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            self.assertEqual(reader.fieldnames, csv_fieldnames())
            csv_rows = list(reader)

        self.assertEqual(len(csv_rows), 100)
        self.assertEqual([int(r["rank"]) for r in csv_rows], list(range(1, 101)))
        self.assertEqual({r["url"] for r in csv_rows}, {t.url for t in TOP_100_BENCHMARK_TARGETS})

        audited = [r for r in csv_rows if r["status"] == "audited"]
        counts: dict[str, int] = {}
        for r in csv_rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        known = {"audited", "blocked_by_waf_or_captcha", "network_error", "ssrf_blocked", "environment_error", "http_error"}
        self.assertTrue(set(counts) <= known, f"unknown statuses: {set(counts) - known}")
        self.assertEqual(sum(counts.values()), 100)

        # Method integrity: scored rows are real 2xx pages; any 401/403/429 homepage must be excluded as blocked.
        for r in csv_rows:
            if r["status"] == "audited":
                self.assertTrue(200 <= int(r["http_status"]) < 300, f"{r['domain']} audited with HTTP {r['http_status']}")
            if int(r["http_status"] or 0) in (401, 403, 429):
                self.assertEqual(r["status"], "blocked_by_waf_or_captcha", r["domain"])
            if r["status"] != "audited":
                self.assertEqual(r["ai_readiness_score_100"], "0")
                self.assertEqual(r["llms_txt_present"], "", f"{r['domain']} must not claim llms.txt state")
            # Never show allow-all for hosts whose robots.txt was not actually read / authoritatively absent.
            if r["bots_allowed_count"] != "":
                self.assertIn(
                    r["robots_http_status"], ("200", "404", "410"), f"{r['domain']} shows bot policy without verified robots"
                )
            else:
                self.assertTrue(all(r[f"allow_{bot}"] == "" for bot in AI_BOTS), r["domain"])
        # Local-environment artefacts must not be reported as site outcomes (clean DoH DNS run).
        for r in csv_rows:
            self.assertFalse(
                r["status"] == "ssrf_blocked" and r["domain"] in {"bbc.com", "medium.com"},
                f"{r['domain']} still tainted by local DNS sinkhole",
            )

        avg_score = round(sum(int(r["ai_readiness_score_100"]) for r in audited) / len(audited), 1)
        llms_cnt = sum(1 for r in audited if r["llms_txt_present"] == "True")
        md_cnt = sum(1 for r in audited if r["accept_markdown_supported"] == "True")

        md_text = md_path.read_text(encoding="utf-8")
        self.assertIn(APIFY_STORE_URL, md_text)
        self.assertIn("BENCHMARK_2026.csv", md_text)
        self.assertIn("sitemap_requests_attempted = 0", md_text)
        self.assertIn("`<= 1 req/s/host`", md_text)
        self.assertIn(f"Complete {len(csv_fieldnames())}-column raw output", md_text)
        self.assertIn(f"**{avg_score} / 100**", md_text)
        self.assertIn(f"`{llms_cnt} / {len(audited)}`", md_text)
        self.assertIn(f"`{md_cnt} / {len(audited)}`", md_text)
        self.assertIn("Cohort & Limitations", md_text)
        self.assertIn("not a traffic-ranked", md_text.lower().replace("**", ""))
        self.assertIn("DNS-over-HTTPS", md_text)
        for row in csv_rows:
            self.assertIn(f"`{row['domain']}`", md_text)

        readme_text = readme_path.read_text(encoding="utf-8")
        self.assertIn("BENCHMARK_2026.md", readme_text)
        self.assertIn("BENCHMARK_2026.csv", readme_text)
        self.assertIn("curated", readme_text.lower())
        self.assertIn(f"{avg_score} / 100", readme_text)


if __name__ == "__main__":
    unittest.main()
