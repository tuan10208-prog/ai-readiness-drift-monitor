#!/usr/bin/env python3
"""Local ($0) AI-Readiness 2026 Benchmark Runner & Report Generator (100 curated tech/AI/web domains).

The cohort is a hand-curated list of 100 domains (10 categories x 10), NOT a traffic-ranked top-100 such as
Tranco or CrUX. Aggregates describe this curated cohort only and must not be generalised to the web at large.

Audits 100 public domains using `src.engine` (pure-HTTP, zero sitemap crawling):
- Requests ONLY each domain's homepage (`/`), `/robots.txt`, `/llms.txt` (with
  `/.well-known/llms.txt` fallback), and an `Accept: text/markdown` probe on `/`.
- Uses an explicit, identifying `User-Agent`.
- Enforces `<= 1 req/s/host` (`min_interval_secs >= 1.05s` across threads & redirects).
- Strictly respects WAF/CAPTCHA/bot walls (`status = "blocked_by_waf_or_captcha"`, zero bypass); blocked,
  environment-error and non-2xx rows are excluded from every score statistic.
- Resolves DNS through DNS-over-HTTPS by default (`--dns doh`) so a sinkholing local resolver cannot taint results.
- Exports empirical measurements to `BENCHMARK_2026.csv` and `BENCHMARK_2026.md`.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import inspect
import ipaddress
import json
from pathlib import Path
import re
import socket
import statistics
import threading
import time
from typing import Any
import urllib.parse
import urllib.request

from . import engine as _engine
from .engine import (
    AI_BOTS,
    AI_BOT_CATEGORIES,
    HostBootstrapCache,
    __version__,
    _normalize_url,
    audit_single_url,
    audit_urls_concurrent,
    default_http_fetcher,
)

APIFY_STORE_URL = "https://apify.com/aurelia-labs/ai-readiness-drift-monitor"
APIFY_REMOTE_MCP_URL = "https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor"
GITHUB_REPO_URL = "https://github.com/tuan10208-prog/ai-readiness-drift-monitor"

BENCHMARK_USER_AGENT = (
    f"AureliaAIReadinessAuditor/{__version__} "
    "(+https://github.com/tuan10208-prog/ai-readiness-drift-monitor; top100-benchmark-2026)"
)

DEFAULT_MIN_INTERVAL_SECS = 1.05
DEFAULT_MAX_WORKERS = 8
DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"

# Row statuses. Only `audited` rows enter the scored cohort; every other status is reported but excluded.
STATUS_AUDITED = "audited"
STATUS_WAF = "blocked_by_waf_or_captcha"
STATUS_NETWORK_ERROR = "network_error"
STATUS_SSRF = "ssrf_blocked"
STATUS_ENV_ERROR = "environment_error"
STATUS_HTTP_ERROR = "http_error"

# RFC 9309 s2.3.1: 2xx = parse; 4xx = "unavailable" (allow all). 404/410 are the unambiguous "no robots.txt" answers.
_ROBOTS_VERIFIED_STATUSES = frozenset({200, 404, 410})


@dataclass(frozen=True)
class BenchmarkTarget:
    """Single public domain target and industry category for the Top-100 benchmark."""

    url: str
    category: str


TOP_100_BENCHMARK_TARGETS: tuple[BenchmarkTarget, ...] = (
    # 1. AI Labs & Foundation Models (10)
    BenchmarkTarget("https://openai.com", "AI Labs & Models"),
    BenchmarkTarget("https://anthropic.com", "AI Labs & Models"),
    BenchmarkTarget("https://deepmind.google", "AI Labs & Models"),
    BenchmarkTarget("https://huggingface.co", "AI Labs & Models"),
    BenchmarkTarget("https://mistral.ai", "AI Labs & Models"),
    BenchmarkTarget("https://cohere.com", "AI Labs & Models"),
    BenchmarkTarget("https://perplexity.ai", "AI Labs & Models"),
    BenchmarkTarget("https://x.ai", "AI Labs & Models"),
    BenchmarkTarget("https://replicate.com", "AI Labs & Models"),
    BenchmarkTarget("https://together.ai", "AI Labs & Models"),
    # 2. AI Engineering & Agent Platforms (10)
    BenchmarkTarget("https://langchain.com", "AI Dev & Agents"),
    BenchmarkTarget("https://llamaindex.ai", "AI Dev & Agents"),
    BenchmarkTarget("https://modelcontextprotocol.io", "AI Dev & Agents"),
    BenchmarkTarget("https://cursor.com", "AI Dev & Agents"),
    BenchmarkTarget("https://replit.com", "AI Dev & Agents"),
    BenchmarkTarget("https://ollama.com", "AI Dev & Agents"),
    BenchmarkTarget("https://lovable.dev", "AI Dev & Agents"),
    BenchmarkTarget("https://bolt.new", "AI Dev & Agents"),
    BenchmarkTarget("https://antigravity.google", "AI Dev & Agents"),
    BenchmarkTarget("https://dify.ai", "AI Dev & Agents"),
    # 3. Cloud & Edge Infrastructure (10)
    BenchmarkTarget("https://aws.amazon.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://cloud.google.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://azure.microsoft.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://cloudflare.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://vercel.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://netlify.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://fly.io", "Cloud & Edge Infra"),
    BenchmarkTarget("https://render.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://railway.com", "Cloud & Edge Infra"),
    BenchmarkTarget("https://digitalocean.com", "Cloud & Edge Infra"),
    # 4. Languages & Web Framework Docs (10)
    BenchmarkTarget("https://docs.python.org", "Docs & Frameworks"),
    BenchmarkTarget("https://nodejs.org", "Docs & Frameworks"),
    BenchmarkTarget("https://react.dev", "Docs & Frameworks"),
    BenchmarkTarget("https://nextjs.org", "Docs & Frameworks"),
    BenchmarkTarget("https://vuejs.org", "Docs & Frameworks"),
    BenchmarkTarget("https://svelte.dev", "Docs & Frameworks"),
    BenchmarkTarget("https://astro.build", "Docs & Frameworks"),
    BenchmarkTarget("https://go.dev", "Docs & Frameworks"),
    BenchmarkTarget("https://rust-lang.org", "Docs & Frameworks"),
    BenchmarkTarget("https://typescriptlang.org", "Docs & Frameworks"),
    # 5. Developer Platforms, Automation & Observability (10)
    BenchmarkTarget("https://github.com", "DevTools & APIs"),
    BenchmarkTarget("https://gitlab.com", "DevTools & APIs"),
    BenchmarkTarget("https://docs.apify.com", "DevTools & APIs"),
    BenchmarkTarget("https://n8n.io", "DevTools & APIs"),
    BenchmarkTarget("https://zapier.com", "DevTools & APIs"),
    BenchmarkTarget("https://docker.com", "DevTools & APIs"),
    BenchmarkTarget("https://kubernetes.io", "DevTools & APIs"),
    BenchmarkTarget("https://postman.com", "DevTools & APIs"),
    BenchmarkTarget("https://sentry.io", "DevTools & APIs"),
    BenchmarkTarget("https://datadoghq.com", "DevTools & APIs"),
    # 6. Databases, Auth & Backend Services (10)
    BenchmarkTarget("https://supabase.com", "Data & Auth SaaS"),
    BenchmarkTarget("https://neon.tech", "Data & Auth SaaS"),
    BenchmarkTarget("https://planetscale.com", "Data & Auth SaaS"),
    BenchmarkTarget("https://upstash.com", "Data & Auth SaaS"),
    BenchmarkTarget("https://mongodb.com", "Data & Auth SaaS"),
    BenchmarkTarget("https://redis.io", "Data & Auth SaaS"),
    BenchmarkTarget("https://elastic.co", "Data & Auth SaaS"),
    BenchmarkTarget("https://auth0.com", "Data & Auth SaaS"),
    BenchmarkTarget("https://clerk.com", "Data & Auth SaaS"),
    BenchmarkTarget("https://turso.tech", "Data & Auth SaaS"),
    # 7. Package Registries, Standards & Open Knowledge (10)
    BenchmarkTarget("https://pypi.org", "Registries & Standards"),
    BenchmarkTarget("https://npmjs.com", "Registries & Standards"),
    BenchmarkTarget("https://crates.io", "Registries & Standards"),
    BenchmarkTarget("https://rubygems.org", "Registries & Standards"),
    BenchmarkTarget("https://developer.mozilla.org", "Registries & Standards"),
    BenchmarkTarget("https://en.wikipedia.org", "Registries & Standards"),
    BenchmarkTarget("https://arxiv.org", "Registries & Standards"),
    BenchmarkTarget("https://w3.org", "Registries & Standards"),
    BenchmarkTarget("https://ietf.org", "Registries & Standards"),
    BenchmarkTarget("https://llmstxt.org", "Registries & Standards"),
    # 8. Fintech, Payments & Commerce (10)
    BenchmarkTarget("https://stripe.com", "Fintech & Commerce"),
    BenchmarkTarget("https://shopify.com", "Fintech & Commerce"),
    BenchmarkTarget("https://paypal.com", "Fintech & Commerce"),
    BenchmarkTarget("https://adyen.com", "Fintech & Commerce"),
    BenchmarkTarget("https://plaid.com", "Fintech & Commerce"),
    BenchmarkTarget("https://wise.com", "Fintech & Commerce"),
    BenchmarkTarget("https://squareup.com", "Fintech & Commerce"),
    BenchmarkTarget("https://coinbase.com", "Fintech & Commerce"),
    BenchmarkTarget("https://ramp.com", "Fintech & Commerce"),
    BenchmarkTarget("https://brex.com", "Fintech & Commerce"),
    # 9. B2B SaaS, Design & Product Analytics (10)
    BenchmarkTarget("https://notion.so", "B2B SaaS & Design"),
    BenchmarkTarget("https://linear.app", "B2B SaaS & Design"),
    BenchmarkTarget("https://figma.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://slack.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://atlassian.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://airtable.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://hubspot.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://intercom.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://resend.com", "B2B SaaS & Design"),
    BenchmarkTarget("https://posthog.com", "B2B SaaS & Design"),
    # 10. Tech Communities, Publishing & News Media (10)
    BenchmarkTarget("https://news.ycombinator.com", "Media & Communities"),
    BenchmarkTarget("https://stackoverflow.com", "Media & Communities"),
    BenchmarkTarget("https://dev.to", "Media & Communities"),
    BenchmarkTarget("https://medium.com", "Media & Communities"),
    BenchmarkTarget("https://substack.com", "Media & Communities"),
    BenchmarkTarget("https://techcrunch.com", "Media & Communities"),
    BenchmarkTarget("https://wired.com", "Media & Communities"),
    BenchmarkTarget("https://nytimes.com", "Media & Communities"),
    BenchmarkTarget("https://bbc.com", "Media & Communities"),
    BenchmarkTarget("https://reddit.com", "Media & Communities"),
)


# Honest alias: this is a curated cohort, not a traffic-ranked list. Kept `TOP_100_BENCHMARK_TARGETS` for compatibility.
CURATED_100_BENCHMARK_TARGETS = TOP_100_BENCHMARK_TARGETS


class DohResolver:
    """`socket.getaddrinfo`-compatible resolver backed by DNS-over-HTTPS (Cloudflare JSON API).

    Used so a sinkholing/filtering local resolver (e.g. a router answering `::1` for public domains) cannot
    contaminate site results. All answers still pass through the engine's SSRF guard (`ip.is_global`).
    """

    def __init__(
        self,
        doh_url: str = DEFAULT_DOH_URL,
        *,
        timeout: float = 8.0,
        opener: Callable[[urllib.request.Request, float], bytes] | None = None,
    ) -> None:
        self.doh_url = doh_url
        self.timeout = timeout
        self._opener = opener or self._default_opener
        self._lock = threading.Lock()
        self._cache: dict[str, list[tuple[int, str]]] = {}
        self.queries = 0

    @staticmethod
    def _default_opener(req: urllib.request.Request, timeout: float) -> bytes:
        with urllib.request.urlopen(req, timeout=timeout, context=_engine._SSL_CTX) as resp:  # noqa: S310 (https only)
            return resp.read(256_000)

    def _query(self, name: str, rtype: str, wanted: int) -> list[str]:
        qs = urllib.parse.urlencode({"name": name, "type": rtype})
        req = urllib.request.Request(
            f"{self.doh_url}?{qs}",
            headers={"Accept": "application/dns-json", "User-Agent": BENCHMARK_USER_AGENT},
        )
        with self._lock:
            self.queries += 1
        payload = json.loads(self._opener(req, self.timeout).decode("utf-8", errors="replace"))
        if int(payload.get("Status", 0)) not in (0,):
            return []
        return [str(a["data"]) for a in payload.get("Answer", []) if int(a.get("type", 0)) == wanted and a.get("data")]

    def resolve(self, host: str) -> list[tuple[int, str]]:
        key = host.lower().rstrip(".")
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            return cached
        out: list[tuple[int, str]] = [(socket.AF_INET, ip) for ip in self._query(key, "A", 1)]
        out.extend((socket.AF_INET6, ip) for ip in self._query(key, "AAAA", 28))
        with self._lock:
            self._cache[key] = out
        return out

    def __call__(self, host: str, port: Any, family: int = 0, socktype: int = 0, *args: Any, **kwargs: Any) -> list[Any]:
        port_i = int(port) if port is not None else 0
        results: list[Any] = []
        for fam, ip in self.resolve(str(host)):
            if family not in (0, fam):
                continue
            sockaddr: tuple[Any, ...] = (ip, port_i) if fam == socket.AF_INET else (ip, port_i, 0, 0)
            results.append((fam, socktype or socket.SOCK_STREAM, 6, "", sockaddr))
        if not results:
            raise socket.gaierror(f"DoH returned no A/AAAA records for {host}")
        return results


def _extract_host_key(url: str) -> str:
    parsed = urllib.parse.urlparse(_normalize_url(url))
    return (parsed.hostname or "").strip().lower().rstrip(".")


class PerHostRateLimiter:
    """Thread-safe per-host rate limiter guaranteeing `<= 1 / min_interval_secs` req/s/host."""

    def __init__(
        self,
        min_interval_secs: float = DEFAULT_MIN_INTERVAL_SECS,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if min_interval_secs < 0:
            raise ValueError("min_interval_secs must be non-negative")
        self._min_interval = float(min_interval_secs)
        self._clock = clock
        self._sleep = sleep_fn
        self._registry_lock = threading.Lock()
        self._host_locks: dict[str, threading.Lock] = {}
        self._last_request_at: dict[str, float] = {}
        self._request_timestamps: dict[str, list[float]] = {}

    @property
    def min_interval_secs(self) -> float:
        return self._min_interval

    def wait_for_url(self, url: str) -> None:
        """Block until `min_interval_secs` have elapsed since the previous request to `url`'s host."""
        host = _extract_host_key(url)
        with self._registry_lock:
            host_lock = self._host_locks.get(host)
            if host_lock is None:
                host_lock = threading.Lock()
                self._host_locks[host] = host_lock

        with host_lock:
            last = self._last_request_at.get(host)
            if last is not None and self._min_interval > 0:
                while True:
                    now = self._clock()
                    remaining = self._min_interval - (now - last)
                    if remaining <= 1e-6:
                        break
                    self._sleep(remaining)
                    if self._clock() <= now:
                        # Defensive exit if a mock clock fails to advance during sleep
                        break
            ts = self._clock()
            self._last_request_at[host] = ts
            with self._registry_lock:
                self._request_timestamps.setdefault(host, []).append(ts)

    def snapshot_stats(self) -> dict[str, Any]:
        """Return observed rate-limiting telemetry across all contacted hosts."""
        with self._registry_lock:
            copied = {h: list(times) for h, times in self._request_timestamps.items()}

        total_requests = sum(len(times) for times in copied.values())
        all_intervals: list[float] = []
        multi_request_hosts = 0
        for times in copied.values():
            if len(times) >= 2:
                multi_request_hosts += 1
                for t1, t2 in zip(times, times[1:]):
                    all_intervals.append(t2 - t1)

        min_interval = min(all_intervals) if all_intervals else None
        max_rps = (1.0 / min_interval) if (min_interval is not None and min_interval > 0) else None
        return {
            "configured_min_interval_secs": self._min_interval,
            "total_requests": total_requests,
            "unique_hosts_contacted": len(copied),
            "multi_request_hosts": multi_request_hosts,
            "min_interval_observed_secs": round(min_interval, 4) if min_interval is not None else None,
            "max_rps_observed_per_host": round(max_rps, 4) if max_rps is not None else None,
        }


def _supports_param(fn: Callable[..., Any], param_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if name == param_name or param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


class RateLimitedHttpFetcher:
    """Identifying, sitemap-free, `<= 1 req/s/host` HTTP fetcher wrapper for benchmarking."""

    def __init__(
        self,
        *,
        rate_limiter: PerHostRateLimiter,
        user_agent: str = BENCHMARK_USER_AGENT,
        base_fetcher: Callable[..., tuple[int, dict[str, str], str]] = default_http_fetcher,
        max_redirects: int = 3,
    ) -> None:
        self.rate_limiter = rate_limiter
        self.user_agent = user_agent
        self.base_fetcher = base_fetcher
        self.max_redirects = max_redirects
        self._lock = threading.Lock()
        self._sitemap_attempts = 0
        self._accept_markdown_probes = 0
        self._robots_requests = 0
        self._llms_requests = 0
        self._homepage_requests = 0

    def telemetry(self) -> dict[str, Any]:
        with self._lock:
            return {
                "user_agent": self.user_agent,
                "sitemap_requests_attempted": self._sitemap_attempts,
                "robots_requests": self._robots_requests,
                "llms_requests": self._llms_requests,
                "homepage_requests": self._homepage_requests,
                "accept_markdown_probes": self._accept_markdown_probes,
                **self.rate_limiter.snapshot_stats(),
            }

    def __call__(
        self,
        url: str,
        timeout: float = 10.0,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        parsed = urllib.parse.urlparse(_normalize_url(url))
        path_low = (parsed.path or "").lower()
        if "sitemap" in path_low or path_low.endswith(".xml"):
            with self._lock:
                self._sitemap_attempts += 1
            raise ValueError(f"Sitemap or XML crawl disallowed in Top-100 benchmark: {url}")

        merged_headers: dict[str, str] = {"User-Agent": self.user_agent}
        is_accept_md = False
        if headers:
            for k, v in headers.items():
                if k.lower() == "user-agent":
                    continue
                if k.lower() == "accept" and "text/markdown" in v.lower():
                    is_accept_md = True
                merged_headers[k] = v

        with self._lock:
            if path_low == "/robots.txt":
                self._robots_requests += 1
            elif path_low in ("/llms.txt", "/.well-known/llms.txt"):
                self._llms_requests += 1
            elif is_accept_md:
                self._accept_markdown_probes += 1
            else:
                self._homepage_requests += 1

        if _supports_param(self.base_fetcher, "on_before_request"):
            kwargs: dict[str, Any] = {
                "headers": merged_headers,
                "on_before_request": self.rate_limiter.wait_for_url,
            }
            if _supports_param(self.base_fetcher, "max_redirects"):
                kwargs["max_redirects"] = self.max_redirects
            return self.base_fetcher(url, timeout, **kwargs)

        self.rate_limiter.wait_for_url(url)
        if _supports_param(self.base_fetcher, "headers"):
            return self.base_fetcher(url, timeout, headers=merged_headers)
        return self.base_fetcher(url, timeout)


def _clean_single_line(text: Any, max_len: int = 200) -> str:
    cleaned = re.sub(r"\s+", " ", str(text or "")).strip()
    return cleaned[:max_len]


def _sort_benchmark_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort audited domains by score descending, followed by WAF-blocked and error rows."""
    status_order = {
        STATUS_AUDITED: 0,
        STATUS_WAF: 1,
        STATUS_HTTP_ERROR: 2,
        STATUS_NETWORK_ERROR: 3,
        STATUS_SSRF: 4,
        STATUS_ENV_ERROR: 5,
    }

    def _key(row: dict[str, Any]) -> tuple[int, int, int, int, int, str]:
        st = str(row.get("status") or "")
        bots_cnt = int(row["bots_allowed_count"]) if row.get("bots_allowed_count") != "" else -1
        llms_valid = 1 if row.get("llms_txt_valid_spec") is True else 0
        tokens = int(row["estimated_llm_tokens"]) if row.get("estimated_llm_tokens") != "" else -1
        return (
            status_order.get(st, 9),
            -int(row.get("ai_readiness_score_100") or 0),
            -llms_valid,
            -bots_cnt,
            -tokens,
            str(row.get("domain") or ""),
        )

    ordered = sorted(rows, key=_key)
    ranked: list[dict[str, Any]] = []
    for idx, row in enumerate(ordered, start=1):
        ranked.append({"rank": idx, **row})
    return ranked


_ENV_ERROR_NOTE = (
    "Local-network artefact, not a site result: excluded from all statistics."
)


def detect_local_dns_filtering(
    host: str,
    system_resolver: Callable[..., Any] | None = None,
) -> str:
    """Return the non-public IP the *system* resolver answers for a public `host` ("" when none).

    A public domain that the local resolver maps to loopback/private/unspecified space is being sinkholed by the
    measuring network (router/ISP/parental filter/hosts file). One DNS lookup only; no request reaches the site.
    """
    resolver = system_resolver or socket.getaddrinfo
    try:
        infos = resolver(host, 443, 0, socket.SOCK_STREAM)
    except OSError:
        return ""
    for info in infos:
        ip_str = str(info[4][0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if not _engine._is_global_public_ip(ip_obj):
            return ip_str
    return ""


def _robots_policy_verified(result: dict[str, Any]) -> bool:
    """True only when robots.txt was actually read (200) or authoritatively absent (404/410).

    A WAF-blocked or unreachable robots.txt means the allow/deny matrix would be an unverified allow-all default.
    """
    if bool(result.get("robots_txt_present")):
        return True
    return int(result.get("robots_http_status") or 0) in _ROBOTS_VERIFIED_STATUSES


def classify_status(result: dict[str, Any], *, dns_mode: str = "doh", local_dns_filter_ip: str = "") -> str:
    """Map an engine result to a benchmark row status.

    Only `audited` (a real 2xx homepage) enters the scored cohort. Statuses:
    - `blocked_by_waf_or_captcha`: bot wall / 401 / 403 / 429 (never bypassed, never scored)
    - `environment_error`: local-network artefact (the local resolver sinkholes the name to a non-public IP and the
      site was unreachable / the system resolver answered non-public in `--dns system` mode)
    - `http_error`: homepage answered with a non-2xx, non-bot-wall status (e.g. 404/5xx)
    - `network_error` / `ssrf_blocked`: connection/TLS failure or genuinely non-public DNS answer (site outcome)
    """
    status = str(result.get("status") or "unknown")
    if status in (STATUS_NETWORK_ERROR, STATUS_SSRF) and local_dns_filter_ip:
        return STATUS_ENV_ERROR
    if status == STATUS_SSRF and dns_mode != "doh":
        if str(result.get("error") or "").startswith(("Blocked non-public IP:", "DNS resolution failed")):
            return STATUS_ENV_ERROR
    if status == STATUS_AUDITED:
        http_status = int(result.get("http_status") or 0)
        if not 200 <= http_status < 300:
            return STATUS_HTTP_ERROR
    return status


def flatten_audit_result(
    target: BenchmarkTarget,
    result: dict[str, Any],
    *,
    dns_mode: str = "doh",
    local_dns_filter_ip: str = "",
) -> dict[str, Any]:
    """Flatten a single `audit_single_url` dict into a uniform CSV/report row.

    Per-bot allow/deny columns are populated only when robots.txt policy was truly verified, so blocked or
    unreachable hosts never masquerade as `20/20 allowed`.
    """
    status = classify_status(result, dns_mode=dns_mode, local_dns_filter_ip=local_dns_filter_ip)
    engine_status = str(result.get("status") or "unknown")
    bots_map = result.get("ai_bots_allowed")
    robots_verified = _robots_policy_verified(result)
    has_bots = (
        engine_status in (STATUS_AUDITED, STATUS_WAF)
        and robots_verified
        and isinstance(bots_map, dict)
        and len(bots_map) > 0
    )
    bots_allowed_cnt: int | str = sum(1 for b in AI_BOTS if bots_map.get(b)) if has_bots else ""  # type: ignore[union-attr]

    llms_obj = result.get("llms_txt") if isinstance(result.get("llms_txt"), dict) else {}
    am_obj = result.get("accept_markdown") if isinstance(result.get("accept_markdown"), dict) else {}
    meta_obj = result.get("raw_html_metadata") if isinstance(result.get("raw_html_metadata"), dict) else {}

    is_audited = status == STATUS_AUDITED
    # llms.txt is never probed for WAF-blocked hosts, so leave it unknown instead of claiming "False".
    llms_present = bool(llms_obj.get("present")) if is_audited else ""

    note = result.get("error") or result.get("note") or ""
    if status == STATUS_ENV_ERROR:
        if local_dns_filter_ip:
            detail = (
                f"The measuring network's DNS sinkholes this public domain (system resolver answers {local_dns_filter_ip}); "
                f"clean-DNS fetch failed with: {result.get('error')}"
            )
        else:
            detail = f"System resolver said: {result.get('error')}"
        note = f"{_ENV_ERROR_NOTE} {detail}"
    elif status == STATUS_HTTP_ERROR:
        note = f"Homepage returned HTTP {result.get('http_status')} (not 2xx, not a bot wall); excluded from scores."
    elif is_audited and not robots_verified:
        note = (
            f"robots.txt unreachable/blocked (HTTP {int(result.get('robots_http_status') or 0)}); "
            "per-bot policy not verified."
        )

    row: dict[str, Any] = {
        "url": str(result.get("url") or target.url),
        "domain": str(result.get("domain") or _extract_host_key(target.url)),
        "category": target.category,
        "checked_at_utc": str(result.get("checked_at") or ""),
        "status": status,
        "http_status": int(result.get("http_status") or 0),
        "ai_readiness_score_100": int(result.get("ai_readiness_score_100") or 0) if is_audited else 0,
        "robots_txt_present": bool(result.get("robots_txt_present")) if "robots_txt_present" in result else "",
        "robots_http_status": int(result.get("robots_http_status") or 0) if "robots_http_status" in result else "",
        "bots_allowed_count": bots_allowed_cnt,
        "bots_total_checked": len(AI_BOTS) if has_bots else 0,
    }
    for bot in AI_BOTS:
        row[f"allow_{bot}"] = bool(bots_map.get(bot)) if (has_bots and bot in bots_map) else ""

    row.update(
        {
            "llms_txt_present": llms_present,
            "llms_txt_valid_spec": bool(llms_obj.get("valid_spec")) if is_audited else "",
            "llms_txt_location": str(llms_obj.get("location") or "") if is_audited else "",
            "llms_txt_links_count": int(llms_obj.get("markdown_links_count") or 0) if is_audited else "",
            "accept_markdown_checked": bool(am_obj.get("checked")) if is_audited else "",
            "accept_markdown_supported": bool(am_obj.get("supported")) if (is_audited and am_obj.get("checked")) else "",
            "accept_markdown_tokens": (
                am_obj.get("x_markdown_tokens")
                if (is_audited and am_obj.get("x_markdown_tokens") is not None)
                else ""
            ),
            "accept_markdown_vary": bool(am_obj.get("vary_accept")) if (is_audited and am_obj.get("checked")) else "",
            "noai_directive_active": bool(result.get("noai_directive_active")) if is_audited else "",
            "js_only_empty_shell_warning": (
                bool(meta_obj.get("js_only_empty_shell_warning")) if is_audited else ""
            ),
            "json_ld_types": ";".join(str(x) for x in (meta_obj.get("json_ld_types") or [])) if is_audited else "",
            "h1_h3_count": int(meta_obj.get("h1_h3_count") or 0) if is_audited else "",
            "clean_markdown_chars": len(str(result.get("clean_markdown") or "")) if is_audited else "",
            "estimated_llm_tokens": int(result.get("estimated_llm_tokens") or 0) if is_audited else "",
            "title": _clean_single_line(meta_obj.get("title"), max_len=160) if is_audited else "",
            "snapshot_sha256": str(result.get("snapshot_sha256") or ""),
            "error_or_note": _clean_single_line(note, max_len=360),
        }
    )
    return row


def csv_fieldnames() -> list[str]:
    """Return ordered column names for `BENCHMARK_2026.csv`."""
    cols = [
        "rank",
        "url",
        "domain",
        "category",
        "checked_at_utc",
        "status",
        "http_status",
        "ai_readiness_score_100",
        "robots_txt_present",
        "robots_http_status",
        "bots_allowed_count",
        "bots_total_checked",
    ]
    cols.extend(f"allow_{bot}" for bot in AI_BOTS)
    cols.extend(
        [
            "llms_txt_present",
            "llms_txt_valid_spec",
            "llms_txt_location",
            "llms_txt_links_count",
            "accept_markdown_checked",
            "accept_markdown_supported",
            "accept_markdown_tokens",
            "accept_markdown_vary",
            "noai_directive_active",
            "js_only_empty_shell_warning",
            "json_ld_types",
            "h1_h3_count",
            "clean_markdown_chars",
            "estimated_llm_tokens",
            "title",
            "snapshot_sha256",
            "error_or_note",
        ]
    )
    return cols


def write_benchmark_csv(csv_path: Path, rows: Sequence[dict[str, Any]]) -> None:
    """Write ranked benchmark rows to UTF-8 CSV without extra blank lines."""
    fields = csv_fieldnames()
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _pct(part: int, whole: int) -> str:
    if whole <= 0:
        return "0.0%"
    return f"{(100.0 * part / whole):.1f}%"


def compute_benchmark_summary(
    rows: Sequence[dict[str, Any]],
    *,
    started_at_utc: str,
    finished_at_utc: str,
    duration_secs: float,
    telemetry: dict[str, Any],
) -> dict[str, Any]:
    """Compute strictly observed aggregate statistics from real benchmark rows."""
    total = len(rows)
    audited = [r for r in rows if r.get("status") == STATUS_AUDITED]
    waf_blocked = [r for r in rows if r.get("status") == STATUS_WAF]
    net_errors = [r for r in rows if r.get("status") == STATUS_NETWORK_ERROR]
    ssrf_blocked = [r for r in rows if r.get("status") == STATUS_SSRF]
    env_errors = [r for r in rows if r.get("status") == STATUS_ENV_ERROR]
    http_errors = [r for r in rows if r.get("status") == STATUS_HTTP_ERROR]
    robots_unverified = sum(1 for r in audited if r.get("bots_allowed_count") == "")

    scores = [int(r["ai_readiness_score_100"]) for r in audited]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    median_score = round(float(statistics.median(scores)), 1) if scores else 0.0
    min_score = min(scores) if scores else 0
    max_score = max(scores) if scores else 0

    buckets = {
        "90-100": sum(1 for s in scores if s >= 90),
        "75-89": sum(1 for s in scores if 75 <= s <= 89),
        "50-74": sum(1 for s in scores if 50 <= s <= 74),
        "0-49": sum(1 for s in scores if s < 50),
    }

    http_2xx = sum(1 for r in audited if 200 <= int(r.get("http_status") or 0) < 300)
    robots_present = sum(1 for r in audited if r.get("robots_txt_present") is True)
    llms_present = sum(1 for r in audited if r.get("llms_txt_present") is True)
    llms_valid = sum(1 for r in audited if r.get("llms_txt_valid_spec") is True)
    llms_root = sum(1 for r in audited if r.get("llms_txt_location") == "/llms.txt")
    llms_well_known = sum(1 for r in audited if r.get("llms_txt_location") == "/.well-known/llms.txt")
    accept_md_checked = sum(1 for r in audited if r.get("accept_markdown_checked") is True)
    accept_md_supported = sum(1 for r in audited if r.get("accept_markdown_supported") is True)
    empty_shells = sum(1 for r in audited if r.get("js_only_empty_shell_warning") is True)
    json_ld_present = sum(1 for r in audited if bool(r.get("json_ld_types")))
    noai_active = sum(1 for r in audited if r.get("noai_directive_active") is True)

    bot_stats: list[dict[str, Any]] = []
    category_for_bot = {
        bot: cat_name for cat_name, cat_bots in AI_BOT_CATEGORIES.items() for bot in cat_bots
    }
    for bot in AI_BOTS:
        key = f"allow_{bot}"
        allowed_aud = sum(1 for r in audited if r.get(key) is True)
        blocked_aud = sum(1 for r in audited if r.get(key) is False)
        total_eval = allowed_aud + blocked_aud
        bot_stats.append(
            {
                "bot": bot,
                "category": category_for_bot.get(bot, "Other"),
                "allowed": allowed_aud,
                "blocked": blocked_aud,
                "evaluated": total_eval,
                "allow_pct": _pct(allowed_aud, total_eval),
            }
        )

    categories_order: list[str] = []
    for r in rows:
        cat = str(r.get("category") or "Other")
        if cat not in categories_order:
            categories_order.append(cat)

    category_stats: list[dict[str, Any]] = []
    for cat in categories_order:
        c_rows = [r for r in rows if r.get("category") == cat]
        c_aud = [r for r in c_rows if r.get("status") == STATUS_AUDITED]
        c_waf = sum(1 for r in c_rows if r.get("status") == STATUS_WAF)
        c_err = sum(1 for r in c_rows if r.get("status") == STATUS_NETWORK_ERROR)
        c_ssrf = sum(1 for r in c_rows if r.get("status") == STATUS_SSRF)
        c_other = sum(1 for r in c_rows if r.get("status") in (STATUS_ENV_ERROR, STATUS_HTTP_ERROR))
        c_scores = [int(r["ai_readiness_score_100"]) for r in c_aud]
        c_llms = sum(1 for r in c_aud if r.get("llms_txt_present") is True)
        c_md = sum(1 for r in c_aud if r.get("accept_markdown_supported") is True)
        category_stats.append(
            {
                "category": cat,
                "total": len(c_rows),
                "audited": len(c_aud),
                "waf_blocked": c_waf,
                "network_errors": c_err,
                "ssrf_blocked": c_ssrf,
                "other_excluded": c_other,
                "avg_score": round(sum(c_scores) / len(c_scores), 1) if c_scores else None,
                "llms_txt_present": c_llms,
                "accept_md_supported": c_md,
            }
        )

    return {
        "started_at_utc": started_at_utc,
        "finished_at_utc": finished_at_utc,
        "duration_secs": round(duration_secs, 2),
        "total_domains": total,
        "audited_count": len(audited),
        "waf_blocked_count": len(waf_blocked),
        "network_error_count": len(net_errors),
        "ssrf_blocked_count": len(ssrf_blocked),
        "environment_error_count": len(env_errors),
        "http_error_count": len(http_errors),
        "excluded_count": total - len(audited),
        "robots_unverified_count": robots_unverified,
        "avg_score": avg_score,
        "median_score": median_score,
        "min_score": min_score,
        "max_score": max_score,
        "score_buckets": buckets,
        "http_2xx_count": http_2xx,
        "robots_present_count": robots_present,
        "llms_present_count": llms_present,
        "llms_valid_count": llms_valid,
        "llms_root_count": llms_root,
        "llms_well_known_count": llms_well_known,
        "accept_md_checked_count": accept_md_checked,
        "accept_md_supported_count": accept_md_supported,
        "empty_shell_count": empty_shells,
        "json_ld_count": json_ld_present,
        "noai_active_count": noai_active,
        "bot_stats": bot_stats,
        "category_stats": category_stats,
        "telemetry": telemetry,
    }


def build_benchmark_markdown(
    rows: Sequence[dict[str, Any]],
    summary: dict[str, Any],
    *,
    csv_filename: str = "BENCHMARK_2026.csv",
) -> str:
    """Render `BENCHMARK_2026.md` strictly from real measured rows and summary telemetry."""
    total = int(summary["total_domains"])
    aud_n = int(summary["audited_count"])
    waf_n = int(summary["waf_blocked_count"])
    net_n = int(summary["network_error_count"])
    ssrf_n = int(summary["ssrf_blocked_count"])
    env_n = int(summary.get("environment_error_count", 0))
    http_n = int(summary.get("http_error_count", 0))
    excluded_n = int(summary.get("excluded_count", total - aud_n))
    tel = summary.get("telemetry") or {}
    buckets = summary["score_buckets"]
    dns_mode = str(tel.get("dns_mode") or "system")
    n_categories = len({r.get("category") for r in rows})

    min_obs = tel.get("min_interval_observed_secs")
    max_rps = tel.get("max_rps_observed_per_host")
    rate_obs_str = (
        f"`{min_obs}s` min interval (`<= {max_rps} req/s/host`)"
        if min_obs is not None and max_rps is not None
        else "`<= 1.0 req/s/host`"
    )
    if dns_mode == "doh":
        dns_str = (
            f"DNS-over-HTTPS (`{tel.get('doh_url', DEFAULT_DOH_URL)}`, `{tel.get('doh_queries', 0)}` queries) — "
            "the local OS resolver was NOT used, so a sinkholing router/ISP resolver cannot taint results"
        )
    else:
        dns_str = (
            "System resolver (`--dns system`). Domains the local resolver answered with a loopback/private address "
            "are labelled `environment_error` and excluded"
        )

    lines: list[str] = [
        "# AI-Readiness Benchmark 2026: 100 Curated Tech, AI & Web Domains",
        "",
        (
            f"> Empirical pure-HTTP audit of a **hand-curated cohort of {total} public domains** "
            f"({aud_n} scored, {excluded_n} excluded — see below) measured locally (`$0` cloud spend) with "
            f"[**AI-Readiness Drift Monitor (`v{__version__}`)**]({APIFY_STORE_URL}) — evaluating raw non-JS HTML, "
            "`robots.txt` policies across 20 AI crawlers, `/llms.txt` (`/.well-known/llms.txt`), and `Accept: text/markdown` negotiation."
        ),
        "",
        "> [!IMPORTANT]",
        "> **This is not a traffic-ranked Top-100 (not Tranco / CrUX / Similarweb).** The cohort skews heavily toward "
        "developer-, AI- and infrastructure-oriented sites, so the averages below describe *this curated cohort only* "
        "and must **not** be read as figures for the web at large. See [Cohort & Limitations](#1-cohort--limitations).",
        "",
        f"**Raw Dataset:** [`{csv_filename}`](./{csv_filename}) | "
        f"**Disclosure:** published by the maker of the tool used, who also sells the hosted version: "
        f"[Apify Store (`aurelia-labs/ai-readiness-drift-monitor`)]({APIFY_STORE_URL}) | "
        f"**Remote MCP:** [`mcp.apify.com`]({APIFY_REMOTE_MCP_URL})",
        "",
        "---",
        "",
        "## 1. Cohort & Limitations",
        "",
        f"- **Curated, not ranked.** The {total} domains were chosen by the authors ({n_categories} categories x 10: AI labs, "
        "AI dev/agent platforms, cloud/edge, language & framework docs, devtools, data/auth SaaS, registries & standards, "
        "fintech, B2B SaaS, media/communities). Inclusion was not determined by traffic rank, and the list is "
        "biased toward sites that care about developers and AI. Expect higher `llms.txt` and AI-crawler-friendly rates here "
        "than on a random or traffic-weighted sample of the web.",
        f"- **Small samples.** Per-category cells have at most 10 domains (fewer after exclusions); treat category averages as anecdotal, "
        f"not statistically significant. Overall percentages use only the **{aud_n} scored domains** as denominator.",
        f"- **Survivorship bias from exclusions.** `{excluded_n}` of `{total}` domains are excluded from every score statistic "
        f"(WAF/bot wall: `{waf_n}`, network/TLS error: `{net_n}`, non-public DNS answer: `{ssrf_n}`, environment error: `{env_n}`, "
        f"non-2xx homepage: `{http_n}`). Bot-walled sites are exactly the most crawler-restrictive ones, so excluding them "
        "most likely biases the scored averages **upward** (more AI-friendly than reality).",
        "- **Single snapshot, single vantage point.** One run from one machine/IP with one identifying `User-Agent`; "
        "WAF decisions can differ by IP reputation, geography and time. Re-runs may differ.",
        "- **Homepage only, no JavaScript.** Only `/`, `/robots.txt`, `/llms.txt` (+ `/.well-known/llms.txt`) and one "
        "`Accept: text/markdown` probe are requested; no sitemap or deep pages. Client-rendered sites are measured the way a non-JS AI crawler sees them.",
        "- **`robots.txt` semantics.** Evaluated with Python's `urllib.robotparser` for 20 named AI user-agents. "
        "A missing `robots.txt` (HTTP 404/410) means *no restrictions* (RFC 9309). If `robots.txt` was unreachable or itself blocked, "
        "the per-bot columns are left **empty** (never reported as allowed). A `robots.txt` `Allow` is a policy signal, not proof the bot is accepted at the network edge.",
        "- **The score is a heuristic.** `0–100` rubric defined below by this tool's author; it is not an industry standard and "
        "weights are arbitrary. Use the raw signals (`llms.txt`, bot policy, `Accept: text/markdown`) for decisions.",
        "",
        "---",
        "",
        "## 2. Measurement Date & Methodology",
        "",
        "| Parameter | Measured / Enforced Value |",
        "|---|---|",
        f"| **Measurement Window (UTC)** | `{summary['started_at_utc']}` to `{summary['finished_at_utc']}` (`{summary['duration_secs']}s` elapsed) |",
        f"| **Engine & Mode** | `src.engine` `v{__version__}` (Pure-HTTP, 256MB-class memory envelope, zero headless browser) |",
        f"| **Cohort Scope** | `{total}` unique, hand-curated public domains across `{n_categories}` categories (`10` domains per category); **not traffic-ranked** |",
        "| **URLs Probed per Domain** | Homepage (`/`), `/robots.txt`, `/llms.txt` (with `/.well-known/llms.txt` fallback), and `Accept: text/markdown` header probe on `/` |",
        f"| **Sitemap Crawling** | **Disabled** (`sitemap_requests_attempted = {tel.get('sitemap_requests_attempted', 0)}`) |",
        f"| **User-Agent** | `{tel.get('user_agent', BENCHMARK_USER_AGENT)}` |",
        f"| **Rate Limit Policy** | `<= 1 req/s/host` (`min_interval = {tel.get('configured_min_interval_secs', DEFAULT_MIN_INTERVAL_SECS)}s`, `max_per_host = 1`, `max_workers = {DEFAULT_MAX_WORKERS}`) |",
        f"| **Observed Request Telemetry** | `{tel.get('total_requests', 0)}` HTTP hops across `{tel.get('unique_hosts_contacted', 0)}` hosts; {rate_obs_str} |",
        f"| **DNS Resolution** | {dns_str} |",
        "| **WAF / Bot-Wall Ethics** | Zero bypass, zero retries. Any homepage `401` / `403` / `429` is treated as a bot wall, as is any 4xx/5xx carrying a WAF fingerprint "
        "(Cloudflare, DataDome, Akamai, PerimeterX/HUMAN, Imperva/Incapsula, Sucuri, AWS WAF headers/cookies/challenge pages) → `status = blocked_by_waf_or_captcha`, **excluded from scores** |",
        "| **Other Exclusions** | `network_error` (TCP/TLS failure), `ssrf_blocked` (public name resolved to a non-public IP on clean DNS), `environment_error` (local-network artefact: the measuring network's own DNS sinkholes the name to a non-public IP and the clean-DNS fetch failed), `http_error` (non-2xx, non-wall homepage) |",
        "| **SSRF Guard** | `ip.is_global` DNS validation + IP-pinned TCP/TLS connections on every hop (max 3 redirects) |",
        "",
        "### Scoring Rubric (`0–100`, scored domains only)",
        "- **HTTP 2xx Raw HTML (`+20`)**: Homepage returns `200..299` directly to non-JS HTTP clients.",
        "- **20-Bot Crawler Access (`+0..30`)**: Proportional to the fraction of 20 tracked AI bots permitted in `robots.txt`.",
        "- **No `noai` / `noindex` (`+10`)**: Neither meta tags nor `X-Robots-Tag` restrict AI citation/indexing.",
        "- **`llms.txt` Deployed (`+15`) + Valid Spec (`+5`)**: Present at `/llms.txt` or `/.well-known/llms.txt` (`+15`), with `# H1` title and `>= 1` Markdown link (`+5`).",
        "- **Clean Non-JS Prose (`+10`)**: Extracted raw-HTML Markdown contains `>= 200` characters.",
        "- **Schema.org JSON-LD (`+5`)**: Structured `@type` metadata embedded in raw HTML.",
        "- **Title & Meta Description (`+5`)**: Both `<title>` and `<meta name=\"description\">` present.",
        "",
        "---",
        "",
        f"## 3. Executive Summary (Curated Cohort of {total}; {aud_n} Scored)",
        "",
        f"### Outcomes Across All {total} Domains",
        "",
        "| Status | Domains | Share | In score statistics? | Notes |",
        "|---|---:|---:|:---:|---|",
        f"| `audited` | **{aud_n}** | {_pct(aud_n, total)} | ✅ | Homepage returned HTTP 2xx and was parsed |",
        f"| `blocked_by_waf_or_captcha` | **{waf_n}** | {_pct(waf_n, total)} | ❌ | Bot wall / `401` / `403` / `429` / WAF fingerprint; skipped cleanly with zero bypass |",
        f"| `network_error` | **{net_n}** | {_pct(net_n, total)} | ❌ | Connection reset, TLS certificate/hostname failure, or timeout |",
        f"| `ssrf_blocked` | **{ssrf_n}** | {_pct(ssrf_n, total)} | ❌ | Public name resolved to a non-public IP even on clean DNS (or scheme/host rejected) |",
        f"| `environment_error` | **{env_n}** | {_pct(env_n, total)} | ❌ | Local-network artefact (local DNS sinkholes the public name and the clean-DNS fetch fails); not a site result |",
        f"| `http_error` | **{http_n}** | {_pct(http_n, total)} | ❌ | Homepage non-2xx and not a bot wall (e.g. `404`, `5xx`) |",
        f"| **Total Cohort** | **{total}** | **100.0%** | | **Zero fabricated numbers** |",
        "",
        f"### AI-Readiness Signals Across the `{aud_n}` Scored Domains (curated cohort — not the web at large)",
        "",
        "| Metric | Measured Value | Rate / Range |",
        "|---|---:|---|",
        f"| **Mean AI-Readiness Score** | **{summary['avg_score']} / 100** | Median: **{summary['median_score']}** (Min: `{summary['min_score']}`, Max: `{summary['max_score']}`) |",
        f"| **Score `90–100` (Leader)** | `{buckets['90-100']}` | {_pct(buckets['90-100'], aud_n)} of scored |",
        f"| **Score `75–89` (Strong)** | `{buckets['75-89']}` | {_pct(buckets['75-89'], aud_n)} of scored |",
        f"| **Score `50–74` (Partial)** | `{buckets['50-74']}` | {_pct(buckets['50-74'], aud_n)} of scored |",
        f"| **Score `< 50` (Needs Work)** | `{buckets['0-49']}` | {_pct(buckets['0-49'], aud_n)} of scored |",
        f"| **HTTP 2xx Raw Response** | `{summary['http_2xx_count']} / {aud_n}` | {_pct(summary['http_2xx_count'], aud_n)} |",
        f"| **`robots.txt` Present** | `{summary['robots_present_count']} / {aud_n}` | {_pct(summary['robots_present_count'], aud_n)} |",
        f"| **`robots.txt` Policy Unverified (unreachable/blocked)** | `{summary.get('robots_unverified_count', 0)} / {aud_n}` | {_pct(int(summary.get('robots_unverified_count', 0)), aud_n)} |",
        f"| **`llms.txt` Deployed** | `{summary['llms_present_count']} / {aud_n}` | {_pct(summary['llms_present_count'], aud_n)} (`/llms.txt`: `{summary['llms_root_count']}`, `/.well-known/llms.txt`: `{summary['llms_well_known_count']}`) |",
        f"| **`llms.txt` Spec-Valid (`# H1` + links)** | `{summary['llms_valid_count']} / {aud_n}` | {_pct(summary['llms_valid_count'], aud_n)} |",
        f"| **`Accept: text/markdown` Supported** | `{summary['accept_md_supported_count']} / {summary['accept_md_checked_count']}` | {_pct(summary['accept_md_supported_count'], summary['accept_md_checked_count'])} |",
        f"| **Schema.org JSON-LD Present** | `{summary['json_ld_count']} / {aud_n}` | {_pct(summary['json_ld_count'], aud_n)} |",
        f"| **JS-Only Empty Shell Warning (`<80` chars)** | `{summary['empty_shell_count']} / {aud_n}` | {_pct(summary['empty_shell_count'], aud_n)} |",
        f"| **`noai` / `noindex` Directive Active** | `{summary['noai_active_count']} / {aud_n}` | {_pct(summary['noai_active_count'], aud_n)} |",
        "",
        "---",
        "",
        "## 4. Breakdown by Industry Category",
        "",
        "| Category | Domains | Scored | WAF Blocked | Network Err | SSRF Blocked | Other Excluded | Avg Score (Scored) | `llms.txt` Present | `Accept: text/markdown` |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for c in summary["category_stats"]:
        avg_str = f"**{c['avg_score']}**" if c["avg_score"] is not None else "N/A"
        lines.append(
            f"| {c['category']} | {c['total']} | {c['audited']} | {c['waf_blocked']} | "
            f"{c['network_errors']} | {c['ssrf_blocked']} | {c.get('other_excluded', 0)} | {avg_str} | {c['llms_txt_present']} | {c['accept_md_supported']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. 2026 AI Crawler Policy Matrix (20 Bots Across Scored Domains with Verified `robots.txt`)",
            "",
            "| AI Crawler | Category | Allowed | Blocked | Allow Rate |",
            "|---|---|---:|---:|---:|",
        ]
    )

    for b in summary["bot_stats"]:
        lines.append(
            f"| `{b['bot']}` | {b['category']} | {b['allowed']} | {b['blocked']} | {b['allow_pct']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 6. Full {total}-Domain Empirical Dataset",
            "",
            f"Complete {len(csv_fieldnames())}-column raw output (including per-bot allow/block booleans for all 20 bots, `title`, `json_ld_types`, `estimated_llm_tokens`, and `snapshot_sha256`) is stored in [`{csv_filename}`](./{csv_filename}). "
            "Per-bot columns are empty (not `True`) whenever `robots.txt` was not actually read.",
            "",
            "| # | Domain | Category | Status | HTTP | Score | Bots Allowed | `llms.txt` | `Accept: md` | JSON-LD | Tokens |",
            "|---:|---|---|---|---:|---:|---:|---|---|---|---:|",
        ]
    )

    for row in rows:
        status = row["status"]
        http_st = row["http_status"] if row["http_status"] else "—"
        if row["bots_allowed_count"] != "":
            bots_str = f"{row['bots_allowed_count']}/{row['bots_total_checked']}"
        else:
            bots_str = "—"

        if status == STATUS_AUDITED:
            score = f"**{row['ai_readiness_score_100']}**"
            if row["llms_txt_present"]:
                loc = row["llms_txt_location"] or "/llms.txt"
                llms_str = f"Yes (`{loc}`, {row['llms_txt_links_count']} links)"
            else:
                llms_str = "Missing"
            am_str = "Yes" if row["accept_markdown_supported"] else "No"
            jld_str = "Yes" if row["json_ld_types"] else "No"
            tok_str = str(row["estimated_llm_tokens"])
        else:
            score = "excluded"
            llms_str = {
                STATUS_WAF: "Skipped (bot wall)",
                STATUS_SSRF: "SSRF Blocked",
                STATUS_ENV_ERROR: "Env. error",
                STATUS_HTTP_ERROR: "HTTP error",
            }.get(status, "Network Error")
            am_str = jld_str = tok_str = "—"

        lines.append(
            f"| {row['rank']} | `{row['domain']}` | {row['category']} | `{status}` | {http_st} | "
            f"{score} | {bots_str} | {llms_str} | {am_str} | {jld_str} | {tok_str} |"
        )

    non_audited = [r for r in rows if r.get("status") != STATUS_AUDITED]
    if non_audited:
        lines.extend(
            [
                "",
                "### Excluded Domains Detail (not in any score statistic)",
                "",
                "| # | Domain | Status | HTTP | Measured Reason / Error |",
                "|---:|---|---|---:|---|",
            ]
        )
        for r in non_audited:
            http_st = r["http_status"] if r["http_status"] else "—"
            reason = str(r.get("error_or_note") or "").replace("|", "\\|")
            lines.append(f"| {r['rank']} | `{r['domain']}` | `{r['status']}` | {http_st} | {reason} |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 7. Run Weekly Drift Audits on Your Domains (Apify Store & MCP)",
            "",
            "- **Hosted Apify Cloud Actor (`$0.01 / domain`):** "
            f"[**aurelia-labs/ai-readiness-drift-monitor**]({APIFY_STORE_URL}) — schedule weekly drift monitoring across up to 200 `/sitemap.xml` URLs + competitor benchmarks, exporting `LLMS_TXT`, `LLMS_FULL_TXT`, and `AGENCY_GEO_REPORT.md`.",
            f"- **Apify Remote MCP:** Connect Claude Desktop, Cursor, Windsurf, or Antigravity via [`{APIFY_REMOTE_MCP_URL}`]({APIFY_REMOTE_MCP_URL}).",
            f"- **Open-Source Local CLI & Stdio MCP (`$0`):** Clone [`tuan10208-prog/ai-readiness-drift-monitor`]({GITHUB_REPO_URL}) and run:",
            "",
            "```bash",
            "# Audit any domain locally ($0)",
            "python -m src.main https://docs.python.org --snapshot-dir ./snapshots",
            "",
            "# Reproduce this benchmark locally ($0, <= 1 req/s/host, zero sitemap, clean DNS-over-HTTPS)",
            "python -m src.benchmark_2026 --dns doh --output-md BENCHMARK_2026.md --output-csv BENCHMARK_2026.csv",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def run_benchmark(
    targets: Sequence[BenchmarkTarget] = TOP_100_BENCHMARK_TARGETS,
    *,
    min_interval_secs: float = DEFAULT_MIN_INTERVAL_SECS,
    max_workers: int = DEFAULT_MAX_WORKERS,
    user_agent: str = BENCHMARK_USER_AGENT,
    base_fetcher: Callable[..., tuple[int, dict[str, str], str]] = default_http_fetcher,
    clock: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    dns_mode: str = "doh",
    doh_url: str = DEFAULT_DOH_URL,
    doh_resolver: DohResolver | None = None,
    system_resolver: Callable[..., Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Execute pure-HTTP AI-Readiness audit across `targets` at `<= 1 req/s/host` without sitemap crawling.

    `dns_mode="doh"` routes every engine DNS lookup through DNS-over-HTTPS (SSRF validation still applies);
    `dns_mode="system"` uses the OS resolver and labels loopback/private answers `environment_error`.
    """
    if dns_mode not in ("doh", "system"):
        raise ValueError("dns_mode must be 'doh' or 'system'")
    target_list = list(targets)
    if not target_list:
        raise ValueError("targets must not be empty")

    resolver: DohResolver | None = None
    if dns_mode == "doh":
        resolver = doh_resolver or DohResolver(doh_url)

    started_dt = datetime.now(timezone.utc)
    t0 = clock()

    limiter = PerHostRateLimiter(min_interval_secs=min_interval_secs, clock=clock, sleep_fn=sleep_fn)
    fetcher = RateLimitedHttpFetcher(
        rate_limiter=limiter,
        user_agent=user_agent,
        base_fetcher=base_fetcher,
    )
    host_cache = HostBootstrapCache()

    urls = [t.url for t in target_list]
    previous_resolver = _engine.DNS_RESOLVER
    if resolver is not None:
        _engine.DNS_RESOLVER = resolver
    try:
        raw_results = audit_urls_concurrent(
            urls,
            fetcher=fetcher,
            generate_llms_txt=False,
            include_clean_markdown=True,
            host_cache=host_cache,
            max_workers=max_workers,
            max_per_host=1,
            audit_fn=audit_single_url,
        )
    finally:
        _engine.DNS_RESOLVER = previous_resolver

    finished_dt = datetime.now(timezone.utc)
    duration_secs = max(0.0, clock() - t0)

    flattened = []
    for target, res in zip(target_list, raw_results):
        filter_ip = ""
        if dns_mode == "doh" and res.get("status") in (STATUS_NETWORK_ERROR, STATUS_SSRF):
            # Distinguish site failures from a sinkholing/filtering local network: only when the local resolver
            # demonstrably maps this public name to non-public space is the failure attributed to the environment.
            filter_ip = detect_local_dns_filtering(_extract_host_key(target.url), system_resolver)
        flattened.append(flatten_audit_result(target, res, dns_mode=dns_mode, local_dns_filter_ip=filter_ip))
    ranked_rows = _sort_benchmark_rows(flattened)
    telemetry = fetcher.telemetry()
    telemetry["host_cache_stats"] = host_cache.stats()
    telemetry["dns_mode"] = dns_mode
    if resolver is not None:
        telemetry["doh_url"] = resolver.doh_url
        telemetry["doh_queries"] = resolver.queries

    summary = compute_benchmark_summary(
        ranked_rows,
        started_at_utc=started_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        finished_at_utc=finished_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_secs=duration_secs,
        telemetry=telemetry,
    )
    return ranked_rows, summary, raw_results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run local ($0) AI-Readiness 2026 benchmark (100 curated domains) and export Markdown + CSV."
    )
    parser.add_argument("--output-md", default="BENCHMARK_2026.md", help="Output Markdown report path")
    parser.add_argument("--output-csv", default="BENCHMARK_2026.csv", help="Output CSV dataset path")
    parser.add_argument("--json-out", default="", help="Optional path to save raw JSON summary and items")
    parser.add_argument(
        "--min-interval",
        type=float,
        default=DEFAULT_MIN_INTERVAL_SECS,
        help="Minimum seconds between consecutive requests to the same host (must be >= 1.0)",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help="Concurrent worker threads across distinct hosts",
    )
    parser.add_argument(
        "--dns",
        choices=("doh", "system"),
        default="doh",
        help="DNS resolution path: 'doh' (default, DNS-over-HTTPS, immune to local sinkholes) or 'system'",
    )
    parser.add_argument("--doh-url", default=DEFAULT_DOH_URL, help="DNS-over-HTTPS JSON endpoint (default: Cloudflare)")
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Optional cap on number of domains to run (0 = all 100)",
    )
    args = parser.parse_args(argv)

    if args.min_interval < 1.0:
        parser.error("--min-interval must be >= 1.0 to enforce <= 1 req/s/host")

    targets = TOP_100_BENCHMARK_TARGETS[: args.limit] if args.limit and args.limit > 0 else TOP_100_BENCHMARK_TARGETS
    md_path = Path(args.output_md)
    csv_path = Path(args.output_csv)

    rows, summary, raw_results = run_benchmark(
        targets,
        min_interval_secs=args.min_interval,
        max_workers=args.max_workers,
        dns_mode=args.dns,
        doh_url=args.doh_url,
    )

    write_benchmark_csv(csv_path, rows)
    md_text = build_benchmark_markdown(rows, summary, csv_filename=csv_path.name)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(md_text, encoding="utf-8")

    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps({"summary": summary, "rows": rows, "raw_results": raw_results}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    print(
        json.dumps(
            {
                "ok": True,
                "total_domains": summary["total_domains"],
                "audited_count": summary["audited_count"],
                "waf_blocked_count": summary["waf_blocked_count"],
                "network_error_count": summary["network_error_count"],
                "ssrf_blocked_count": summary["ssrf_blocked_count"],
                "environment_error_count": summary["environment_error_count"],
                "http_error_count": summary["http_error_count"],
                "avg_score": summary["avg_score"],
                "duration_secs": summary["duration_secs"],
                "telemetry": summary["telemetry"],
                "output_md": str(md_path),
                "output_csv": str(csv_path),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
