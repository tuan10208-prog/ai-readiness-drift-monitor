#!/usr/bin/env python3
r"""Pure-HTTP (256MB RAM) AI-Readiness Drift Monitor, Clean LLM Markdown & llms.txt Engine (v1.3.0).

Designed per AURELIA War-Room Audit Specification:
- Zero Playwright/Chromium overhead (~78% Pay-Per-Event net margin at 256MB RAM).
- Evaluates exact raw HTML & headers seen by 20 major 2026 non-JS AI crawlers (`GPTBot`,
  `OAI-SearchBot`, `ClaudeBot`, `Claude-SearchBot`, `PerplexityBot`, `Meta-ExternalAgent`,
  `Amazonbot`, `Bytespider`, `Google-Extended`, etc.).
- Origin-level `HostBootstrapCache` with singleflight deduplication (`robots.txt`, `/llms.txt`,
  `/.well-known/llms.txt`, and `Accept: text/markdown` content negotiation probe).
- Bounded `ThreadPoolExecutor(8)` with per-host `Semaphore(2)` throttling and immediate HTML cleanup.
- Strict SSRF protection using `ip.is_global`, IP-pinned `HTTPConnection`/`HTTPSConnection` (SNI + Host
  preserved, preventing DNS rebinding), and per-hop redirect validation (max 3 hops).
- Strictly respects WAF/403/429/CAPTCHA walls (`status = "blocked_by_waf_or_captcha"`, zero bypass retries).
"""

from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
from html.parser import HTMLParser
import http.client
import inspect
import ipaddress
import json
import re
import socket
import ssl
import threading
from typing import Any, Callable
import urllib.parse
import urllib.robotparser
import zlib

try:
    import certifi  # type: ignore[import-not-found]

    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except Exception:
    _SSL_CTX = ssl.create_default_context()

__version__ = "1.3.0"

MAX_CLEAN_MARKDOWN_CHARS = 6000
MAX_LLMS_FULL_BYTES = 1_500_000
MAX_REDIRECTS = 3
MAX_CONCURRENT_WORKERS = 8
MAX_HOST_CONCURRENCY = 2
MAX_HTML_BYTES = 750_000
MAX_ERROR_BYTES = 120_000
MAX_DECOMPRESSED_BYTES = 1_500_000
MAX_LLMS_CACHE_CHARS = 250_000

AI_BOTS: tuple[str, ...] = (
    # Core 8 (v1.0/v1.1)
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
    # 12 AI crawlers added in v1.2.0 (2026 landscape)
    "Claude-SearchBot",
    "Claude-User",
    "Perplexity-User",
    "Meta-ExternalAgent",
    "Meta-ExternalFetcher",
    "Amazonbot",
    "Bytespider",
    "DuckAssistBot",
    "MistralAI-User",
    "cohere-ai",
    "YouBot",
    "AI2Bot",
)

AI_BOT_CATEGORIES: dict[str, tuple[str, ...]] = {
    "AI Search & Citation": (
        "OAI-SearchBot",
        "Claude-SearchBot",
        "PerplexityBot",
        "DuckAssistBot",
        "YouBot",
    ),
    "On-Demand User Fetchers": (
        "ChatGPT-User",
        "Claude-User",
        "Perplexity-User",
        "Meta-ExternalFetcher",
        "MistralAI-User",
    ),
    "Model Training & Indexing": (
        "GPTBot",
        "ClaudeBot",
        "Google-Extended",
        "CCBot",
        "Applebot-Extended",
        "Meta-ExternalAgent",
        "Amazonbot",
        "Bytespider",
        "cohere-ai",
        "AI2Bot",
    ),
}

WAF_CHALLENGE_MARKERS: tuple[str, ...] = (
    "cf-mitigated",
    "just a moment...",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "g-recaptcha",
    "hcaptcha",
    "turnstile",
    # DataDome
    "geo.captcha-delivery.com",
    "captcha-delivery.com",
    "datadome",
    # PerimeterX / HUMAN
    "px-captcha",
    "press & hold",
    "_pxhd",
    # Akamai edge deny pages ("Access Denied ... Reference #18.xxxx" is matched separately as a pair)
    "errors.edgesuite.net",
    # Imperva / Incapsula, Sucuri, AWS WAF, generic bot walls
    "incapsula incident id",
    "_incapsula_resource",
    "sucuri website firewall",
    "request blocked. we can't connect to the server",
    "verify you are a human",
    "verify you are human",
    "unusual traffic from your computer",
    "are you a robot",
)

# Response-header fingerprints of bot-management / WAF products (matched on blocked-looking statuses).
WAF_HEADER_SERVER_TOKENS: tuple[str, ...] = ("cloudflare", "datadome", "akamaighost", "akamai", "imperva", "incapsula", "sucuri")
WAF_HEADER_NAMES: tuple[str, ...] = (
    "cf-mitigated",
    "x-datadome",
    "x-datadome-cid",
    "x-dd-b",
    "x-px",
    "x-iinfo",
    "x-sucuri-id",
    "x-amzn-waf-action",
    "x-akamai-edgescape-block",
)
WAF_COOKIE_TOKENS: tuple[str, ...] = ("datadome=", "_px", "incap_ses_", "visid_incap_", "ak_bmsc=", "bm_sz=")

# Homepage statuses that always mean "a non-JS crawler is refused / challenged": never scored.
BOT_WALL_STATUSES: frozenset[int] = frozenset({401, 403, 429})

HttpFetcher = Callable[..., tuple[int, dict[str, str], str]]
ResolvedTarget = tuple[int, int, int, tuple[Any, ...]]

# Pluggable DNS resolver (signature of `socket.getaddrinfo`). Every resolved IP is still validated by the SSRF guard.
# The benchmark runner swaps this for a DNS-over-HTTPS resolver so a sinkholing local resolver cannot taint results.
DNS_RESOLVER: Callable[..., Any] | None = None


def _is_global_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff IP is globally routable public unicast (blocking private, loopback, link-local, CGNAT, multicast, etc.)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if not _is_global_public_ip(ip_obj.ipv4_mapped):
            return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_multicast
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _is_blocked_host_lexical(host: str) -> str | None:
    """Fast lexical check for obviously non-public hosts and IP literals before network I/O."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return "Empty hostname"
    if cleaned in ("localhost", "localhost.localdomain") or cleaned.endswith((".local", ".internal", ".localhost")):
        return f"Blocked non-public hostname: {cleaned}"
    try:
        ip_obj = ipaddress.ip_address(cleaned.split("%")[0])
        if not _is_global_public_ip(ip_obj):
            return f"Blocked non-public IP literal: {cleaned}"
    except ValueError:
        pass
    return None


def resolve_safe_public_url(url: str) -> tuple[bool, str, tuple[ResolvedTarget, ...]]:
    """Validate URL scheme/host and resolve DNS once, ensuring every resolved IP passes `_is_global_public_ip`."""
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception as exc:
        return False, f"Invalid URL: {exc}", ()

    if parsed.scheme not in ("http", "https"):
        return False, f"Disallowed scheme: {parsed.scheme}", ()
    if parsed.username is not None or parsed.password is not None:
        return False, "Blocked URL containing embedded credentials", ()

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        return False, f"Invalid port: {exc}", ()

    port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
    if port <= 0 or port > 65535:
        return False, f"Port out of range: {port}", ()

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    lexical_err = _is_blocked_host_lexical(host)
    if lexical_err:
        return False, lexical_err, ()

    try:
        lookup_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        return False, f"Invalid IDNA hostname: {exc}", ()

    try:
        infos = (DNS_RESOLVER or socket.getaddrinfo)(lookup_host, port, 0, socket.SOCK_STREAM)
    except Exception as exc:
        return False, f"DNS resolution failed: {exc}", ()

    if not infos:
        return False, "DNS resolution returned no addresses", ()

    validated: list[ResolvedTarget] = []
    seen_targets: set[tuple[int, str, int]] = set()
    for family, socktype, proto, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Invalid resolved IP: {ip_str}", ()

        if not _is_global_public_ip(ip_obj):
            return False, f"Blocked non-public IP: {ip_str}", ()

        dedup_key = (family, ip_str, int(sockaddr[1]) if len(sockaddr) > 1 else port)
        if dedup_key not in seen_targets:
            seen_targets.add(dedup_key)
            validated.append((family, socktype, proto, sockaddr))

    # Prefer IPv4 first to avoid slow IPv6 timeouts in IPv4-only containers while preserving IPv6 fallback.
    validated.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    return True, "", tuple(validated)


def is_safe_public_url(url: str) -> tuple[bool, str]:
    """Block SSRF against localhost, RFC1918 private networks, CGNAT, link-local, multicast, and cloud metadata."""
    ok, reason, _ = resolve_safe_public_url(url)
    return ok, reason


def _connect_to_pinned_targets(
    targets: tuple[ResolvedTarget, ...],
    timeout: float | None,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    """Open a TCP socket strictly to pre-validated IP targets without performing another DNS lookup."""
    last_err: OSError | None = None
    for af, socktype, proto, sockaddr in targets:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_err is not None:
        raise last_err
    raise OSError("No validated public IP targets available")


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting strictly to pre-validated IP(s) while preserving original `Host` header."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_targets: tuple[ResolvedTarget, ...],
        timeout: float = 10.0,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_targets = pinned_targets

    def connect(self) -> None:
        self.sock = _connect_to_pinned_targets(self._pinned_targets, self.timeout, self.source_address)
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if self._tunnel_host:
            self._tunnel()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting strictly to pre-validated IP(s) while keeping TLS SNI and `Host` intact."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        context: ssl.SSLContext | None = None,
        pinned_targets: tuple[ResolvedTarget, ...],
        timeout: float = 10.0,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context or _SSL_CTX)
        self._pinned_targets = pinned_targets

    def connect(self) -> None:
        raw_sock = _connect_to_pinned_targets(self._pinned_targets, self.timeout, self.source_address)
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock = raw_sock
        if self._tunnel_host:
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


def _decode_response_body(raw_bytes: bytes, headers: dict[str, str]) -> str:
    """Safely decode bounded response bytes, handling optional gzip/deflate within strict byte cap."""
    data = raw_bytes
    encoding = headers.get("content-encoding", "").strip().lower()
    if encoding == "gzip":
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            data = decomp.decompress(raw_bytes, MAX_DECOMPRESSED_BYTES)
        except Exception:
            try:
                data = gzip.decompress(raw_bytes)[:MAX_DECOMPRESSED_BYTES]
            except Exception:
                data = raw_bytes
    elif encoding == "deflate":
        try:
            decomp = zlib.decompressobj(zlib.MAX_WBITS)
            data = decomp.decompress(raw_bytes, MAX_DECOMPRESSED_BYTES)
        except Exception:
            data = raw_bytes

    charset = "utf-8"
    ctype = headers.get("content-type", "")
    m = re.search(r"charset\s*=\s*['\"]?([A-Za-z0-9_.:-]+)", ctype, flags=re.I)
    if m:
        charset = m.group(1).strip()
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def default_http_fetcher(
    url: str,
    timeout: float = 10.0,
    *,
    headers: dict[str, str] | None = None,
    max_redirects: int = MAX_REDIRECTS,
    on_before_request: Callable[[str], None] | None = None,
) -> tuple[int, dict[str, str], str]:
    """Perform an SSRF-safe, IP-pinned HTTP GET validating every redirect hop (max 3 hops)."""
    current_url = url
    hop_limit = max(0, int(max_redirects))

    for hop in range(hop_limit + 1):
        ok, reason, pinned_targets = resolve_safe_public_url(current_url)
        if not ok:
            return 0, {"x-ssrf-blocked": reason}, ""

        parsed = urllib.parse.urlparse(current_url)
        host = (parsed.hostname or "").strip().lower()
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_host = host
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        path_query = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

        req_headers = {
            "User-Agent": f"AureliaAIReadinessAuditor/{__version__} (+https://github.com/tuan10208-prog)",
            "Accept": "text/html,text/plain,application/xhtml+xml;q=0.9,*/*;q=0.8",
            "Connection": "close",
        }
        if headers:
            for k, v in headers.items():
                # Normalize overrides case-insensitively against defaults (e.g., Accept)
                for existing_k in list(req_headers.keys()):
                    if existing_k.lower() == k.lower():
                        del req_headers[existing_k]
                req_headers[k] = v

        if on_before_request is not None:
            on_before_request(current_url)

        conn: http.client.HTTPConnection
        if parsed.scheme == "https":
            conn = PinnedHTTPSConnection(
                ascii_host,
                port=port,
                context=_SSL_CTX,
                pinned_targets=pinned_targets,
                timeout=timeout,
            )
        else:
            conn = PinnedHTTPConnection(
                ascii_host,
                port=port,
                pinned_targets=pinned_targets,
                timeout=timeout,
            )

        try:
            conn.request("GET", path_query, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}

            if status in (301, 302, 303, 307, 308) and resp_headers.get("location"):
                next_url = urllib.parse.urljoin(current_url, resp_headers["location"].strip())
                conn.close()
                if hop >= hop_limit:
                    return 0, {"x-fetch-error": f"Too many redirects (max {hop_limit})"}, ""
                current_url = next_url
                continue

            max_bytes = MAX_HTML_BYTES if status < 400 else MAX_ERROR_BYTES
            raw_bytes = resp.read(max_bytes)
            text = _decode_response_body(raw_bytes, resp_headers)
            del raw_bytes
            resp_headers["x-final-url"] = current_url
            return status, resp_headers, text
        except Exception as exc:
            return 0, {"x-fetch-error": str(exc)[:240]}, ""
        finally:
            try:
                conn.close()
            except Exception:
                pass

    return 0, {"x-fetch-error": f"Too many redirects (max {hop_limit})"}, ""


def _fetcher_accepts_headers(fetcher: HttpFetcher) -> bool:
    """Return True if `fetcher` accepts a `headers` keyword argument or `**kwargs`."""
    try:
        sig = inspect.signature(fetcher)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if name == "headers" or param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def _call_fetcher(
    fetcher: HttpFetcher,
    url: str,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    if headers and _fetcher_accepts_headers(fetcher):
        return fetcher(url, timeout, headers=headers)
    return fetcher(url, timeout)


class _SingleflightSlot:
    def __init__(self) -> None:
        self.event = threading.Event()
        self.value: Any = None
        self.error: BaseException | None = None


class HostBootstrapCache:
    """Thread-safe singleflight per-origin cache for `robots.txt`, `llms.txt` / `.well-known/llms.txt`, and `Accept: text/markdown`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, str], Any] = {}
        self._inflight: dict[tuple[str, str], _SingleflightSlot] = {}
        self._fetch_counts: dict[str, int] = {"robots": 0, "llms": 0, "accept_md": 0}

    def _singleflight(self, key: tuple[str, str], kind: str, fn: Callable[[], Any]) -> Any:
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            slot = self._inflight.get(key)
            if slot is None:
                slot = _SingleflightSlot()
                self._inflight[key] = slot
                is_leader = True
            else:
                is_leader = False

        if not is_leader:
            slot.event.wait()
            if slot.error is not None:
                raise slot.error
            return slot.value

        try:
            val = fn()
        except BaseException as exc:
            with self._lock:
                self._inflight.pop(key, None)
                slot.error = exc
                slot.event.set()
            raise

        with self._lock:
            self._cache[key] = val
            self._fetch_counts[kind] = self._fetch_counts.get(kind, 0) + 1
            self._inflight.pop(key, None)
            slot.value = val
            slot.event.set()
        return val

    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self._fetch_counts)

    def clear(self) -> None:
        """Release all cached origin bootstrap entries immediately."""
        with self._lock:
            self._cache.clear()
            self._inflight.clear()

    def get_robots(self, origin: str, fetcher: HttpFetcher) -> dict[str, Any]:
        """Fetch and parse `{origin}/robots.txt` at most once per origin."""
        norm_origin = origin.rstrip("/").lower()

        def _load() -> dict[str, Any]:
            r_status, r_headers, r_body = _call_fetcher(fetcher, f"{origin.rstrip('/')}/robots.txt", 8.0)
            if r_status == 0 and "x-ssrf-blocked" in r_headers:
                return {"ssrf_blocked_reason": r_headers["x-ssrf-blocked"], "robots_present": False, "robots_http_status": 0, "parser": None}
            robots_present = r_status == 200 and "text" in r_headers.get("content-type", "text/plain").lower()
            rp = urllib.robotparser.RobotFileParser()
            rp.parse((r_body if robots_present else "").splitlines())
            del r_body
            return {"ssrf_blocked_reason": None, "robots_present": robots_present, "robots_http_status": r_status, "parser": rp}

        return self._singleflight((norm_origin, "robots"), "robots", _load)

    def get_llms(self, origin: str, fetcher: HttpFetcher) -> dict[str, Any]:
        """Fetch `{origin}/llms.txt` (falling back to `{origin}/.well-known/llms.txt`) once per origin."""
        norm_origin = origin.rstrip("/").lower()
        base = origin.rstrip("/")

        def _is_valid_llms_text(status: int, headers: dict[str, str], body: str) -> bool:
            if status != 200 or not body or not body.strip():
                return False
            ctype = headers.get("content-type", "").lower()
            if "text/html" in ctype or "application/xhtml" in ctype:
                return False
            head = body[:300].lstrip().lower()
            if head.startswith(("<!doctype", "<html")) or "<html" in head:
                return False
            return True

        def _load() -> dict[str, Any]:
            l_url = f"{base}/llms.txt"
            l_status, l_headers, l_body = _call_fetcher(fetcher, l_url, 7.0)
            if l_status == 0 and "x-ssrf-blocked" in l_headers:
                return {"ssrf_blocked_reason": l_headers["x-ssrf-blocked"], "info": validate_llms_txt_format(""), "raw_text": ""}

            if _is_valid_llms_text(l_status, l_headers, l_body):
                info = validate_llms_txt_format(l_body)
                info["source_url"] = l_url
                info["location"] = "/llms.txt"
                raw_text = l_body[:MAX_LLMS_CACHE_CHARS]
                del l_body
                return {"ssrf_blocked_reason": None, "info": info, "raw_text": raw_text}

            del l_body
            wk_url = f"{base}/.well-known/llms.txt"
            wk_status, wk_headers, wk_body = _call_fetcher(fetcher, wk_url, 7.0)
            if wk_status == 0 and "x-ssrf-blocked" in wk_headers:
                return {"ssrf_blocked_reason": wk_headers["x-ssrf-blocked"], "info": validate_llms_txt_format(""), "raw_text": ""}

            if _is_valid_llms_text(wk_status, wk_headers, wk_body):
                info = validate_llms_txt_format(wk_body)
                info["source_url"] = wk_url
                info["location"] = "/.well-known/llms.txt"
                raw_text = wk_body[:MAX_LLMS_CACHE_CHARS]
                del wk_body
                return {"ssrf_blocked_reason": None, "info": info, "raw_text": raw_text}

            del wk_body
            info = validate_llms_txt_format("")
            info["source_url"] = ""
            info["location"] = ""
            return {"ssrf_blocked_reason": None, "info": info, "raw_text": ""}

        return self._singleflight((norm_origin, "llms"), "llms", _load)

    def get_accept_markdown(self, origin: str, probe_url: str, fetcher: HttpFetcher) -> dict[str, Any]:
        """Probe `Accept: text/markdown` content negotiation once per origin (when fetcher supports headers)."""
        norm_origin = origin.rstrip("/").lower()

        def _load() -> dict[str, Any]:
            if not _fetcher_accepts_headers(fetcher):
                return {
                    "checked": False,
                    "supported": False,
                    "http_status": None,
                    "content_type": "",
                    "x_markdown_tokens": None,
                    "vary_accept": False,
                    "probe_url": probe_url,
                }
            status, headers, body = _call_fetcher(
                fetcher,
                probe_url,
                7.0,
                headers={"Accept": "text/markdown, text/html;q=0.5"},
            )
            del body
            if status == 0 and "x-ssrf-blocked" in headers:
                return {
                    "checked": True,
                    "supported": False,
                    "http_status": 0,
                    "content_type": "",
                    "x_markdown_tokens": None,
                    "vary_accept": False,
                    "probe_url": probe_url,
                    "ssrf_blocked_reason": headers["x-ssrf-blocked"],
                }
            ctype = headers.get("content-type", "").strip()
            ctype_low = ctype.lower()
            supported = 200 <= status < 300 and (
                ctype_low.startswith("text/markdown") or ctype_low.startswith("text/x-markdown")
            )
            raw_tokens = headers.get("x-markdown-tokens", "").strip()
            tokens_int: int | None = None
            if raw_tokens:
                try:
                    tokens_int = int(raw_tokens)
                except ValueError:
                    tokens_int = None
            vary_accept = "accept" in headers.get("vary", "").lower()
            return {
                "checked": True,
                "supported": supported,
                "http_status": status,
                "content_type": ctype,
                "x_markdown_tokens": tokens_int,
                "vary_accept": vary_accept,
                "probe_url": probe_url,
            }

        return self._singleflight((norm_origin, "accept_md"), "accept_md", _load)


class HostConcurrencyLimiter:
    """Per-host `threading.Semaphore` guard (default: max 2 concurrent requests per host)."""

    def __init__(self, max_per_host: int = MAX_HOST_CONCURRENCY) -> None:
        self._max_per_host = max(1, int(max_per_host))
        self._lock = threading.Lock()
        self._semaphores: dict[str, threading.Semaphore] = {}

    def semaphore_for(self, url_or_host: str) -> threading.Semaphore:
        norm = _normalize_url(url_or_host)
        try:
            parsed = urllib.parse.urlparse(norm)
            host_key = (parsed.netloc or parsed.hostname or url_or_host).strip().lower()
        except ValueError:
            host_key = norm.strip().lower() or "<invalid>"
        with self._lock:
            sem = self._semaphores.get(host_key)
            if sem is None:
                sem = threading.Semaphore(self._max_per_host)
                self._semaphores[host_key] = sem
            return sem


class _RawHtmlAuditor(HTMLParser):
    """Lightweight streaming HTML parser capturing meta tags, headings, links, JSON-LD, and clean Markdown blocks."""

    SKIP_TAGS = {"script", "style", "noscript", "svg", "iframe", "template"}
    CHROME_TAGS = {"nav", "header", "footer", "aside", "form", "button", "select"}
    CHROME_ROLES = {"navigation", "banner", "contentinfo", "search", "complementary"}
    VOID_TAGS = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
    BLOCK_TAGS = {
        "p",
        "div",
        "section",
        "article",
        "main",
        "blockquote",
        "pre",
        "table",
        "tr",
        "ul",
        "ol",
        "dl",
        "dt",
        "dd",
        "hr",
        "br",
    }

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.in_title = False
        self.title_parts: list[str] = []
        self.meta_description = ""
        self.meta_robots: list[str] = []
        self.canonical_url = ""
        self.headings: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self._chrome_links: list[dict[str, str]] = []
        self.json_ld_types: list[str] = []
        self._skip_stack: list[str] = []
        self._chrome_stack: list[str] = []
        self._article_depth = 0
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._active_heading: str | None = None
        self._heading_buf: list[str] = []
        self._heading_href: str | None = None
        self._active_anchor_href: str | None = None
        self._anchor_buf: list[str] = []
        self._chrome_anchor_href: str | None = None
        self._chrome_anchor_buf: list[str] = []
        self._li_bullet_pending = False
        self._md_lines: list[str] = []
        self._para_buf: list[str] = []

    @staticmethod
    def _format_md_link(text: str, url: str) -> str:
        safe_text = text.replace("[", "\\[").replace("]", "\\]")
        return f"[{safe_text}]({url})"

    def _record_link(self, text: str, url: str, *, in_chrome: bool = False) -> None:
        if not text or not url:
            return
        target = self._chrome_links if in_chrome else self.links
        if len(target) < 60:
            target.append({"text": text[:90], "url": url})

    def _flush_anchor_to_para(self) -> None:
        if not self._active_anchor_href:
            self._anchor_buf.clear()
            return
        raw_anchor = "".join(self._anchor_buf)
        self._anchor_buf.clear()
        href = self._active_anchor_href
        self._active_anchor_href = None
        if not raw_anchor:
            return
        had_leading_space = raw_anchor[0].isspace()
        had_trailing_space = raw_anchor[-1].isspace()
        atxt = re.sub(r"\s+", " ", raw_anchor).strip()
        if not atxt:
            if had_leading_space or had_trailing_space:
                self._para_buf.append(" ")
            return
        self._record_link(atxt, href, in_chrome=False)
        if had_leading_space or (self._para_buf and self._para_buf[-1].endswith(")")):
            self._para_buf.append(" ")
        self._para_buf.append(self._format_md_link(atxt, href))
        if had_trailing_space:
            self._para_buf.append(" ")

    def _flush_para(self) -> None:
        if self._para_buf:
            txt = re.sub(r"\s+", " ", "".join(self._para_buf)).strip()
            if txt:
                if self._li_bullet_pending:
                    self._md_lines.append(f"- {txt}")
                    self._li_bullet_pending = False
                else:
                    self._md_lines.append(txt)
            self._para_buf.clear()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}

        if t == "script" and "ld+json" in amap.get("type", "").lower():
            self._in_json_ld = True
            self._json_ld_buf.clear()
            return

        if t in self.SKIP_TAGS:
            self._skip_stack.append(t)
            return
        if self._skip_stack:
            return

        # Always capture <meta> and <link rel="canonical"> even if nested in layout wrappers
        if t == "meta":
            name = amap.get("name", "").lower() or amap.get("property", "").lower()
            content = amap.get("content", "").strip()
            if name in ("description", "og:description") and content and not self.meta_description:
                self.meta_description = content
            elif name in ("robots", "googlebot", "bingbot", "noai") and content:
                self.meta_robots.append(f"{name}:{content}")
            return
        if t == "link":
            rel = amap.get("rel", "").lower()
            href = amap.get("href", "").strip()
            if "canonical" in rel and href and not self.canonical_url:
                self.canonical_url = urllib.parse.urljoin(self.base_url, href)
            return

        # Recover cleanly if malformed page chrome (<header>/<nav>/<form>) was left unclosed before <main>
        if t == "main" and self._chrome_stack:
            self._chrome_stack.clear()
            self._chrome_anchor_href = None
            self._chrome_anchor_buf.clear()

        if t == "article":
            if self._chrome_stack == ["form"]:
                self._chrome_stack.clear()
            self._article_depth += 1

        # Treat <header> outside <article>, nav/footer/aside/form/button/select, and ARIA chrome landmarks as UI chrome
        role_low = amap.get("role", "").strip().lower()
        is_chrome_tag = t not in self.VOID_TAGS and (
            (t in self.CHROME_TAGS and not (t == "header" and self._article_depth > 0))
            or (role_low in self.CHROME_ROLES and t not in ("main", "article", "body", "html"))
        )
        if is_chrome_tag:
            if not self._chrome_stack:
                self._flush_anchor_to_para()
                self._flush_para()
            self._chrome_stack.append(t)
            return

        if self._chrome_stack:
            if t not in self.VOID_TAGS and t in self._chrome_stack:
                self._chrome_stack.append(t)
            if t == "a":
                href = amap.get("href", "").strip()
                if href and not href.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                    self._chrome_anchor_href = urllib.parse.urljoin(self.base_url, href)
                    self._chrome_anchor_buf.clear()
            return

        if t == "title":
            self.in_title = True
        elif t in ("h1", "h2", "h3"):
            inherited_href: str | None = None
            if self._active_anchor_href:
                if "".join(self._anchor_buf).strip():
                    self._flush_anchor_to_para()
                else:
                    inherited_href = self._active_anchor_href
                    self._anchor_buf.clear()
                    self._active_anchor_href = None
            self._flush_para()
            self._li_bullet_pending = False
            self._active_heading = t
            self._heading_buf.clear()
            self._heading_href = inherited_href
        elif t == "a":
            href = amap.get("href", "").strip()
            if href and not href.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                if self._active_anchor_href and not self._active_heading:
                    self._flush_anchor_to_para()
                resolved = urllib.parse.urljoin(self.base_url, href)
                self._active_anchor_href = resolved
                self._anchor_buf.clear()
                if self._active_heading and not self._heading_href:
                    self._heading_href = resolved
        elif t == "li":
            if self._active_anchor_href:
                self._flush_anchor_to_para()
            self._flush_para()
            self._li_bullet_pending = True
        elif t in self.BLOCK_TAGS:
            if self._active_anchor_href and "".join(self._anchor_buf).strip():
                self._flush_anchor_to_para()
            self._flush_para()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_json_ld:
            self._in_json_ld = False
            raw_json = "".join(self._json_ld_buf).strip()
            self._json_ld_buf.clear()
            if raw_json:
                try:
                    parsed = json.loads(raw_json)
                    items = parsed if isinstance(parsed, list) else [parsed]
                    for it in items:
                        if isinstance(it, dict):
                            tp = it.get("@type")
                            if isinstance(tp, str):
                                self.json_ld_types.append(tp)
                            elif isinstance(tp, list):
                                self.json_ld_types.extend(str(x) for x in tp)
                            for g in it.get("@graph") or []:
                                if isinstance(g, dict) and g.get("@type"):
                                    self.json_ld_types.append(str(g["@type"]))
                except Exception:
                    pass
            return

        if t in self.SKIP_TAGS and self._skip_stack:
            if t in self._skip_stack:
                idx = len(self._skip_stack) - 1 - self._skip_stack[::-1].index(t)
                del self._skip_stack[idx:]
            return
        if self._skip_stack:
            return

        if t == "article" and self._article_depth > 0:
            self._article_depth -= 1

        if t in self._chrome_stack:
            if self._chrome_anchor_href:
                catxt = re.sub(r"\s+", " ", "".join(self._chrome_anchor_buf)).strip()
                if catxt:
                    self._record_link(catxt, self._chrome_anchor_href, in_chrome=True)
                self._chrome_anchor_buf.clear()
                self._chrome_anchor_href = None
            idx = len(self._chrome_stack) - 1 - self._chrome_stack[::-1].index(t)
            del self._chrome_stack[idx:]
            return

        if self._chrome_stack:
            if t == "a" and self._chrome_anchor_href:
                catxt = re.sub(r"\s+", " ", "".join(self._chrome_anchor_buf)).strip()
                if catxt:
                    self._record_link(catxt, self._chrome_anchor_href, in_chrome=True)
                self._chrome_anchor_buf.clear()
                self._chrome_anchor_href = None
            return

        if t == "title":
            self.in_title = False
        elif t in ("h1", "h2", "h3") and self._active_heading == t:
            htxt = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            self._heading_buf.clear()
            if htxt:
                self.headings.append({"level": t, "text": htxt})
                hashes = "#" * int(t[1])
                if self._heading_href:
                    if not any(lk["url"] == self._heading_href and lk["text"] == htxt[:90] for lk in self.links):
                        self._record_link(htxt, self._heading_href, in_chrome=False)
                    self._md_lines.append(f"{hashes} {self._format_md_link(htxt, self._heading_href)}")
                else:
                    self._md_lines.append(f"{hashes} {htxt}")
            self._active_heading = None
            self._heading_href = None
        elif t == "a" and self._active_anchor_href:
            if self._active_heading:
                atxt = re.sub(r"\s+", " ", "".join(self._anchor_buf)).strip()
                self._anchor_buf.clear()
                if atxt:
                    self._record_link(atxt, self._active_anchor_href, in_chrome=False)
                self._active_anchor_href = None
            else:
                self._flush_anchor_to_para()
        elif t == "li":
            if self._active_anchor_href:
                self._flush_anchor_to_para()
            self._flush_para()
            self._li_bullet_pending = False
        elif t in self.BLOCK_TAGS and t != "br":
            if self._active_anchor_href and "".join(self._anchor_buf).strip():
                self._flush_anchor_to_para()
            self._flush_para()

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._skip_stack:
            return
        if self._chrome_stack:
            if self._chrome_anchor_href:
                self._chrome_anchor_buf.append(data)
            return
        if self.in_title:
            self.title_parts.append(data)
        elif self._active_heading:
            self._heading_buf.append(data)
            if self._active_anchor_href:
                self._anchor_buf.append(data)
        elif self._active_anchor_href:
            self._anchor_buf.append(data)
        else:
            self._para_buf.append(data)

    def build_markdown(self, max_chars: int | None = MAX_CLEAN_MARKDOWN_CHARS) -> str:
        self._flush_anchor_to_para()
        self._flush_para()
        deduped: list[str] = []
        for ln in self._md_lines:
            if not deduped or deduped[-1] != ln:
                deduped.append(ln)
        if not deduped:
            return ""
        parts: list[str] = [deduped[0]]
        for prev_ln, curr_ln in zip(deduped, deduped[1:]):
            if prev_ln.startswith("- ") and curr_ln.startswith("- "):
                parts.append("\n" + curr_ln)
            else:
                parts.append("\n\n" + curr_ln)
        full_md = "".join(parts)
        return full_md[:max_chars] if max_chars is not None else full_md

    def release(self) -> None:
        """Free intermediate parser buffers immediately after extraction to stay inside 256MB RAM."""
        self.title_parts.clear()
        self.meta_robots.clear()
        self._chrome_links.clear()
        self._skip_stack.clear()
        self._chrome_stack.clear()
        self._json_ld_buf.clear()
        self._heading_buf.clear()
        self._anchor_buf.clear()
        self._chrome_anchor_buf.clear()
        self._md_lines.clear()
        self._para_buf.clear()


def _strip_inline_md(text: str) -> str:
    """Convert inline Markdown links/formatting to clean plain text for metadata fields."""
    cleaned = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", text)
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned)
    cleaned = re.sub(r"[`*_~]+", "", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _parse_native_markdown(
    raw_md: str,
    base_url: str,
) -> tuple[str, str, str, list[dict[str, str]], list[dict[str, str]], list[str], str]:
    """Parse native `text/markdown` / `text/x-markdown` payloads directly without HTMLParser corruption."""
    text = (raw_md or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")

    fm_title = ""
    fm_description = ""
    canonical_url = ""
    meta_robots: list[str] = []
    body = text

    if text.startswith("---\n"):
        end_idx = text.find("\n---\n", 4)
        sep_len = 5
        if end_idx == -1 and text.endswith("\n---"):
            end_idx = len(text) - 4
            sep_len = 4
        if 4 <= end_idx <= 4000:
            fm_block = text[4:end_idx]
            body = text[end_idx + sep_len :]
            for raw_line in fm_block.splitlines():
                m_kv = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.+?)\s*$", raw_line)
                if not m_kv:
                    continue
                k = m_kv.group(1).lower()
                v = m_kv.group(2).strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    v = v[1:-1].strip()
                if not v:
                    continue
                if k == "title" and not fm_title:
                    fm_title = v
                elif k in ("description", "summary", "og:description") and not fm_description:
                    fm_description = v
                elif k in ("canonical", "canonical_url") and not canonical_url:
                    canonical_url = urllib.parse.urljoin(base_url, v)
                elif k in ("robots", "noai"):
                    meta_robots.append(f"{k}:{v}")

    headings: list[dict[str, str]] = []
    links: list[dict[str, str]] = []
    quote_lines: list[str] = []
    first_para_lines: list[str] = []
    first_list_desc = ""

    in_fence = False
    fence_marker = ""
    collecting_quote = False
    quote_done = False
    collecting_para = False
    para_done = False

    link_pattern = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)(?:\s+['\"][^'\"]*['\"])?\)")
    heading_pattern = re.compile(r"^\s{0,3}(#{1,3})\s+(.+?)\s*#*\s*$")
    fence_pattern = re.compile(r"^\s{0,3}(`{3,}|~{3,})")

    for line in body.split("\n"):
        stripped = line.strip()
        m_fence = fence_pattern.match(line)
        if m_fence:
            marker = m_fence.group(1)
            if not in_fence:
                in_fence = True
                fence_marker = marker[0] * len(marker)
            elif stripped.startswith(fence_marker[0] * len(fence_marker)):
                in_fence = False
                fence_marker = ""
            if collecting_quote:
                quote_done = True
                collecting_quote = False
            if collecting_para:
                para_done = True
                collecting_para = False
            continue

        if in_fence:
            continue

        if len(links) < 60 and "[" in line and "](" in line:
            for m_lk in link_pattern.finditer(line):
                lbl = _strip_inline_md(m_lk.group(1))
                raw_href = m_lk.group(2).strip().strip("<>")
                if not lbl or not raw_href or raw_href.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                    continue
                resolved = urllib.parse.urljoin(base_url, raw_href)
                links.append({"text": lbl[:90], "url": resolved})
                if len(links) >= 60:
                    break

        m_h = heading_pattern.match(line)
        if m_h:
            lvl = f"h{len(m_h.group(1))}"
            htxt = _strip_inline_md(m_h.group(2))
            if htxt:
                headings.append({"level": lvl, "text": htxt})
            if collecting_quote:
                quote_done = True
                collecting_quote = False
            if collecting_para:
                para_done = True
                collecting_para = False
            continue

        if not stripped:
            if collecting_quote:
                quote_done = True
                collecting_quote = False
            if collecting_para:
                para_done = True
                collecting_para = False
            continue

        if stripped.startswith(">"):
            q_txt = stripped.lstrip(">").strip()
            if not quote_done and q_txt:
                collecting_quote = True
                quote_lines.append(q_txt)
            continue
        elif collecting_quote:
            quote_done = True
            collecting_quote = False

        if re.match(r"^(?:---+|\*\*\*+|___+)$", stripped) or stripped.startswith(("<!--", "<", "![", "|")):
            if collecting_para:
                para_done = True
                collecting_para = False
            continue

        if re.match(r"^(?:[-*+]|\d+\.)\s+", stripped):
            if collecting_para:
                para_done = True
                collecting_para = False
            if not first_list_desc:
                item_body = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", stripped)
                first_list_desc = _strip_inline_md(item_body)
            continue

        if not para_done:
            collecting_para = True
            first_para_lines.append(stripped)

    h1_title = next((h["text"] for h in headings if h["level"] == "h1"), "")
    any_heading_title = headings[0]["text"] if headings else ""
    title = (h1_title or fm_title or any_heading_title).strip()

    quote_desc = _strip_inline_md(" ".join(quote_lines))
    para_desc = _strip_inline_md(" ".join(first_para_lines))
    raw_desc = (fm_description or quote_desc or para_desc or first_list_desc).strip()
    if len(raw_desc) > 420:
        cut = raw_desc[:417].rsplit(" ", 1)[0].rstrip(",;:-")
        meta_description = f"{cut}..." if cut else raw_desc[:420]
    else:
        meta_description = raw_desc

    full_clean_md = re.sub(r"\n{3,}", "\n\n", body.strip())
    return title, meta_description, canonical_url, headings, links, meta_robots, full_clean_md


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


def _normalize_url(raw_url: str) -> str:
    u = raw_url.strip()
    # Preserve explicit scheme:// or known scheme: URLs while still allowing host:port shorthand.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u) and not re.match(
        r"^(?:file|javascript|data|vbscript|about):", u, flags=re.I
    ):
        u = "https://" + u
    return u


def extract_registrable_domain(raw_url: str) -> str:
    """Extract registrable domain (or scheme://netloc origin for IPs/single-label hosts)."""
    normalized = _normalize_url(raw_url)
    try:
        parsed = urllib.parse.urlparse(normalized)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return normalized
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


def _detect_waf_or_captcha(status: int, headers: dict[str, str], body: str) -> bool:
    """Return True when the response is a bot wall / WAF challenge / access refusal rather than real page content.

    Policy (conservative, zero bypass):
    - Any `401` / `403` / `429` homepage response is treated as blocked (including empty-body 403s).
    - `503` and other 4xx/5xx are blocked only with a WAF/bot-manager fingerprint (header, cookie or body marker),
      so ordinary outages and plain 404s are not mislabeled.
    """
    if status in BOT_WALL_STATUSES:
        return True
    if status < 400:
        return False

    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server = h.get("server", "").lower()
    if status == 503 and any(tok in server for tok in WAF_HEADER_SERVER_TOKENS):
        # Edge-product 503 interstitial (bot-manager challenge / rate shield), not an origin outage we can attribute.
        return True
    if any(name in h or any(k.startswith(name) for k in h) for name in WAF_HEADER_NAMES):
        return True
    if "datadome" in server:
        return True
    cookies = h.get("set-cookie", "").lower()
    if cookies and any(tok in cookies for tok in WAF_COOKIE_TOKENS):
        return True

    low_head = (body or "")[:4000].lower()
    if "access denied" in low_head and "reference #" in low_head:
        return True  # Akamai edge deny page
    return any(m in low_head for m in WAF_CHALLENGE_MARKERS)


def _evaluate_parser_ai_policy(rp: urllib.robotparser.RobotFileParser, target_url: str) -> dict[str, bool]:
    result: dict[str, bool] = {}
    for bot in AI_BOTS:
        result[bot] = bool(rp.can_fetch(bot, target_url))
    return result


def evaluate_robots_ai_policy(robots_txt: str, target_url: str) -> dict[str, bool]:
    """Evaluate per-bot allow/block decision from robots.txt for major AI crawlers."""
    rp = urllib.robotparser.RobotFileParser()
    rp.parse((robots_txt or "").splitlines())
    return _evaluate_parser_ai_policy(rp, target_url)


def validate_llms_txt_format(content: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in (content or "").splitlines() if ln.strip()]
    if not lines:
        return {
            "present": False,
            "has_h1_title": False,
            "has_summary_quote": False,
            "markdown_links_count": 0,
            "valid_spec": False,
        }
    has_h1 = lines[0].startswith("# ")
    has_quote = any(ln.startswith("> ") for ln in lines[:6])
    md_links = len(re.findall(r"\[[^\]]+\]\(https?://[^)]+\)", content))
    return {
        "present": True,
        "has_h1_title": has_h1,
        "has_summary_quote": has_quote,
        "markdown_links_count": md_links,
        "valid_spec": bool(has_h1 and md_links >= 1),
    }


def synthesize_llms_txt(
    root_url: str,
    title: str,
    description: str,
    headings: list[dict[str, str]],
    links: list[dict[str, str]],
) -> str:
    """Generate a standards-compliant `llms.txt` file ready to deploy at `/.well-known/llms.txt` or `/llms.txt`."""
    parsed = urllib.parse.urlparse(root_url)
    site_name = (title or parsed.netloc or "Website").strip()
    summary = (description or f"Official machine-readable index for {site_name}.").strip()
    out = [f"# {site_name}", "", f"> {summary}", ""]

    sec_headings = [h["text"] for h in headings if h["level"] in ("h1", "h2")][:6]
    if sec_headings:
        out.append("## Key Topics")
        for h in sec_headings:
            out.append(f"- {h}")
        out.append("")

    same_host_links: list[tuple[str, str]] = []
    seen: set[str] = set()
    for lk in links:
        lu = lk["url"]
        if lu in seen:
            continue
        if urllib.parse.urlparse(lu).netloc == parsed.netloc:
            seen.add(lu)
            same_host_links.append((lk["text"], lu))
        if len(same_host_links) >= 12:
            break

    out.append("## Primary Resources")
    out.append(f"- [Home]({root_url}): Main entrypoint")
    for text, lu in same_host_links:
        out.append(f"- [{text}]({lu})")
    return "\n".join(out) + "\n"


def _extract_prev_llms_present(snap: Mapping[str, Any]) -> tuple[bool, bool]:
    """Extract (has_field, value) safely across v1.0/v1.1 KV snapshots and full audit dicts."""
    if "llms_txt_present" in snap and snap.get("llms_txt_present") is not None:
        return True, bool(snap.get("llms_txt_present"))
    llms_obj = snap.get("llms_txt")
    if isinstance(llms_obj, Mapping) and "present" in llms_obj:
        return True, bool(llms_obj.get("present"))
    return False, False


def _extract_prev_accept_md(snap: Mapping[str, Any]) -> tuple[bool, bool]:
    if "accept_markdown_supported" in snap and snap.get("accept_markdown_supported") is not None:
        return True, bool(snap.get("accept_markdown_supported"))
    am_obj = snap.get("accept_markdown")
    if isinstance(am_obj, Mapping) and am_obj.get("checked") and "supported" in am_obj:
        return True, bool(am_obj.get("supported"))
    return False, False


def compute_snapshot_diff(prev_snap: dict[str, Any] | None, curr_snap: dict[str, Any]) -> dict[str, Any]:
    """Compare current domain AI-readiness snapshot against previous scheduled run (backward-compatible with v1.0/v1.1)."""
    if not prev_snap or not isinstance(prev_snap, Mapping):
        return {"has_previous": False, "drift_detected": False, "changes": []}

    changes: list[str] = []
    raw_prev_bots = prev_snap.get("ai_bots_allowed")
    raw_curr_bots = curr_snap.get("ai_bots_allowed")
    prev_bots = raw_prev_bots if isinstance(raw_prev_bots, Mapping) else {}
    curr_bots = raw_curr_bots if isinstance(raw_curr_bots, Mapping) else {}
    prev_bots_ci = {str(k).lower(): v for k, v in prev_bots.items()}

    # Compare only bots present in BOTH snapshots so v1.1 (8-bot) -> v1.2 (20-bot) upgrades never emit false drift.
    for bot in AI_BOTS:
        if bot not in curr_bots:
            continue
        if bot in prev_bots:
            prev_val = bool(prev_bots[bot])
        elif bot.lower() in prev_bots_ci:
            prev_val = bool(prev_bots_ci[bot.lower()])
        else:
            continue
        curr_val = bool(curr_bots[bot])
        if prev_val != curr_val:
            state_str = "ALLOWED" if curr_val else "BLOCKED"
            changes.append(f"robots.txt changed for {bot}: now {state_str}")

    has_prev_llms, prev_llms = _extract_prev_llms_present(prev_snap)
    has_curr_llms, curr_llms = _extract_prev_llms_present(curr_snap)
    if has_prev_llms and has_curr_llms and prev_llms != curr_llms:
        changes.append(f"llms.txt presence changed: {prev_llms} -> {curr_llms}")

    if "noai_directive_active" in prev_snap and "noai_directive_active" in curr_snap:
        if bool(prev_snap.get("noai_directive_active")) != bool(curr_snap.get("noai_directive_active")):
            changes.append(
                f"noai/noindex directive changed: {prev_snap.get('noai_directive_active')} -> {curr_snap.get('noai_directive_active')}"
            )

    if "http_status" in prev_snap and "http_status" in curr_snap:
        if prev_snap.get("http_status") != curr_snap.get("http_status"):
            changes.append(f"HTTP status changed: {prev_snap.get('http_status')} -> {curr_snap.get('http_status')}")

    has_prev_am, prev_am = _extract_prev_accept_md(prev_snap)
    has_curr_am, curr_am = _extract_prev_accept_md(curr_snap)
    if has_prev_am and has_curr_am and prev_am != curr_am:
        changes.append(f"Accept: text/markdown support changed: {prev_am} -> {curr_am}")

    return {
        "has_previous": True,
        "previous_checked_at": str(prev_snap.get("checked_at") or ""),
        "drift_detected": len(changes) > 0,
        "changes": changes,
    }


def _ssrf_blocked_result(url: str, domain: str, checked_at: str, reason: str) -> dict[str, Any]:
    return {
        "url": url,
        "domain": domain,
        "checked_at": checked_at,
        "status": "ssrf_blocked",
        "http_status": 0,
        "error": reason,
        "ai_readiness_score_100": 0,
    }


def audit_single_url(
    raw_url: str,
    *,
    fetcher: HttpFetcher = default_http_fetcher,
    previous_snapshot: dict[str, Any] | None = None,
    generate_llms_txt: bool = True,
    include_clean_markdown: bool = True,
    host_cache: HostBootstrapCache | None = None,
) -> dict[str, Any]:
    """Run deterministic 256MB pure-HTTP AI-Readiness audit on a single URL."""
    url = _normalize_url(raw_url)
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        parsed = urllib.parse.urlparse(url)
        netloc = parsed.netloc
        host_low = (parsed.hostname or "").strip().lower()
    except ValueError as exc:
        return _ssrf_blocked_result(url, "", checked_at, f"Invalid URL: {exc}")

    if parsed.scheme not in ("http", "https"):
        return _ssrf_blocked_result(url, netloc, checked_at, f"Disallowed scheme: {parsed.scheme}")
    if parsed.username is not None or parsed.password is not None:
        return _ssrf_blocked_result(url, netloc, checked_at, "Blocked URL containing embedded credentials")

    lexical_err = _is_blocked_host_lexical(host_low)
    if lexical_err:
        return _ssrf_blocked_result(url, netloc, checked_at, lexical_err)

    origin = f"{parsed.scheme}://{netloc}"
    cache = host_cache or HostBootstrapCache()

    # 1. Singleflight per-origin robots.txt
    robots_entry = cache.get_robots(origin, fetcher)
    if robots_entry.get("ssrf_blocked_reason"):
        return _ssrf_blocked_result(url, parsed.netloc, checked_at, str(robots_entry["ssrf_blocked_reason"]))

    robots_present = bool(robots_entry.get("robots_present"))
    robots_http_status = int(robots_entry.get("robots_http_status") or 0)
    rp = robots_entry.get("parser")
    if isinstance(rp, urllib.robotparser.RobotFileParser):
        ai_bots_allowed = _evaluate_parser_ai_policy(rp, url)
    else:
        ai_bots_allowed = evaluate_robots_ai_policy("", url)

    # 2. Fetch target page (raw HTML seen by non-JS AI crawlers)
    p_status, p_headers, p_body = _call_fetcher(fetcher, url, 10.0)
    if _detect_waf_or_captcha(p_status, p_headers, p_body):
        del p_body
        snap = {
            "url": url,
            "domain": parsed.netloc,
            "checked_at": checked_at,
            "status": "blocked_by_waf_or_captcha",
            "http_status": p_status,
            "ai_readiness_score_100": 0,
            "robots_txt_present": robots_present,
            "robots_http_status": robots_http_status,
            "ai_bots_allowed": ai_bots_allowed,
            "llms_txt_present": False,
            "noai_directive_active": False,
            "note": "Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries.",
        }
        snap["drift"] = compute_snapshot_diff(previous_snapshot, snap)
        return snap

    if p_status == 0:
        del p_body
        if "x-ssrf-blocked" in p_headers:
            return _ssrf_blocked_result(url, parsed.netloc, checked_at, str(p_headers["x-ssrf-blocked"]))
        return {
            "url": url,
            "domain": parsed.netloc,
            "checked_at": checked_at,
            "status": "network_error",
            "http_status": 0,
            "error": p_headers.get("x-fetch-error", "Connection failed"),
            "ai_readiness_score_100": 0,
        }

    # 3. Singleflight per-origin /llms.txt (with /.well-known/llms.txt fallback) & Accept: text/markdown probe
    llms_entry = cache.get_llms(origin, fetcher)
    if llms_entry.get("ssrf_blocked_reason"):
        del p_body
        return _ssrf_blocked_result(url, parsed.netloc, checked_at, str(llms_entry["ssrf_blocked_reason"]))
    llms_info = dict(llms_entry["info"])

    accept_md_info = cache.get_accept_markdown(origin, url, fetcher)
    if accept_md_info.get("ssrf_blocked_reason"):
        del p_body
        return _ssrf_blocked_result(url, parsed.netloc, checked_at, str(accept_md_info["ssrf_blocked_reason"]))

    # 4. Parse response body (native Markdown vs raw HTML) and release raw body immediately for 256MB RAM envelope
    effective_url = p_headers.get("x-final-url") or url
    p_ctype_raw = p_headers.get("content-type", "").strip()
    p_ctype_low = p_ctype_raw.lower()
    is_native_markdown = p_ctype_low.startswith("text/markdown") or p_ctype_low.startswith("text/x-markdown")

    if is_native_markdown and 200 <= p_status < 300 and not accept_md_info.get("checked"):
        accept_md_info = {
            **accept_md_info,
            "checked": True,
            "supported": True,
            "http_status": p_status,
            "content_type": p_ctype_raw,
        }

    if is_native_markdown:
        (
            title,
            meta_description,
            canonical_url,
            headings,
            links,
            meta_robots,
            full_clean_md,
        ) = _parse_native_markdown(p_body, effective_url)
        del p_body
        json_ld_types: list[str] = []
    else:
        parser = _RawHtmlAuditor(effective_url)
        try:
            parser.feed(p_body)
            parser.close()
            del p_body
            title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip()
            meta_description = parser.meta_description
            canonical_url = parser.canonical_url
            json_ld_types = sorted(set(parser.json_ld_types))
            headings = list(parser.headings)
            links = list(parser.links) or list(parser._chrome_links)
            meta_robots = list(parser.meta_robots)
            full_clean_md = parser.build_markdown(max_chars=None)
        finally:
            parser.release()

    full_md_len = len(full_clean_md)
    est_tokens = max(1, full_md_len // 4) if full_md_len else 0
    content_fp = hashlib.sha256(f"{title}\n{meta_description}\n{full_clean_md}".encode("utf-8")).hexdigest()[:16]
    clean_md = full_clean_md[:MAX_CLEAN_MARKDOWN_CHARS] if include_clean_markdown else ""
    del full_clean_md

    x_robots = p_headers.get("x-robots-tag", "")
    directives_blob = (" ".join(meta_robots) + " " + x_robots).lower()
    noai_active = any(tok in directives_blob for tok in ("noai", "noimageai", "noindex"))

    # 5. Deterministic AI-Readiness Score (0-100)
    allowed_ratio = sum(1 for v in ai_bots_allowed.values() if v) / len(AI_BOTS)
    score = 0
    if 200 <= p_status < 300:
        score += 20
    score += int(round(30 * allowed_ratio))
    if not noai_active:
        score += 10
    if llms_info.get("present"):
        score += 15 + (5 if llms_info.get("valid_spec") else 0)
    if full_md_len >= 200:
        score += 10
    if json_ld_types or (is_native_markdown and bool(headings or full_md_len >= 80)):
        score += 5
    if (title and meta_description) or (is_native_markdown and bool(title) and full_md_len >= 80):
        score += 5
    score = min(100, score)

    norm_target_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or '/'}" + (
        f"?{parsed.query}" if parsed.query else ""
    )
    fingerprint_payload = json.dumps(
        {
            "url": norm_target_url,
            "domain": parsed.netloc.lower(),
            "http_status": p_status,
            "ai_bots_allowed": ai_bots_allowed,
            "llms_txt_present": bool(llms_info.get("present")),
            "noai_directive_active": noai_active,
            "accept_markdown_supported": bool(accept_md_info.get("supported")),
            "content_sha256": content_fp,
        },
        sort_keys=True,
    )
    snap_hash = hashlib.sha256(fingerprint_payload.encode("utf-8")).hexdigest()[:16]

    result: dict[str, Any] = {
        "url": url,
        "domain": parsed.netloc,
        "checked_at": checked_at,
        "status": "audited",
        "http_status": p_status,
        "content_type": p_ctype_raw,
        "snapshot_sha256": snap_hash,
        "ai_readiness_score_100": score,
        "robots_txt_present": robots_present,
        "robots_http_status": robots_http_status,
        "ai_bots_allowed": ai_bots_allowed,
        "noai_directive_active": noai_active,
        "llms_txt": llms_info,
        "accept_markdown": accept_md_info,
        "raw_html_metadata": {
            "title": title,
            "meta_description": meta_description,
            "canonical_url": canonical_url,
            "json_ld_types": json_ld_types,
            "h1_h3_count": len(headings),
            "js_only_empty_shell_warning": full_md_len < 80,
        },
        "estimated_llm_tokens": est_tokens,
    }
    diff_curr: dict[str, Any] = {
        **result,
        "llms_txt_present": bool(llms_info.get("present")),
    }
    if accept_md_info.get("checked"):
        diff_curr["accept_markdown_supported"] = bool(accept_md_info.get("supported"))
    result["drift"] = compute_snapshot_diff(previous_snapshot, diff_curr)

    if include_clean_markdown:
        result["clean_markdown"] = clean_md
    if generate_llms_txt:
        result["generated_llms_txt"] = synthesize_llms_txt(
            origin,
            title,
            meta_description,
            headings,
            links,
        )
    return result


def audit_urls_concurrent(
    urls: list[str],
    *,
    fetcher: HttpFetcher = default_http_fetcher,
    previous_snapshots: Mapping[str, dict[str, Any] | None] | None = None,
    generate_llms_txt: bool = True,
    include_clean_markdown: bool = True,
    host_cache: HostBootstrapCache | None = None,
    max_workers: int = MAX_CONCURRENT_WORKERS,
    max_per_host: int = MAX_HOST_CONCURRENCY,
    audit_fn: Callable[..., dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Audit multiple URLs concurrently using `ThreadPoolExecutor(8)` + per-host `Semaphore(2)`, preserving input order."""
    if not urls:
        return []

    cache = host_cache or HostBootstrapCache()
    limiter = HostConcurrencyLimiter(max_per_host=max_per_host)
    target_fn = audit_fn or audit_single_url

    accepts_host_cache = False
    accepts_fetcher = False
    try:
        sig = inspect.signature(target_fn)
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        accepts_host_cache = has_varkw or "host_cache" in sig.parameters
        accepts_fetcher = has_varkw or "fetcher" in sig.parameters
    except (TypeError, ValueError):
        pass

    def _run_one(target_url: str) -> dict[str, Any]:
        sem = limiter.semaphore_for(target_url)
        with sem:
            kwargs: dict[str, Any] = {
                "previous_snapshot": previous_snapshots.get(target_url) if previous_snapshots else None,
                "generate_llms_txt": generate_llms_txt,
                "include_clean_markdown": include_clean_markdown,
            }
            if accepts_fetcher:
                kwargs["fetcher"] = fetcher
            if accepts_host_cache:
                kwargs["host_cache"] = cache
            return target_fn(target_url, **kwargs)

    worker_count = max(1, min(int(max_workers), len(urls)))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [executor.submit(_run_one, u) for u in urls]
        return [fut.result() for fut in futures]


def discover_sitemap_urls(
    root_url: str,
    max_urls: int = 25,
    fetcher: HttpFetcher = default_http_fetcher,
) -> list[str]:
    """Discover same-host URLs from `/sitemap.xml` (up to `max_urls <= 200`) for agency multi-page audits."""
    url = _normalize_url(root_url)
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return [url]
    origin = f"{parsed.scheme}://{parsed.netloc}"
    cap = max(1, min(int(max_urls), 200))

    status, _, xml_body = _call_fetcher(fetcher, f"{origin}/sitemap.xml", 10.0)
    discovered: list[str] = [url]
    seen: set[str] = {url.rstrip("/")}
    if status != 200 or not xml_body:
        del xml_body
        return discovered

    locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", xml_body, flags=re.I)
    del xml_body
    child_xmls = [u for u in locs if u.lower().endswith(".xml")]
    page_urls = [u for u in locs if not u.lower().endswith(".xml")]
    if not page_urls and child_xmls:
        c_status, _, c_body = _call_fetcher(fetcher, child_xmls[0], 10.0)
        if c_status == 200 and c_body:
            page_urls = [
                u for u in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", c_body, flags=re.I) if not u.lower().endswith(".xml")
            ]
        del c_body

    for cand in page_urls:
        c_parsed = urllib.parse.urlparse(cand)
        if c_parsed.netloc.lower() != parsed.netloc.lower():
            continue
        norm = cand.rstrip("/")
        if norm not in seen:
            seen.add(norm)
            discovered.append(cand)
            if len(discovered) >= cap:
                break
    return discovered


def build_kv_llms_txt(results: list[dict[str, Any]]) -> str:
    """Build consolidated `LLMS_TXT` Key-Value artifact from billed/audited dataset items."""
    audited = [r for r in results if r.get("status") == "audited"]
    if not audited:
        return "# No Audited Pages Available\n\n> No billable pages completed auditing in this run.\n"
    if len(audited) == 1 and audited[0].get("generated_llms_txt"):
        return str(audited[0]["generated_llms_txt"])

    primary = audited[0]
    meta = primary.get("raw_html_metadata") or {}
    site_name = str(meta.get("title") or primary.get("domain") or "Audited Site").strip()
    summary = str(meta.get("meta_description") or f"Consolidated AI-Readiness llms.txt index across {len(audited)} audited page(s).").strip()

    lines: list[str] = [f"# {site_name}", "", f"> {summary}", ""]

    by_domain: dict[str, list[dict[str, Any]]] = {}
    for item in audited:
        dom = str(item.get("domain") or "unknown")
        by_domain.setdefault(dom, []).append(item)

    if len(by_domain) == 1:
        lines.append("## Audited Resources")
        for item in audited:
            imeta = item.get("raw_html_metadata") or {}
            ptitle = str(imeta.get("title") or item.get("url") or "Page").strip()
            pdesc = str(imeta.get("meta_description") or "").strip()
            suffix = f": {pdesc}" if pdesc else ""
            lines.append(f"- [{ptitle}]({item.get('url', '')}){suffix}")
    else:
        for dom, items in by_domain.items():
            lines.append(f"## {dom}")
            for item in items:
                imeta = item.get("raw_html_metadata") or {}
                ptitle = str(imeta.get("title") or item.get("url") or "Page").strip()
                pdesc = str(imeta.get("meta_description") or "").strip()
                suffix = f": {pdesc}" if pdesc else ""
                lines.append(f"- [{ptitle}]({item.get('url', '')}){suffix}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate string cleanly on a UTF-8 character boundary so encoded byte size <= `max_bytes`."""
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def build_kv_llms_full_txt(results: list[dict[str, Any]], *, max_bytes: int = MAX_LLMS_FULL_BYTES) -> str:
    """Build `LLMS_FULL_TXT` concatenating clean Markdown across audited pages, strictly capped <= `max_bytes` (1.5MB)."""
    cap = max(256, int(max_bytes))
    audited = [r for r in results if r.get("status") == "audited"]
    if not audited:
        msg = "# No Audited Pages Available\n\n> No billable pages completed auditing in this run.\n"
        return _truncate_utf8(msg, cap)

    header = (
        f"# Full LLM Context Corpus\n\n"
        f"> Generated by AI-Readiness Drift Monitor v{__version__} | Audited pages: {len(audited)}\n"
    )
    chunks: list[str] = [header]
    used_bytes = len(header.encode("utf-8"))
    trunc_note_reserve = 128
    included_count = 0
    truncated = False

    for item in audited:
        imeta = item.get("raw_html_metadata") or {}
        ptitle = str(imeta.get("title") or item.get("url") or "Untitled").strip()
        pdesc = str(imeta.get("meta_description") or "").strip()
        body = str(item.get("clean_markdown") or pdesc or "(clean_markdown disabled or empty)").strip()
        section = (
            f"\n---\n\n"
            f"## {ptitle}\n"
            f"Source: {item.get('url', '')}\n"
            f"AI-Readiness Score: {item.get('ai_readiness_score_100', 0)}/100 | "
            f"Estimated Tokens: {item.get('estimated_llm_tokens', 0)}\n\n"
            f"{body}\n"
        )
        sec_bytes = len(section.encode("utf-8"))
        if used_bytes + sec_bytes + trunc_note_reserve <= cap:
            chunks.append(section)
            used_bytes += sec_bytes
            included_count += 1
        else:
            remaining = cap - used_bytes - trunc_note_reserve
            if remaining > 120:
                partial = _truncate_utf8(section, remaining)
                if partial.strip():
                    chunks.append(partial)
                    used_bytes += len(partial.encode("utf-8"))
                    included_count += 1
            truncated = True
            break

    if truncated:
        note = f"\n\n---\n<!-- Truncated at {cap} byte cap ({included_count}/{len(audited)} pages included) -->\n"
        chunks.append(_truncate_utf8(note, max(0, cap - used_bytes)))

    output = "".join(chunks)
    if len(output.encode("utf-8")) > cap:
        output = _truncate_utf8(output, cap)
    return output


def build_agency_geo_report(results: list[dict[str, Any]], *, monitor_key: str = "default-weekly-monitor") -> str:
    """Generate executive `AGENCY_GEO_REPORT.md` Markdown report covering scores, 20 bots, llms.txt, Accept: text/markdown, and drift."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    audited = [r for r in results if r.get("status") == "audited"]
    waf_blocked = [r for r in results if r.get("status") == "blocked_by_waf_or_captcha"]
    ssrf_blocked = [r for r in results if r.get("status") == "ssrf_blocked"]
    errors = [r for r in results if r.get("status") == "network_error"]
    drift_items = [r for r in results if (r.get("drift") or {}).get("drift_detected")]

    avg_score = round(sum(int(r.get("ai_readiness_score_100", 0)) for r in audited) / len(audited), 1) if audited else 0.0

    lines: list[str] = [
        "# Agency GEO & AI-Readiness Report",
        "",
        f"- **Engine Version:** `v{__version__}`",
        f"- **Generated At (UTC):** `{generated_at}`",
        f"- **Monitor Key:** `{monitor_key}`",
        f"- **Total Processed:** `{len(results)}` (Audited: `{len(audited)}`, WAF/CAPTCHA: `{len(waf_blocked)}`, Network Error: `{len(errors)}`, SSRF Blocked: `{len(ssrf_blocked)}`)",
        f"- **Average AI-Readiness Score:** **{avg_score} / 100**",
        f"- **Drift Alerts Detected:** `{len(drift_items)}`",
        "",
    ]

    if audited:
        by_domain: dict[str, list[dict[str, Any]]] = {}
        for r in audited:
            by_domain.setdefault(str(r.get("domain") or "unknown"), []).append(r)

        lines.extend(
            [
                "## Domain Scorecard",
                "",
                "| Domain | Pages | Avg Score | `robots.txt` | Bots Allowed | `llms.txt` | `Accept: text/markdown` | Drift |",
                "|---|---:|---:|---|---:|---|---|---|",
            ]
        )

        for dom, items in by_domain.items():
            rep = items[0]
            d_avg = round(sum(int(i.get("ai_readiness_score_100", 0)) for i in items) / len(items), 1)
            bots_map = rep.get("ai_bots_allowed") or {}
            allowed_cnt = sum(1 for b in AI_BOTS if bots_map.get(b))
            llms = rep.get("llms_txt") or {}
            if llms.get("present"):
                loc = llms.get("location") or "/llms.txt"
                llms_lbl = f"Yes (`{loc}`, {'valid' if llms.get('valid_spec') else 'draft'})"
            else:
                llms_lbl = "Missing"
            am = rep.get("accept_markdown") or {}
            if am.get("checked"):
                am_lbl = "Supported" if am.get("supported") else "HTML only"
            else:
                am_lbl = "Not checked"
            has_drift = any((i.get("drift") or {}).get("drift_detected") for i in items)
            lines.append(
                f"| `{dom}` | {len(items)} | **{d_avg}** | {'Yes' if rep.get('robots_txt_present') else 'Missing'} | "
                f"{allowed_cnt}/{len(AI_BOTS)} | {llms_lbl} | {am_lbl} | {'YES' if has_drift else 'No'} |"
            )
        lines.append("")

        lines.extend(["## 2026 AI Crawler Policy Breakdown (20 Bots)", ""])
        for dom, items in by_domain.items():
            rep = items[0]
            bots_map = rep.get("ai_bots_allowed") or {}
            lines.append(f"### `{dom}`")
            for cat_name, cat_bots in AI_BOT_CATEGORIES.items():
                allowed_list = [b for b in cat_bots if bots_map.get(b)]
                blocked_list = [b for b in cat_bots if b in bots_map and not bots_map.get(b)]
                blocked_txt = ", ".join(blocked_list) if blocked_list else "None"
                lines.append(
                    f"- **{cat_name}:** {len(allowed_list)}/{len(cat_bots)} allowed (Blocked: `{blocked_txt}`)"
                )
            lines.append("")

    if drift_items:
        lines.extend(["## Drift Alerts", ""])
        for item in drift_items:
            changes = (item.get("drift") or {}).get("changes") or []
            lines.append(f"- **`{item.get('url', '')}`**: " + "; ".join(str(c) for c in changes))
        lines.append("")

    # Actionable recommendations
    recs: list[str] = []
    if any(not ((r.get("llms_txt") or {}).get("present")) for r in audited):
        recs.append("Deploy the generated `LLMS_TXT` KV artifact to `/llms.txt` (or `/.well-known/llms.txt`) for domains missing a machine-readable index.")
    if any(((r.get("raw_html_metadata") or {}).get("js_only_empty_shell_warning")) for r in audited):
        recs.append("Enable Server-Side Rendering (SSR) or static prerendering for pages flagged with `js_only_empty_shell_warning` (<80 chars raw non-JS content).")
    if any(
        not ((r.get("raw_html_metadata") or {}).get("json_ld_types"))
        and not str(r.get("content_type") or "").lower().startswith(("text/markdown", "text/x-markdown"))
        for r in audited
    ):
        recs.append("Add Schema.org JSON-LD (`Organization`, `Article`, `Product`, or `SoftwareApplication`) to improve LLM entity grounding.")
    if any((r.get("accept_markdown") or {}).get("checked") and not (r.get("accept_markdown") or {}).get("supported") for r in audited):
        recs.append("Consider enabling `Accept: text/markdown` content negotiation (e.g., Cloudflare Markdown for Agents) to lower crawler token overhead.")
    if any(r.get("noai_directive_active") for r in audited):
        recs.append("Review `noai`/`noindex` headers or meta tags on pages intentionally meant to be cited by AI search engines.")
    if waf_blocked:
        recs.append(f"{len(waf_blocked)} URL(s) returned WAF/CAPTCHA challenges (`$0` charged); whitelist verified AI crawlers or crawler IPs if AI visibility is desired.")

    lines.extend(["## Recommendations", ""])
    if recs:
        for rec in recs:
            lines.append(f"- {rec}")
    else:
        lines.append("- All audited pages pass core AI-Readiness checks (`robots.txt`, `llms.txt`, non-JS prose, metadata).")
    lines.append("")
    return "\n".join(lines)
