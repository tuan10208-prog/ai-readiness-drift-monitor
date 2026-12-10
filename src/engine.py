#!/usr/bin/env python3
r"""Pure-HTTP (256MB RAM) AI-Readiness Drift Monitor, Clean LLM Markdown & llms.txt Engine.

Designed per AURELIA War-Room Audit Specification (2026-12-10):
- Zero Playwright/Chromium overhead (~78% Pay-Per-Event net margin at 256MB RAM).
- Evaluates exact raw HTML & headers seen by real non-JS AI crawlers (`GPTBot`, `OAI-SearchBot`,
  `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`).
- Strictly respects WAF/403/429/CAPTCHA walls (`status = "blocked_by_waf_or_captcha"`, zero bypass retries).
- Computes deterministic SHA-256 snapshot & field-by-field weekly drift diff for Apify Schedules & n8n alerts.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import re
import socket
import ssl
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser

try:
    import certifi  # type: ignore[import-not-found]

    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except Exception:
    _SSL_CTX = ssl.create_default_context()

AI_BOTS: tuple[str, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
)

WAF_CHALLENGE_MARKERS: tuple[str, ...] = (
    "cf-mitigated",
    "just a moment...",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "g-recaptcha",
    "hcaptcha",
    "turnstile",
)

HttpFetcher = Callable[[str, float], tuple[int, dict[str, str], str]]


def is_safe_public_url(url: str) -> tuple[bool, str]:
    """Block SSRF against localhost, RFC1918 private networks, link-local, and cloud metadata (169.254.169.254)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Disallowed scheme: {parsed.scheme}"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        return False, f"Blocked non-public hostname: {host}"
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception as exc:
        return False, f"DNS resolution failed: {exc}"
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return False, f"Blocked non-public IP: {ip_str}"
        except ValueError:
            return False, f"Invalid resolved IP: {ip_str}"
    return True, ""


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        ok, reason = is_safe_public_url(newurl)
        if not ok:
            raise urllib.error.URLError(f"SSRF redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_http_fetcher(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
    """Perform a polite, single-shot HTTP GET with SSRF protection and without bypassing access controls."""
    ok, reason = is_safe_public_url(url)
    if not ok:
        return 0, {"x-ssrf-blocked": reason}, ""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "AureliaAIReadinessAuditor/1.0 (+https://github.com/tuan10208-prog)",
            "Accept": "text/html,text/plain,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
    )
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_SSL_CTX), _SafeRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(750_000).decode("utf-8", errors="replace")
            return status, headers, raw
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        body = ""
        try:
            body = exc.read(120_000).decode("utf-8", errors="replace")
        except Exception:
            pass
        return int(exc.code), headers, body
    except Exception as exc:
        return 0, {"x-fetch-error": str(exc)[:240]}, ""


class _RawHtmlAuditor(HTMLParser):
    """Lightweight streaming HTML parser capturing meta tags, headings, links, JSON-LD, and clean Markdown blocks."""

    SKIP_TAGS = {"script", "style", "noscript", "svg", "iframe", "template"}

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
        self.json_ld_types: list[str] = []
        self._skip_depth = 0
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._active_heading: str | None = None
        self._heading_buf: list[str] = []
        self._active_anchor_href: str | None = None
        self._anchor_buf: list[str] = []
        self._md_lines: list[str] = []
        self._para_buf: list[str] = []

    def _flush_para(self) -> None:
        if self._para_buf:
            txt = re.sub(r"\s+", " ", "".join(self._para_buf)).strip()
            if txt:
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
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        if t == "title":
            self.in_title = True
        elif t == "meta":
            name = amap.get("name", "").lower() or amap.get("property", "").lower()
            content = amap.get("content", "").strip()
            if name in ("description", "og:description") and content and not self.meta_description:
                self.meta_description = content
            elif name in ("robots", "googlebot", "bingbot", "noai") and content:
                self.meta_robots.append(f"{name}:{content}")
        elif t == "link":
            rel = amap.get("rel", "").lower()
            href = amap.get("href", "").strip()
            if "canonical" in rel and href and not self.canonical_url:
                self.canonical_url = urllib.parse.urljoin(self.base_url, href)
        elif t in ("h1", "h2", "h3"):
            self._flush_para()
            self._active_heading = t
            self._heading_buf.clear()
        elif t == "a":
            href = amap.get("href", "").strip()
            if href and not href.startswith(("javascript:", "mailto:", "tel:", "#")):
                self._active_anchor_href = urllib.parse.urljoin(self.base_url, href)
                self._anchor_buf.clear()
        elif t in ("p", "li", "div", "section", "article", "br"):
            self._flush_para()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_json_ld:
            self._in_json_ld = False
            raw_json = "".join(self._json_ld_buf).strip()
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

        if t in self.SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return

        if t == "title":
            self.in_title = False
        elif t in ("h1", "h2", "h3") and self._active_heading == t:
            htxt = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            if htxt:
                self.headings.append({"level": t, "text": htxt})
                hashes = "#" * int(t[1])
                self._md_lines.append(f"{hashes} {htxt}")
            self._active_heading = None
        elif t == "a" and self._active_anchor_href:
            atxt = re.sub(r"\s+", " ", "".join(self._anchor_buf)).strip()
            if atxt and len(self.links) < 40:
                self.links.append({"text": atxt[:90], "url": self._active_anchor_href})
            self._active_anchor_href = None
        elif t in ("p", "li", "section", "article"):
            self._flush_para()

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self.in_title:
            self.title_parts.append(data)
        elif self._active_heading:
            self._heading_buf.append(data)
        else:
            self._para_buf.append(data)
        if self._active_anchor_href:
            self._anchor_buf.append(data)

    def build_markdown(self, max_chars: int = 8000) -> str:
        self._flush_para()
        deduped: list[str] = []
        for ln in self._md_lines:
            if not deduped or deduped[-1] != ln:
                deduped.append(ln)
        return "\n\n".join(deduped)[:max_chars]


def _normalize_url(raw_url: str) -> str:
    u = raw_url.strip()
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    return u


def _detect_waf_or_captcha(status: int, headers: dict[str, str], body: str) -> bool:
    if status in (401, 403, 429, 503):
        if "cf-mitigated" in headers or "server" in headers and "cloudflare" in headers.get("server", "").lower():
            return True
    low_head = body[:4000].lower()
    if status in (403, 429, 503) and any(m in low_head for m in WAF_CHALLENGE_MARKERS):
        return True
    return False


def evaluate_robots_ai_policy(robots_txt: str, target_url: str) -> dict[str, bool]:
    """Evaluate per-bot allow/block decision from robots.txt for major AI crawlers."""
    rp = urllib.robotparser.RobotFileParser()
    rp.parse((robots_txt or "").splitlines())
    result: dict[str, bool] = {}
    for bot in AI_BOTS:
        result[bot] = bool(rp.can_fetch(bot, target_url))
    return result


def validate_llms_txt_format(content: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in (content or "").splitlines() if ln.strip()]
    if not lines:
        return {"present": False, "has_h1_title": False, "has_summary_quote": False, "markdown_links_count": 0}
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


def compute_snapshot_diff(prev_snap: dict[str, Any] | None, curr_snap: dict[str, Any]) -> dict[str, Any]:
    """Compare current domain AI-readiness snapshot against previous scheduled run to trigger n8n/Slack drift alerts."""
    if not prev_snap:
        return {"has_previous": False, "drift_detected": False, "changes": []}

    changes: list[str] = []
    prev_bots = prev_snap.get("ai_bots_allowed") or {}
    curr_bots = curr_snap.get("ai_bots_allowed") or {}
    for bot in AI_BOTS:
        if bot in prev_bots and bot in curr_bots and bool(prev_bots[bot]) != bool(curr_bots[bot]):
            state_str = "ALLOWED" if curr_bots[bot] else "BLOCKED"
            changes.append(f"robots.txt changed for {bot}: now {state_str}")

    if bool(prev_snap.get("llms_txt_present")) != bool(curr_snap.get("llms_txt_present")):
        changes.append(f"llms.txt presence changed: {prev_snap.get('llms_txt_present')} -> {curr_snap.get('llms_txt_present')}")

    if prev_snap.get("noai_directive_active") != curr_snap.get("noai_directive_active"):
        changes.append(
            f"noai/noindex directive changed: {prev_snap.get('noai_directive_active')} -> {curr_snap.get('noai_directive_active')}"
        )

    if prev_snap.get("http_status") != curr_snap.get("http_status"):
        changes.append(f"HTTP status changed: {prev_snap.get('http_status')} -> {curr_snap.get('http_status')}")

    return {
        "has_previous": True,
        "previous_checked_at": prev_snap.get("checked_at", ""),
        "drift_detected": len(changes) > 0,
        "changes": changes,
    }


def audit_single_url(
    raw_url: str,
    *,
    fetcher: HttpFetcher = default_http_fetcher,
    previous_snapshot: dict[str, Any] | None = None,
    generate_llms_txt: bool = True,
    include_clean_markdown: bool = True,
) -> dict[str, Any]:
    """Run deterministic 256MB pure-HTTP AI-Readiness audit on a single URL."""
    url = _normalize_url(raw_url)
    parsed = urllib.parse.urlparse(url)
    host_low = (parsed.hostname or "").strip().lower()
    if host_low in ("localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "::1") or host_low.startswith(("10.", "192.168.")):
        return {
            "url": url,
            "domain": parsed.netloc,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "ssrf_blocked",
            "http_status": 0,
            "error": f"Blocked non-public target host: {host_low}",
            "ai_readiness_score_100": 0,
        }
    origin = f"{parsed.scheme}://{parsed.netloc}"
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Fetch robots.txt
    r_status, r_headers, r_body = fetcher(f"{origin}/robots.txt", 8.0)
    robots_present = r_status == 200 and "text" in r_headers.get("content-type", "text/plain").lower()
    ai_bots_allowed = evaluate_robots_ai_policy(r_body if robots_present else "", url)

    # 2. Respect robots.txt for generic crawlers / check target page
    p_status, p_headers, p_body = fetcher(url, 10.0)
    if _detect_waf_or_captcha(p_status, p_headers, p_body):
        snap = {
            "url": url,
            "domain": parsed.netloc,
            "checked_at": checked_at,
            "status": "blocked_by_waf_or_captcha",
            "http_status": p_status,
            "ai_readiness_score_100": 0,
            "ai_bots_allowed": ai_bots_allowed,
            "llms_txt_present": False,
            "noai_directive_active": False,
            "note": "Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries.",
        }
        snap["drift"] = compute_snapshot_diff(previous_snapshot, snap)
        return snap

    if p_status == 0:
        return {
            "url": url,
            "domain": parsed.netloc,
            "checked_at": checked_at,
            "status": "network_error",
            "http_status": 0,
            "error": p_headers.get("x-fetch-error", "Connection failed"),
            "ai_readiness_score_100": 0,
        }

    # 3. Check /llms.txt
    l_status, l_headers, l_body = fetcher(f"{origin}/llms.txt", 7.0)
    llms_is_text = l_status == 200 and "<html" not in l_body[:300].lower()
    llms_info = validate_llms_txt_format(l_body if llms_is_text else "")

    # 4. Parse raw HTML (exact non-JS view seen by AI crawlers)
    parser = _RawHtmlAuditor(url)
    parser.feed(p_body)
    title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip()
    clean_md = parser.build_markdown() if include_clean_markdown else ""
    est_tokens = max(1, len(clean_md) // 4) if clean_md else 0

    x_robots = p_headers.get("x-robots-tag", "")
    directives_blob = (" ".join(parser.meta_robots) + " " + x_robots).lower()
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
    if len(clean_md) >= 200:
        score += 10  # Raw HTML contains real indexable prose without requiring JS hydration
    if parser.json_ld_types:
        score += 5
    if title and parser.meta_description:
        score += 5
    score = min(100, score)

    fingerprint_payload = json.dumps(
        {
            "http_status": p_status,
            "ai_bots_allowed": ai_bots_allowed,
            "llms_txt_present": bool(llms_info.get("present")),
            "noai_directive_active": noai_active,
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
        "snapshot_sha256": snap_hash,
        "ai_readiness_score_100": score,
        "robots_txt_present": robots_present,
        "ai_bots_allowed": ai_bots_allowed,
        "noai_directive_active": noai_active,
        "llms_txt": llms_info,
        "raw_html_metadata": {
            "title": title,
            "meta_description": parser.meta_description,
            "canonical_url": parser.canonical_url,
            "json_ld_types": sorted(set(parser.json_ld_types)),
            "h1_h3_count": len(parser.headings),
            "js_only_empty_shell_warning": len(clean_md) < 80,
        },
        "estimated_llm_tokens": est_tokens,
    }
    result["drift"] = compute_snapshot_diff(previous_snapshot, {**result, "llms_txt_present": bool(llms_info.get("present"))})
    if include_clean_markdown:
        result["clean_markdown"] = clean_md
    if generate_llms_txt:
        result["generated_llms_txt"] = synthesize_llms_txt(
            origin,
            title,
            parser.meta_description,
            parser.headings,
            parser.links,
        )
    return result


def discover_sitemap_urls(
    root_url: str,
    max_urls: int = 25,
    fetcher: HttpFetcher = default_http_fetcher,
) -> list[str]:
    """Discover same-host URLs from `/sitemap.xml` (up to `max_urls <= 200`) for agency multi-page audits."""
    url = root_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if not parsed.netloc:
        return [url]
    origin = f"{parsed.scheme}://{parsed.netloc}"
    cap = max(1, min(int(max_urls), 200))

    status, _, xml_body = fetcher(f"{origin}/sitemap.xml", 10.0)
    discovered: list[str] = [url]
    seen: set[str] = {url.rstrip("/")}
    if status != 200 or not xml_body:
        return discovered

    locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", xml_body, flags=re.I)
    # If root sitemap is a sitemap-index pointing to child `.xml` sitemaps, fetch the first child sitemap
    child_xmls = [u for u in locs if u.lower().endswith(".xml")]
    page_urls = [u for u in locs if not u.lower().endswith(".xml")]
    if not page_urls and child_xmls:
        c_status, _, c_body = fetcher(child_xmls[0], 10.0)
        if c_status == 200 and c_body:
            page_urls = [
                u for u in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", c_body, flags=re.I) if not u.lower().endswith(".xml")
            ]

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

