![SEO, GEO & AI-Readiness Audit Scraper](https://raw.githubusercontent.com/tuan10208-prog/ai-readiness-drift-monitor/main/assets/icon.png)

# SEO, GEO & AI-Readiness Audit Scraper | `llms.txt` & MCP (`ai-readiness-drift-monitor`)

[![Apify Store Actor](https://img.shields.io/badge/Apify_Store-aurelia--labs%2Fai--readiness--drift--monitor-00C853)](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)
[![Apify Standby Multi-Tenant MCP](https://img.shields.io/badge/Standby_MCP-MULTI__TENANT_256MB-0284C7)](https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor)
[![Local MCP Stdio](https://img.shields.io/badge/MCP-JSON--RPC_2.0_Stdio-7C3AED)](https://github.com/tuan10208-prog/ai-readiness-drift-monitor)
[![MCP Registry Manifest](https://img.shields.io/badge/MCP_Manifest-server.json_v1.3.0-10B981)](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/server.json)

**Zero-Token Quick Try (1-Line Local MCP via `uvx` — no API token required):**

```bash
uvx --from git+https://github.com/tuan10208-prog/ai-readiness-drift-monitor ai-readiness-mcp
```

Run an automated **GEO Audit (Generative Engine Optimization)**, **AEO (Answer Engine Optimization)**, and **SEO technical audit** to catch silent `robots.txt` or `X-Robots-Tag` regressions blocking **20 major 2026 AI crawlers** (**GPTBot, OAI-SearchBot, ChatGPT-User, ClaudeBot, Claude-SearchBot, Claude-User, PerplexityBot, Perplexity-User, Meta-ExternalAgent, Meta-ExternalFetcher, Amazonbot, Bytespider, Google-Extended, DuckAssistBot, MistralAI-User, cohere-ai, YouBot, AI2Bot, CCBot, Applebot-Extended**). Audit full `/sitemap.xml` trees (up to 200 pages/run), probe `Accept: text/markdown` & `/.well-known/llms.txt`, extract **exact raw-HTML Markdown seen by non-JS AI crawlers**, and export ready-to-deploy `LLMS_TXT`, `LLMS_FULL_TXT` (`<=1.5MB`), and `AGENCY_GEO_REPORT.md` artifacts in a **256MB pure-HTTP** footprint (8–15x cheaper than headless browser scrapers).

👉 **Run Hosted GEO Audit, Multi-Tenant Standby MCP & Weekly Drift Schedules on Apify Store:**  
**[https://apify.com/aurelia-labs/ai-readiness-drift-monitor](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)** (`$0.01 / audited domain` – first 10 pages of each domain included, see [Pricing](#pricing-pay-per-event-what-you-are-actually-charged-for); zero server maintenance, built-in snapshot diffing & webhook alerts).

---

## What's New in v1.3.0

- **Multi-Tenant Standby Streamable HTTP MCP (`/mcp` in `256MB` RAM):** Runs as an always-warm `MULTI_TENANT` Apify Server Actor (`usesStandbyMode: true`, `webServerMcpPath: "/mcp"`, `BoundedSemaphore(4)` concurrency cap, and `O(1)` `/health` readiness checks).
- **Strict Cross-Tenant Isolation & Zero Heap Growth:** Each Standby `tools/call` uses an **ephemeral per-call `HostBootstrapCache()`** (freed immediately to `0B` on completion) and never touches shared Datasets or Named Key-Value Stores across tenants.
- **1–3 URL Batching & Domain-Deduplicated Billing on `/mcp`:** `audit_ai_readiness` accepts either `url` or `urls` (`1..3` URLs per call). Multiple audited URLs sharing the same registrable domain incur **only 1 `domain_audited` event (`$0.01`)** via Charge-Before-Deliver; `blocked_by_waf_or_captcha`, `ssrf_blocked`, and `dns_error` incur **`$0.00`**.
- **Deterministic `.mcpb` Desktop Bundle & `uvx` 0-Token Onboarding:** Ships an official `.mcpb` release asset (`manifest.json` with `uv` runtime + `512x512` icon) linked in [`server.json`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/server.json) alongside 1-line `uvx` local execution.

---

## Previous v1.2.0 Core Engine Highlights

- **Singleflight Host Bootstrap Cache (`HostBootstrapCache`):** Fetches `robots.txt`, `/llms.txt` (with `/.well-known/llms.txt` fallback), and `Accept: text/markdown` content negotiation **once per origin** under concurrency.
- **Bounded Parallel Crawling:** `ThreadPoolExecutor(8)` with per-host `Semaphore(2)` throttling, immediate raw HTML release after parsing, and `clean_markdown <= 6000` chars to fit comfortably within 256MB RAM.
- **20 AI Crawlers (2026 Coverage) & Backward-Compatible Snapshots:** Tracks AI Search, On-Demand User Fetchers, and Model Training crawlers without emitting false drift alerts when upgrading from v1.0/v1.1 8-bot snapshots.
- **Key-Value Store Deliverables:** Writes `LLMS_TXT`, `LLMS_FULL_TXT` (capped `<=1.5MB`), and `AGENCY_GEO_REPORT.md` to the batch run's default Key-Value Store and links them in [`.actor/output_schema.json`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/.actor/output_schema.json).
- **Hardened SSRF Defense:** Validates all DNS-resolved IPs with `ip.is_global` (blocking private, loopback, link-local, CGNAT, multicast, and IPv4-mapped internal addresses), pins TCP connections to validated IPs via custom `HTTPConnection`/`HTTPSConnection` preserving TLS SNI and `Host`, and re-validates every redirect hop (max 3 hops).

---

## Live 2026 Empirical Benchmark (100 Curated Tech/AI/Web Domains, Not a Traffic-Ranked Top-100)

> **Curated cohort, not the web at large.** The 100 domains were hand-picked (10 categories x 10: AI labs, agent platforms, cloud, docs, devtools, data/auth, registries, fintech, SaaS, media) and skew heavily toward developer/AI-friendly sites. This is **not** a Tranco/CrUX-ranked list; do not generalise the averages below. Bot-walled sites are excluded from scores, which most likely biases results upward. Read [`Cohort & Limitations`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/BENCHMARK_2026.md#1-cohort--limitations) first.
>
> **Measured `2026-12-10T18:02:48Z`-`18:03:48Z` UTC** (`v1.2.0`, `<= 1 req/s/host`, zero sitemap crawling, DNS-over-HTTPS). Read **[`BENCHMARK_2026.md`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/BENCHMARK_2026.md)** | raw dataset **[`BENCHMARK_2026.csv`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/BENCHMARK_2026.csv)** | Run on **[Apify Store](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)** (maker disclosure: we sell the hosted version of this tool).
> Of `100` domains: **`90` scored**; `10` excluded - `7` bot-walled (`403`; never bypassed, never scored), `2` local-network artefacts (`bbc.com`, `medium.com`: the measuring network's DNS sinkholes them and connections reset), `1` TLS failure (`wired.com`: certificate does not cover the apex name). Across the `90` scored domains of this cohort: mean score `89.4 / 100` (median `95.0`), `66.7%` (`60/90`) deploy `llms.txt`, `31.1%` (`28/90`) answer `Accept: text/markdown`.

**Sample rows** (scores re-measured on 2026-12-10; the previous README table showed values 10 points lower - e.g. `90 / 100` for `antigravity.google` - which could not be reproduced: re-running the unchanged v1.1.0 scoring code today (git `e4bffcb`) yields the same `100 / 95 / 95 / 90 / 75` as v1.2.0, so the engine change did not move them and the old figures were stale):

| Documentation Domain | AI-Readiness Score | `/llms.txt` Deployed | `llms.txt` Indexed Links | `Accept: text/markdown` | `GPTBot` | `ClaudeBot` | `PerplexityBot` |
|---|---:|---|---:|---|---|---|---|
| `https://antigravity.google` | **100 / 100** | ✅ Yes | 179 | ❌ No | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://modelcontextprotocol.io` | **95 / 100** | ✅ Yes | 367 | ✅ Yes | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://nodejs.org` | **95 / 100** | ✅ Yes | 70 | ❌ No | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://docs.apify.com` | **90 / 100** | ✅ Yes | 143 | ✅ Yes | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://docs.python.org` | **75 / 100** | ❌ Missing | 0 | ❌ No | ✅ Allowed | ✅ Allowed | ✅ Allowed |

*(Note: In the `2026-12-10` benchmark run above, origins serving native `Content-Type: text/markdown` by default — such as `https://docs.apify.com` — were routed through the HTML parser and scored `90 / 100`; with native `text/markdown` parsing now enabled in [`src/engine.py`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/src/engine.py), `https://docs.apify.com` scores **`100 / 100`** live.)*

---

## 1-Click MCP Setup (Claude Desktop / Cursor / Windsurf / Antigravity)

### Local 0-Token Desktop Extension (`.mcpb` or `uvx`)

1. **One-click MCP Bundle (`.mcpb`):** Download [`ai-readiness-drift-monitor.mcpb`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/releases/download/v1.3.0/ai-readiness-drift-monitor.mcpb) from GitHub Releases (SHA-256 verified in [`server.json`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/server.json)).
2. **Or run via `uvx` in `claude_desktop_config.json` / `.cursor/mcp.json`:**

```json
{
  "mcpServers": {
    "ai-readiness-monitor": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/tuan10208-prog/ai-readiness-drift-monitor",
        "ai-readiness-mcp"
      ]
    }
  }
}
```

Or run locally with Python (`>=3.10`):

```bash
# Single URL or multi-domain CLI audit with local drift snapshots
python -m src.main https://docs.python.org --snapshot-dir ./snapshots

# Start JSON-RPC 2.0 Stdio MCP Server
python -m src.mcp_server
```

---

## Cloud Automation (Multi-Client Agency Sitemap Monitoring)

For automated **weekly drift alerts across 10–200 client URLs or `/sitemap.xml` trees** connected to Slack, Email, or n8n ([`n8n_weekly_ai_drift_monitor.json`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/n8n_weekly_ai_drift_monitor.json) included in repo), run on **[Apify Store (`@aurelia-labs/ai-readiness-drift-monitor`)](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)** with `"crawlSitemapUrls": true` and `"maxSitemapUrls": 50`.

## Run via Hosted Apify Store & Remote MCP (`mcp.apify.com` / Standby `/mcp`)

Use the hosted Actor directly on **[Apify Store (`aurelia-labs/ai-readiness-drift-monitor`)](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)** or connect any MCP-compatible AI client (Claude Desktop, Cursor, Windsurf, Antigravity) to Apify's hosted MCP endpoint with zero local installation.

### Option A: Remote Streamable HTTP MCP (OAuth or Apify API Token)

Preload `aurelia-labs/ai-readiness-drift-monitor` into your `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "apify-ai-readiness": {
      "url": "https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor"
    }
  }
}
```

Or connect directly to the Multi-Tenant Standby endpoint (`https://aurelia-labs--ai-readiness-drift-monitor.apify.actor/mcp`), or bridge via `mcp-remote`:

```json
{
  "mcpServers": {
    "apify-ai-readiness": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor"
      ]
    }
  }
}
```

Or install automatically with the Apify CLI (`apify mcp install cursor` / `apify mcp install claude`) or customize your endpoint at **[mcp.apify.com](https://mcp.apify.com/)**. Once connected, ask your AI agent to run a GEO Audit, AEO check, SEO technical audit, or generate `llms.txt` using `aurelia-labs/ai-readiness-drift-monitor`.

### Option B: Official MCP Registry Manifest (`server.json` & GitHub OIDC Template)

The hosted Actor and remote MCP server are **live today** on **[Apify Store](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)** and **Apify Hosted MCP** (`https://mcp.apify.com?tools=aurelia-labs/ai-readiness-drift-monitor`). For Official MCP Registry submission, this repository includes a validated `2025-12-11` manifest with `.mcpb` bundle + `512x512` icons + Streamable HTTP transport ([`server.json`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/server.json)) for **`io.github.tuan10208-prog/ai-readiness-drift-monitor`** and a ready-to-enable GitHub OIDC workflow template at [`templates/github-workflows/publish-mcp.yml`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/templates/github-workflows/publish-mcp.yml):

- **Live Remote MCP Transport (`streamable-http`):** `https://mcp.apify.com?tools=aurelia-labs/ai-readiness-drift-monitor`
- **Desktop Bundle (`mcpb`):** [`ai-readiness-drift-monitor.mcpb`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/releases/download/v1.3.0/ai-readiness-drift-monitor.mcpb)
- **Manifest Package ID (`server.json`):** `io.github.tuan10208-prog/ai-readiness-drift-monitor`

## Pricing (Pay-Per-Event): What You Are Actually Charged For

Billing on Apify Store is per **audited domain** (registrable domain, e.g. `docs.acme.dev` and `www.acme.dev` are both `acme.dev`), with per-page overage active only beyond the first 10 pages of the same domain in batch runs:

| Event | Price | When it is charged |
|---|---:|---|
| `domain_audited` | **$0.01** | Once per unique registrable domain per run or Standby MCP call (for `status: "audited"`). Up to 3 URLs on the same domain in one `/mcp` call cost `$0.01` total; batch runs include the first 10 pages. |
| `page_audited` | **$0.001** | Batch runs only: charged per audited page **beyond the first 10 pages of the same domain** (pages 11+). Never charged on Standby `/mcp` calls (`1–3` URLs). |
| WAF / CAPTCHA / SSRF / DNS errors | **$0** | Never charged (`status: "blocked_by_waf_or_captcha"`, `"ssrf_blocked"`, `"network_error"`). |

So auditing up to 10 pages of one domain (or 1–3 URLs of one domain via Standby `/mcp`) costs `$0.01`; a full 200-page sitemap of one domain costs `$0.20` (`$0.01` + `190 × $0.001`); five distinct domains (1–10 pages each) cost `$0.05`.

Budget safety: both the batch Actor and Standby `/mcp` server charge **before** delivering audited results (`Charge-Before-Deliver`), so you never receive unbilled output and budget limits stop cleanly.

Competitor benchmarking: `competitorUrls` is an optional array input; each distinct competitor domain adds one `domain_audited` charge.

## Honest Scope & Compliance Guarantees
- **AI-Readiness Only (Raw Non-JS HTML View):** Evaluates exact raw HTML and HTTP headers ingested by non-JS AI crawlers. Does not claim browser-rendered WCAG contrast/focus auditing.
- **Zero Anti-Bot / CAPTCHA Bypass:** Strictly respects WAF/403/429/CAPTCHA walls (`status: "blocked_by_waf_or_captcha"` with `$0` event charge).

## License

[MIT License](https://github.com/tuan10208-prog/ai-readiness-drift-monitor/blob/main/LICENSE)
