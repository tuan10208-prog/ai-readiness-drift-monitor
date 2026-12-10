# AI-Readiness Drift Monitor, Clean LLM Markdown & `llms.txt` Engine (Apify Cloud + MCP + n8n)

[![Apify Store Actor](https://img.shields.io/badge/Apify_Store-Cloud_Scheduled_Actor-00C853)](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)
[![MCP Compatible](https://img.shields.io/badge/MCP-JSON--RPC_2.0_Stdio-7C3AED)](https://github.com/tuan10208-prog/ai-readiness-drift-monitor)

Catch silent `robots.txt` or `X-Robots-Tag` regressions blocking **GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, and Google-Extended**, audit full `/sitemap.xml` trees (up to 200 pages/run), extract **exact raw-HTML Markdown seen by non-JS AI crawlers**, and synthesize deploy-ready `llms.txt` files in a **256MB pure-HTTP** footprint (8–15x cheaper than headless browser scrapers).

👉 **Run Hosted Weekly Drift Schedules & Full-Sitemap Batch Audits on Apify Cloud:**  
**https://apify.com/aurelia-labs/ai-readiness-drift-monitor** (`$0.01 / audited domain` – first 10 pages of each domain included, see [Pricing](#pricing-pay-per-event-what-you-are-actually-charged-for); zero server maintenance, built-in snapshot diffing & webhook alerts).

---

## Live 2026 Empirical Benchmark (Measured Raw Non-JS AI Crawler View)

| Documentation Domain | AI-Readiness Score | `/llms.txt` Deployed | `llms.txt` Indexed Links | `GPTBot` | `ClaudeBot` | `PerplexityBot` |
|---|---:|---|---:|---|---|---|
| `https://antigravity.google` | **90 / 100** | ✅ Yes | 179 | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://modelcontextprotocol.io` | **85 / 100** | ✅ Yes | 367 | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://nodejs.org` | **85 / 100** | ✅ Yes | 70 | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://docs.apify.com` | **80 / 100** | ✅ Yes | 143 | ✅ Allowed | ✅ Allowed | ✅ Allowed |
| `https://docs.python.org` | **65 / 100** | ❌ Missing | 0 | ✅ Allowed | ✅ Allowed | ✅ Allowed |

---

## 1-Click MCP Setup (Claude Desktop / Cursor / Windsurf / Antigravity)

Add to your `claude_desktop_config.json` or `.cursor/mcp.json` using `uvx`:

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

For automated **weekly drift alerts across 10–200 client URLs or `/sitemap.xml` trees** connected to Slack, Email, or n8n (`n8n_weekly_ai_drift_monitor.json` included in repo), run on **[Apify Store (`@aurelia-labs/ai-readiness-drift-monitor`)](https://apify.com/aurelia-labs/ai-readiness-drift-monitor)** with `"crawlSitemapUrls": true` and `"maxSitemapUrls": 50`.

## Try it on Glama

<a href="https://glama.ai/mcp/servers/tuan10208-prog/ai-readiness-drift-monitor">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/tuan10208-prog/ai-readiness-drift-monitor/badge" alt="AI-Readiness Drift Monitor MCP server" />
</a>

Before installing locally, you can visit the [Glama MCP Server listing](https://glama.ai/mcp/servers/tuan10208-prog/ai-readiness-drift-monitor) to:
- Browse the server's `audit_ai_readiness` tool schema and inspect its quality score
- Test the server online directly using the [MCP Inspector](https://glama.ai/mcp/inspector)

## Pricing (Pay-Per-Event): What You Are Actually Charged For

Billing on Apify Store is per **audited domain** (registrable domain, e.g. `docs.acme.dev` and `www.acme.dev` are both `acme.dev`), not per page:

| Event | Price | When it is charged |
|---|---:|---|
| `domain_audited` | **$0.01** | Once per registrable domain per run (your main domain plus each distinct domain in `competitorUrls`), on its first successfully audited page. Includes the first 10 audited pages of that domain. |
| `page_audited` | **$0.001** | Per audited page **beyond the first 10 pages of the same domain**, and only once this event is enabled in the Actor's `pricingInfos`. Until then pages 11+ are audited and delivered at no extra cost. |
| WAF / CAPTCHA / blocked results | **$0** | Never charged (`status: "blocked_by_waf_or_captcha"`). |

So a 200-page sitemap of one domain costs `$0.01` (plus `$0.001 × 190` only when `page_audited` is enabled); five distinct domains cost `$0.05`.

Budget safety: the Actor charges **before** it writes each result, so it never delivers billable output you were not charged for. If your max-charge budget can no longer cover the next charge, the run stops cleanly there. Pages that need no further charge – for example pages 2–10 of a domain you already paid for – are still audited and delivered.

Competitor benchmarking: `competitorUrls` is an optional array input; each distinct competitor domain adds one `domain_audited` charge.

## Honest Scope & Compliance Guarantees
- **AI-Readiness Only (Raw Non-JS HTML View):** Evaluates exact raw HTML and HTTP headers ingested by non-JS AI crawlers. Does not claim browser-rendered WCAG contrast/focus auditing.
- **Zero Anti-Bot / CAPTCHA Bypass:** Strictly respects WAF/403/429/CAPTCHA walls (`status: "blocked_by_waf_or_captcha"` with `$0` event charge).
