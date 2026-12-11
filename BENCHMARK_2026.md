# AI-Readiness Benchmark 2026: 100 Curated Tech, AI & Web Domains

> Empirical pure-HTTP audit of a **hand-curated cohort of 100 public domains** (90 scored, 10 excluded — see below) measured locally (`$0` cloud spend) with [**AI-Readiness Drift Monitor (`v1.2.0`)**](https://apify.com/aurelia-labs/ai-readiness-drift-monitor) — evaluating raw non-JS HTML, `robots.txt` policies across 20 AI crawlers, `/llms.txt` (`/.well-known/llms.txt`), and `Accept: text/markdown` negotiation.

> [!IMPORTANT]
> **This is not a traffic-ranked Top-100 (not Tranco / CrUX / Similarweb).** The cohort skews heavily toward developer-, AI- and infrastructure-oriented sites, so the averages below describe *this curated cohort only* and must **not** be read as figures for the web at large. See [Cohort & Limitations](#1-cohort--limitations).

**Raw Dataset:** [`BENCHMARK_2026.csv`](./BENCHMARK_2026.csv) | **Disclosure:** published by the maker of the tool used, who also sells the hosted version: [Apify Store (`aurelia-labs/ai-readiness-drift-monitor`)](https://apify.com/aurelia-labs/ai-readiness-drift-monitor) | **Remote MCP:** [`mcp.apify.com`](https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor)

---

## 1. Cohort & Limitations

- **Curated, not ranked.** The 100 domains were chosen by the authors (10 categories x 10: AI labs, AI dev/agent platforms, cloud/edge, language & framework docs, devtools, data/auth SaaS, registries & standards, fintech, B2B SaaS, media/communities). Inclusion was not determined by traffic rank, and the list is biased toward sites that care about developers and AI. Expect higher `llms.txt` and AI-crawler-friendly rates here than on a random or traffic-weighted sample of the web.
- **Small samples.** Per-category cells have at most 10 domains (fewer after exclusions); treat category averages as anecdotal, not statistically significant. Overall percentages use only the **90 scored domains** as denominator.
- **Survivorship bias from exclusions.** `10` of `100` domains are excluded from every score statistic (WAF/bot wall: `7`, network/TLS error: `1`, non-public DNS answer: `0`, environment error: `2`, non-2xx homepage: `0`). Bot-walled sites are exactly the most crawler-restrictive ones, so excluding them most likely biases the scored averages **upward** (more AI-friendly than reality).
- **Single snapshot, single vantage point.** One run from one machine/IP with one identifying `User-Agent`; WAF decisions can differ by IP reputation, geography and time. Re-runs may differ.
- **Homepage only, no JavaScript.** Only `/`, `/robots.txt`, `/llms.txt` (+ `/.well-known/llms.txt`) and one `Accept: text/markdown` probe are requested; no sitemap or deep pages. Client-rendered sites are measured the way a non-JS AI crawler sees them.
- **`robots.txt` semantics.** Evaluated with Python's `urllib.robotparser` for 20 named AI user-agents. A missing `robots.txt` (HTTP 404/410) means *no restrictions* (RFC 9309). If `robots.txt` was unreachable or itself blocked, the per-bot columns are left **empty** (never reported as allowed). A `robots.txt` `Allow` is a policy signal, not proof the bot is accepted at the network edge.
- **The score is a heuristic.** `0–100` rubric defined below by this tool's author; it is not an industry standard and weights are arbitrary. Use the raw signals (`llms.txt`, bot policy, `Accept: text/markdown`) for decisions.

---

## 2. Measurement Date & Methodology

| Parameter | Measured / Enforced Value |
|---|---|
| **Measurement Window (UTC)** | `2026-12-10T18:02:48Z` to `2026-12-10T18:03:48Z` (`59.75s` elapsed) |
| **Engine & Mode** | `src.engine` `v1.2.0` (Pure-HTTP, 256MB-class memory envelope, zero headless browser) |
| **Cohort Scope** | `100` unique, hand-curated public domains across `10` categories (`10` domains per category); **not traffic-ranked** |
| **URLs Probed per Domain** | Homepage (`/`), `/robots.txt`, `/llms.txt` (with `/.well-known/llms.txt` fallback), and `Accept: text/markdown` header probe on `/` |
| **Sitemap Crawling** | **Disabled** (`sitemap_requests_attempted = 0`) |
| **User-Agent** | `AureliaAIReadinessAuditor/1.2.0 (+https://github.com/tuan10208-prog/ai-readiness-drift-monitor; top100-benchmark-2026)` |
| **Rate Limit Policy** | `<= 1 req/s/host` (`min_interval = 1.05s`, `max_per_host = 1`, `max_workers = 8`) |
| **Observed Request Telemetry** | `556` HTTP hops across `136` hosts; `1.05s` min interval (`<= 0.9524 req/s/host`) |
| **DNS Resolution** | DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query`, `272` queries) — the local OS resolver was NOT used, so a sinkholing router/ISP resolver cannot taint results |
| **WAF / Bot-Wall Ethics** | Zero bypass, zero retries. Any homepage `401` / `403` / `429` is treated as a bot wall, as is any 4xx/5xx carrying a WAF fingerprint (Cloudflare, DataDome, Akamai, PerimeterX/HUMAN, Imperva/Incapsula, Sucuri, AWS WAF headers/cookies/challenge pages) → `status = blocked_by_waf_or_captcha`, **excluded from scores** |
| **Other Exclusions** | `network_error` (TCP/TLS failure), `ssrf_blocked` (public name resolved to a non-public IP on clean DNS), `environment_error` (local-network artefact: the measuring network's own DNS sinkholes the name to a non-public IP and the clean-DNS fetch failed), `http_error` (non-2xx, non-wall homepage) |
| **SSRF Guard** | `ip.is_global` DNS validation + IP-pinned TCP/TLS connections on every hop (max 3 redirects) |

### Scoring Rubric (`0–100`, scored domains only)
- **HTTP 2xx Raw HTML (`+20`)**: Homepage returns `200..299` directly to non-JS HTTP clients.
- **20-Bot Crawler Access (`+0..30`)**: Proportional to the fraction of 20 tracked AI bots permitted in `robots.txt`.
- **No `noai` / `noindex` (`+10`)**: Neither meta tags nor `X-Robots-Tag` restrict AI citation/indexing.
- **`llms.txt` Deployed (`+15`) + Valid Spec (`+5`)**: Present at `/llms.txt` or `/.well-known/llms.txt` (`+15`), with `# H1` title and `>= 1` Markdown link (`+5`).
- **Clean Non-JS Prose (`+10`)**: Extracted raw-HTML Markdown contains `>= 200` characters.
- **Schema.org JSON-LD (`+5`)**: Structured `@type` metadata embedded in raw HTML.
- **Title & Meta Description (`+5`)**: Both `<title>` and `<meta name="description">` present.

---

## 3. Executive Summary (Curated Cohort of 100; 90 Scored)

### Outcomes Across All 100 Domains

| Status | Domains | Share | In score statistics? | Notes |
|---|---:|---:|:---:|---|
| `audited` | **90** | 90.0% | ✅ | Homepage returned HTTP 2xx and was parsed |
| `blocked_by_waf_or_captcha` | **7** | 7.0% | ❌ | Bot wall / `401` / `403` / `429` / WAF fingerprint; skipped cleanly with zero bypass |
| `network_error` | **1** | 1.0% | ❌ | Connection reset, TLS certificate/hostname failure, or timeout |
| `ssrf_blocked` | **0** | 0.0% | ❌ | Public name resolved to a non-public IP even on clean DNS (or scheme/host rejected) |
| `environment_error` | **2** | 2.0% | ❌ | Local-network artefact (local DNS sinkholes the public name and the clean-DNS fetch fails); not a site result |
| `http_error` | **0** | 0.0% | ❌ | Homepage non-2xx and not a bot wall (e.g. `404`, `5xx`) |
| **Total Cohort** | **100** | **100.0%** | | **Zero fabricated numbers** |

### AI-Readiness Signals Across the `90` Scored Domains (curated cohort — not the web at large)

| Metric | Measured Value | Rate / Range |
|---|---:|---|
| **Mean AI-Readiness Score** | **89.4 / 100** | Median: **95.0** (Min: `30`, Max: `100`) |
| **Score `90–100` (Leader)** | `57` | 63.3% of scored |
| **Score `75–89` (Strong)** | `24` | 26.7% of scored |
| **Score `50–74` (Partial)** | `8` | 8.9% of scored |
| **Score `< 50` (Needs Work)** | `1` | 1.1% of scored |
| **HTTP 2xx Raw Response** | `90 / 90` | 100.0% |
| **`robots.txt` Present** | `87 / 90` | 96.7% |
| **`robots.txt` Policy Unverified (unreachable/blocked)** | `0 / 90` | 0.0% |
| **`llms.txt` Deployed** | `60 / 90` | 66.7% (`/llms.txt`: `60`, `/.well-known/llms.txt`: `0`) |
| **`llms.txt` Spec-Valid (`# H1` + links)** | `56 / 90` | 62.2% |
| **`Accept: text/markdown` Supported** | `28 / 90` | 31.1% |
| **Schema.org JSON-LD Present** | `55 / 90` | 61.1% |
| **JS-Only Empty Shell Warning (`<80` chars)** | `6 / 90` | 6.7% |
| **`noai` / `noindex` Directive Active** | `0 / 90` | 0.0% |

---

## 4. Breakdown by Industry Category

| Category | Domains | Scored | WAF Blocked | Network Err | SSRF Blocked | Other Excluded | Avg Score (Scored) | `llms.txt` Present | `Accept: text/markdown` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| AI Dev & Agents | 10 | 9 | 1 | 0 | 0 | 0 | **96.7** | 8 | 1 |
| Data & Auth SaaS | 10 | 10 | 0 | 0 | 0 | 0 | **99.5** | 10 | 8 |
| Fintech & Commerce | 10 | 8 | 2 | 0 | 0 | 0 | **95.0** | 7 | 1 |
| DevTools & APIs | 10 | 10 | 0 | 0 | 0 | 0 | **92.1** | 7 | 5 |
| AI Labs & Models | 10 | 9 | 1 | 0 | 0 | 0 | **88.7** | 5 | 2 |
| Cloud & Edge Infra | 10 | 10 | 0 | 0 | 0 | 0 | **92.3** | 7 | 6 |
| B2B SaaS & Design | 10 | 10 | 0 | 0 | 0 | 0 | **89.4** | 8 | 4 |
| Docs & Frameworks | 10 | 10 | 0 | 0 | 0 | 0 | **85.0** | 5 | 1 |
| Media & Communities | 10 | 5 | 2 | 1 | 0 | 2 | **72.2** | 2 | 0 |
| Registries & Standards | 10 | 9 | 1 | 0 | 0 | 0 | **74.8** | 1 | 0 |

---

## 5. 2026 AI Crawler Policy Matrix (20 Bots Across Scored Domains with Verified `robots.txt`)

| AI Crawler | Category | Allowed | Blocked | Allow Rate |
|---|---|---:|---:|---:|
| `GPTBot` | Model Training & Indexing | 87 | 3 | 96.7% |
| `OAI-SearchBot` | AI Search & Citation | 89 | 1 | 98.9% |
| `ChatGPT-User` | On-Demand User Fetchers | 89 | 1 | 98.9% |
| `ClaudeBot` | Model Training & Indexing | 87 | 3 | 96.7% |
| `PerplexityBot` | AI Search & Citation | 89 | 1 | 98.9% |
| `Google-Extended` | Model Training & Indexing | 87 | 3 | 96.7% |
| `CCBot` | Model Training & Indexing | 87 | 3 | 96.7% |
| `Applebot-Extended` | Model Training & Indexing | 88 | 2 | 97.8% |
| `Claude-SearchBot` | AI Search & Citation | 89 | 1 | 98.9% |
| `Claude-User` | On-Demand User Fetchers | 89 | 1 | 98.9% |
| `Perplexity-User` | On-Demand User Fetchers | 89 | 1 | 98.9% |
| `Meta-ExternalAgent` | Model Training & Indexing | 89 | 1 | 98.9% |
| `Meta-ExternalFetcher` | On-Demand User Fetchers | 88 | 2 | 97.8% |
| `Amazonbot` | Model Training & Indexing | 88 | 2 | 97.8% |
| `Bytespider` | Model Training & Indexing | 84 | 6 | 93.3% |
| `DuckAssistBot` | AI Search & Citation | 89 | 1 | 98.9% |
| `MistralAI-User` | On-Demand User Fetchers | 89 | 1 | 98.9% |
| `cohere-ai` | Model Training & Indexing | 87 | 3 | 96.7% |
| `YouBot` | AI Search & Citation | 89 | 1 | 98.9% |
| `AI2Bot` | Model Training & Indexing | 89 | 1 | 98.9% |

---

## 6. Full 100-Domain Empirical Dataset

Complete 49-column raw output (including per-bot allow/block booleans for all 20 bots, `title`, `json_ld_types`, `estimated_llm_tokens`, and `snapshot_sha256`) is stored in [`BENCHMARK_2026.csv`](./BENCHMARK_2026.csv). Per-bot columns are empty (not `True`) whenever `robots.txt` was not actually read.

| # | Domain | Category | Status | HTTP | Score | Bots Allowed | `llms.txt` | `Accept: md` | JSON-LD | Tokens |
|---:|---|---|---|---:|---:|---:|---|---|---|---:|
| 1 | `antigravity.google` | AI Dev & Agents | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 179 links) | No | Yes | 1500 |
| 2 | `auth0.com` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 41 links) | Yes | Yes | 1500 |
| 3 | `brex.com` | Fintech & Commerce | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 1213 links) | Yes | Yes | 1500 |
| 4 | `datadoghq.com` | DevTools & APIs | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 2461 links) | No | Yes | 1500 |
| 5 | `deepmind.google` | AI Labs & Models | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 22 links) | No | Yes | 1500 |
| 6 | `dify.ai` | AI Dev & Agents | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 12 links) | No | Yes | 1500 |
| 7 | `digitalocean.com` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 107 links) | No | Yes | 1500 |
| 8 | `elastic.co` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 195 links) | No | Yes | 1500 |
| 9 | `hubspot.com` | B2B SaaS & Design | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 225 links) | No | Yes | 1500 |
| 10 | `intercom.com` | B2B SaaS & Design | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 145 links) | Yes | Yes | 1500 |
| 11 | `llamaindex.ai` | AI Dev & Agents | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 26 links) | No | Yes | 1500 |
| 12 | `mongodb.com` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 64 links) | No | Yes | 1500 |
| 13 | `n8n.io` | DevTools & APIs | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 4 links) | No | Yes | 1500 |
| 14 | `neon.tech` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 201 links) | Yes | Yes | 1500 |
| 15 | `planetscale.com` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 178 links) | Yes | Yes | 1500 |
| 16 | `railway.com` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 42 links) | Yes | Yes | 1500 |
| 17 | `ramp.com` | Fintech & Commerce | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 73 links) | No | Yes | 1500 |
| 18 | `redis.io` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 199 links) | Yes | Yes | 1500 |
| 19 | `render.com` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 261 links) | Yes | Yes | 1500 |
| 20 | `replit.com` | AI Dev & Agents | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 230 links) | No | Yes | 1500 |
| 21 | `resend.com` | B2B SaaS & Design | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 71 links) | Yes | Yes | 1500 |
| 22 | `stripe.com` | Fintech & Commerce | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 307 links) | No | Yes | 1500 |
| 23 | `supabase.com` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 704 links) | Yes | Yes | 1500 |
| 24 | `upstash.com` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 35 links) | Yes | Yes | 1500 |
| 25 | `zapier.com` | DevTools & APIs | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 103 links) | Yes | Yes | 1500 |
| 26 | `mistral.ai` | AI Labs & Models | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 76 links) | No | Yes | 1476 |
| 27 | `fly.io` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 49 links) | No | Yes | 1337 |
| 28 | `sentry.io` | DevTools & APIs | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 85 links) | Yes | Yes | 1263 |
| 29 | `netlify.com` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 27 links) | Yes | Yes | 1183 |
| 30 | `cursor.com` | AI Dev & Agents | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 597 links) | No | Yes | 1120 |
| 31 | `nextjs.org` | Docs & Frameworks | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 68 links) | Yes | Yes | 1084 |
| 32 | `adyen.com` | Fintech & Commerce | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 2483 links) | No | Yes | 1021 |
| 33 | `vercel.com` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 112 links) | Yes | Yes | 987 |
| 34 | `plaid.com` | Fintech & Commerce | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 1471 links) | No | Yes | 916 |
| 35 | `clerk.com` | Data & Auth SaaS | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 60 links) | Yes | Yes | 651 |
| 36 | `cloudflare.com` | Cloud & Edge Infra | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 90 links) | Yes | Yes | 530 |
| 37 | `ollama.com` | AI Dev & Agents | `audited` | 200 | **100** | 20/20 | Yes (`/llms.txt`, 10 links) | No | Yes | 124 |
| 38 | `postman.com` | DevTools & APIs | `audited` | 200 | **98** | 19/20 | Yes (`/llms.txt`, 92 links) | Yes | Yes | 1500 |
| 39 | `together.ai` | AI Labs & Models | `audited` | 200 | **98** | 19/20 | Yes (`/llms.txt`, 94 links) | Yes | Yes | 1500 |
| 40 | `dev.to` | Media & Communities | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 7 links) | No | No | 1500 |
| 41 | `llmstxt.org` | Registries & Standards | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 3 links) | No | No | 1500 |
| 42 | `react.dev` | Docs & Frameworks | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 181 links) | No | No | 1500 |
| 43 | `replicate.com` | AI Labs & Models | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 1 links) | Yes | No | 1500 |
| 44 | `shopify.com` | Fintech & Commerce | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 74 links) | No | No | 1500 |
| 45 | `slack.com` | B2B SaaS & Design | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 165 links) | No | No | 1500 |
| 46 | `langchain.com` | AI Dev & Agents | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 104 links) | No | No | 1464 |
| 47 | `linear.app` | B2B SaaS & Design | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 186 links) | Yes | No | 1194 |
| 48 | `modelcontextprotocol.io` | AI Dev & Agents | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 367 links) | Yes | Yes | 879 |
| 49 | `nodejs.org` | Docs & Frameworks | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 70 links) | No | No | 782 |
| 50 | `svelte.dev` | Docs & Frameworks | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 7 links) | No | No | 514 |
| 51 | `substack.com` | Media & Communities | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 76 links) | No | No | 417 |
| 52 | `cohere.com` | AI Labs & Models | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 0 links) | No | Yes | 1500 |
| 53 | `turso.tech` | Data & Auth SaaS | `audited` | 200 | **95** | 20/20 | Yes (`/llms.txt`, 0 links) | Yes | Yes | 1500 |
| 54 | `github.com` | DevTools & APIs | `audited` | 200 | **93** | 19/20 | Yes (`/llms.txt`, 117 links) | No | No | 1500 |
| 55 | `notion.so` | B2B SaaS & Design | `audited` | 200 | **93** | 19/20 | Yes (`/llms.txt`, 48 links) | No | Yes | 894 |
| 56 | `docs.apify.com` | DevTools & APIs | `audited` | 200 | **90** | 20/20 | Yes (`/llms.txt`, 143 links) | Yes | No | 1500 |
| 57 | `vuejs.org` | Docs & Frameworks | `audited` | 200 | **90** | 20/20 | Yes (`/llms.txt`, 0 links) | No | No | 532 |
| 58 | `atlassian.com` | B2B SaaS & Design | `audited` | 200 | **85** | 20/20 | Yes (`/llms.txt`, 105 links) | Yes | No | 0 |
| 59 | `squareup.com` | Fintech & Commerce | `audited` | 200 | **85** | 20/20 | Yes (`/llms.txt`, 169 links) | No | No | 0 |
| 60 | `posthog.com` | B2B SaaS & Design | `audited` | 200 | **80** | 20/20 | Yes (`/llms.txt`, 267 links) | No | No | 0 |
| 61 | `aws.amazon.com` | Cloud & Edge Infra | `audited` | 200 | **80** | 20/20 | Missing | Yes | Yes | 1500 |
| 62 | `docker.com` | DevTools & APIs | `audited` | 200 | **80** | 20/20 | Missing | No | Yes | 1500 |
| 63 | `gitlab.com` | DevTools & APIs | `audited` | 200 | **80** | 20/20 | Missing | Yes | Yes | 1500 |
| 64 | `wise.com` | Fintech & Commerce | `audited` | 200 | **80** | 20/20 | Missing | No | Yes | 1500 |
| 65 | `kubernetes.io` | DevTools & APIs | `audited` | 200 | **80** | 20/20 | Missing | No | Yes | 1049 |
| 66 | `bolt.new` | AI Dev & Agents | `audited` | 200 | **80** | 20/20 | Missing | No | Yes | 858 |
| 67 | `x.ai` | AI Labs & Models | `audited` | 200 | **80** | 20/20 | Missing | No | Yes | 734 |
| 68 | `anthropic.com` | AI Labs & Models | `audited` | 200 | **80** | 20/20 | Missing | No | Yes | 527 |
| 69 | `azure.microsoft.com` | Cloud & Edge Infra | `audited` | 200 | **78** | 19/20 | Missing | No | Yes | 1500 |
| 70 | `airtable.com` | B2B SaaS & Design | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1500 |
| 71 | `astro.build` | Docs & Frameworks | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1500 |
| 72 | `developer.mozilla.org` | Registries & Standards | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1500 |
| 73 | `go.dev` | Docs & Frameworks | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1500 |
| 74 | `ietf.org` | Registries & Standards | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1500 |
| 75 | `typescriptlang.org` | Docs & Frameworks | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1273 |
| 76 | `w3.org` | Registries & Standards | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1190 |
| 77 | `huggingface.co` | AI Labs & Models | `audited` | 200 | **75** | 20/20 | Missing | No | No | 1185 |
| 78 | `rust-lang.org` | Docs & Frameworks | `audited` | 200 | **75** | 20/20 | Missing | No | No | 897 |
| 79 | `docs.python.org` | Docs & Frameworks | `audited` | 200 | **75** | 20/20 | Missing | No | No | 843 |
| 80 | `openai.com` | AI Labs & Models | `audited` | 200 | **75** | 20/20 | Missing | No | No | 784 |
| 81 | `pypi.org` | Registries & Standards | `audited` | 200 | **75** | 20/20 | Missing | No | No | 489 |
| 82 | `en.wikipedia.org` | Registries & Standards | `audited` | 200 | **73** | 19/20 | Missing | No | Yes | 1500 |
| 83 | `techcrunch.com` | Media & Communities | `audited` | 200 | **71** | 14/20 | Missing | No | Yes | 1500 |
| 84 | `figma.com` | B2B SaaS & Design | `audited` | 200 | **71** | 14/20 | Missing | No | Yes | 1157 |
| 85 | `arxiv.org` | Registries & Standards | `audited` | 200 | **70** | 20/20 | Missing | No | No | 1433 |
| 86 | `news.ycombinator.com` | Media & Communities | `audited` | 200 | **70** | 20/20 | Missing | No | No | 944 |
| 87 | `rubygems.org` | Registries & Standards | `audited` | 200 | **70** | 20/20 | Missing | No | No | 324 |
| 88 | `cloud.google.com` | Cloud & Edge Infra | `audited` | 200 | **65** | 20/20 | Missing | No | No | 0 |
| 89 | `crates.io` | Registries & Standards | `audited` | 200 | **65** | 20/20 | Missing | No | No | 0 |
| 90 | `reddit.com` | Media & Communities | `audited` | 200 | **30** | 0/20 | Missing | No | No | 0 |
| 91 | `coinbase.com` | Fintech & Commerce | `blocked_by_waf_or_captcha` | 403 | excluded | 20/20 | Skipped (bot wall) | — | — | — |
| 92 | `lovable.dev` | AI Dev & Agents | `blocked_by_waf_or_captcha` | 403 | excluded | 20/20 | Skipped (bot wall) | — | — | — |
| 93 | `paypal.com` | Fintech & Commerce | `blocked_by_waf_or_captcha` | 403 | excluded | 20/20 | Skipped (bot wall) | — | — | — |
| 94 | `perplexity.ai` | AI Labs & Models | `blocked_by_waf_or_captcha` | 403 | excluded | 20/20 | Skipped (bot wall) | — | — | — |
| 95 | `nytimes.com` | Media & Communities | `blocked_by_waf_or_captcha` | 403 | excluded | 3/20 | Skipped (bot wall) | — | — | — |
| 96 | `npmjs.com` | Registries & Standards | `blocked_by_waf_or_captcha` | 403 | excluded | — | Skipped (bot wall) | — | — | — |
| 97 | `stackoverflow.com` | Media & Communities | `blocked_by_waf_or_captcha` | 403 | excluded | — | Skipped (bot wall) | — | — | — |
| 98 | `wired.com` | Media & Communities | `network_error` | — | excluded | — | Network Error | — | — | — |
| 99 | `bbc.com` | Media & Communities | `environment_error` | — | excluded | — | Env. error | — | — | — |
| 100 | `medium.com` | Media & Communities | `environment_error` | — | excluded | — | Env. error | — | — | — |

### Excluded Domains Detail (not in any score statistic)

| # | Domain | Status | HTTP | Measured Reason / Error |
|---:|---|---|---:|---|
| 91 | `coinbase.com` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 92 | `lovable.dev` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 93 | `paypal.com` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 94 | `perplexity.ai` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 95 | `nytimes.com` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 96 | `npmjs.com` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 97 | `stackoverflow.com` | `blocked_by_waf_or_captcha` | 403 | Target returned WAF/CAPTCHA challenge; skipped cleanly without bypass retries. |
| 98 | `wired.com` | `network_error` | — | [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch, certificate is not valid for 'wired.com'. (_ssl.c:1082) |
| 99 | `bbc.com` | `environment_error` | — | Local-network artefact, not a site result: excluded from all statistics. The measuring network's DNS sinkholes this public domain (system resolver answers ::1); clean-DNS fetch failed with: [WinError 10054] An existing connection was forcibly closed by the remote host |
| 100 | `medium.com` | `environment_error` | — | Local-network artefact, not a site result: excluded from all statistics. The measuring network's DNS sinkholes this public domain (system resolver answers ::1); clean-DNS fetch failed with: [WinError 10054] An existing connection was forcibly closed by the remote host |

---

## 7. Run Weekly Drift Audits on Your Domains (Apify Store & MCP)

- **Hosted Apify Cloud Actor (`$0.01 / domain`):** [**aurelia-labs/ai-readiness-drift-monitor**](https://apify.com/aurelia-labs/ai-readiness-drift-monitor) — schedule weekly drift monitoring across up to 200 `/sitemap.xml` URLs + competitor benchmarks, exporting `LLMS_TXT`, `LLMS_FULL_TXT`, and `AGENCY_GEO_REPORT.md`.
- **Apify Remote MCP:** Connect Claude Desktop, Cursor, Windsurf, or Antigravity via [`https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor`](https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor).
- **Open-Source Local CLI & Stdio MCP (`$0`):** Clone [`tuan10208-prog/ai-readiness-drift-monitor`](https://github.com/tuan10208-prog/ai-readiness-drift-monitor) and run:

```bash
# Audit any domain locally ($0)
python -m src.main https://docs.python.org --snapshot-dir ./snapshots

# Reproduce this benchmark locally ($0, <= 1 req/s/host, zero sitemap, clean DNS-over-HTTPS)
python -m src.benchmark_2026 --dns doh --output-md BENCHMARK_2026.md --output-csv BENCHMARK_2026.csv
```
