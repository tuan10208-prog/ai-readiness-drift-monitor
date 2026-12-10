# AI-Readiness Drift Monitor, Clean LLM Markdown & `llms.txt` Engine (Apify PPE + MCP + n8n)

Catch silent `robots.txt` blocks against **GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, and Google-Extended**, detect weekly `llms.txt` or `noai` regressions across 10–200 client domains, extract **exact raw-HTML Markdown seen by non-JS AI crawlers**, and synthesize deploy-ready `llms.txt` files in a single **256MB pure-HTTP** call.

## Sample Output (Immediate JSON for n8n / Make / MCP)
```json
{
  "url": "https://docs.example.com",
  "status": "audited",
  "http_status": 200,
  "ai_readiness_score_100": 90,
  "ai_bots_allowed": {
    "GPTBot": true,
    "OAI-SearchBot": true,
    "ClaudeBot": true,
    "PerplexityBot": true,
    "Google-Extended": false
  },
  "noai_directive_active": false,
  "llms_txt": { "present": true, "valid_spec": true, "markdown_links_count": 6 },
  "drift": {
    "has_previous": true,
    "drift_detected": true,
    "changes": ["robots.txt changed for Google-Extended: now BLOCKED"]
  },
  "estimated_llm_tokens": 640
}
```

## Honest Scope & Compliance Guarantees
- **AI-Readiness Only (Raw Non-JS HTML View):** Evaluates the exact raw HTML and HTTP headers ingested by non-JS AI crawlers. Does **not** claim full browser-rendered WCAG contrast/focus compliance.
- **Zero Anti-Bot / CAPTCHA Bypass:** Strictly respects access boundaries. Protected pages return `status: "blocked_by_waf_or_captcha"` with `$0` event charge.

## Local CLI & Stdio MCP Usage (`$0` Local Testing)
```bash
# Run local batch audit with persistent weekly drift snapshots
python -m src.main https://example.com --snapshot-dir ./snapshots

# Run as a JSON-RPC 2.0 Stdio MCP Server (Claude Desktop / Cursor / Smithery)
python -m src.mcp_server
```
