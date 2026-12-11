#!/usr/bin/env python3
"""JSON-RPC 2.0 Stdio MCP Server for AI-Readiness Drift Monitor & llms.txt Generator.

Allows Claude Desktop, Cursor, Windsurf, Smithery, Glama, and n8n MCP clients to run live
AI crawler audits and synthesize `llms.txt` directly, serving as a $0 customer acquisition funnel
into the scheduled cloud Apify Pay-Per-Event Actor.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .engine import HttpFetcher, audit_single_url, default_http_fetcher

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_ai_readiness",
        "description": "Audit a URL/domain for 20 AI crawlers (GPTBot, ClaudeBot, Claude-SearchBot, PerplexityBot, Meta-ExternalAgent, Amazonbot, Bytespider, Google-Extended), llms.txt / .well-known/llms.txt spec validity, Accept: text/markdown support, noai directives, and extract clean LLM-ready Markdown (<=6000 chars).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target URL or domain to audit"},
                "generate_llms_txt": {"type": "boolean", "default": True},
                "include_clean_markdown": {"type": "boolean", "default": True},
            },
            "required": ["url"],
        },
    },
]


def handle_mcp_request(req: dict[str, Any], fetcher: HttpFetcher = default_http_fetcher) -> dict[str, Any] | None:
    method = str(req.get("method") or "")
    req_id = req.get("id")

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ai-readiness-drift-monitor", "version": "1.2.0"},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        params = req.get("params") or {}
        tname = params.get("name")
        args = params.get("arguments") or {}
        if tname == "audit_ai_readiness":
            url = str(args.get("url") or "").strip()
            if not url:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Missing required argument: url"},
                }
            res = audit_single_url(
                url,
                fetcher=fetcher,
                generate_llms_txt=bool(args.get("generate_llms_txt", True)),
                include_clean_markdown=bool(args.get("include_clean_markdown", True)),
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_mcp_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
