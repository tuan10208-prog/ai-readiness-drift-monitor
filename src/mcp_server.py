#!/usr/bin/env python3
"""JSON-RPC 2.0 MCP Server (Stdio + Stateless Standby Streamable HTTP handler) for AI-Readiness Drift Monitor (v1.3.0).

Exposes ``audit_ai_readiness`` supporting single ``url`` or 1..3 ``urls`` per call with ephemeral
per-call ``HostBootstrapCache()`` isolation, zero Dataset/KVS side effects, and domain-deduplicated
Charge-Before-Deliver billing on Apify Standby.
"""

from __future__ import annotations

from collections.abc import Mapping
import inspect
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    _PKG_PARENT = str(Path(__file__).resolve().parent.parent)
    if _PKG_PARENT not in sys.path:
        sys.path.insert(0, _PKG_PARENT)
    __package__ = "src"

from .engine import (
    HostBootstrapCache,
    HttpFetcher,
    audit_single_url,
    audit_urls_concurrent,
    default_http_fetcher,
    extract_registrable_domain,
)
from .standby_billing import BillingError, BillingSession, settle_audit_results

SERVER_NAME = "ai-readiness-drift-monitor"
SERVER_VERSION = "1.3.0"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")
STANDBY_MAX_URLS_PER_CALL = 3

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_ai_readiness",
        "description": (
            "Audit 1 URL (`url`) or 1-3 URLs (`urls`) for 20 AI crawlers (GPTBot, ClaudeBot, Claude-SearchBot, "
            "PerplexityBot, Meta-ExternalAgent, Amazonbot, Bytespider, Google-Extended), llms.txt / .well-known/llms.txt "
            "spec validity, Accept: text/markdown support, noai directives, and extract clean LLM-ready Markdown (<=6000 chars). "
            "Multiple URLs on the same registrable domain count as one domain_audited event; WAF/SSRF/DNS errors are $0.00."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Single target URL or domain to audit"},
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": STANDBY_MAX_URLS_PER_CALL,
                    "description": "1 to 3 target URLs or domains to audit concurrently in a single call",
                },
                "generate_llms_txt": {"type": "boolean", "default": True},
                "include_clean_markdown": {"type": "boolean", "default": True},
            },
        },
    },
]

TOOL_NAME = MCP_TOOLS[0]["name"]


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _supports_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if name == kwarg_name or param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _ok_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _text_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        "isError": is_error,
    }


def _validate_url_args(args: Mapping[str, Any]) -> tuple[list[str], bool]:
    raw_url = args.get("url")
    raw_urls = args.get("urls")

    if raw_url is not None and not isinstance(raw_url, str):
        raise _RpcError(-32602, "Invalid argument url: expected string")

    if raw_urls is not None:
        if not isinstance(raw_urls, list):
            raise _RpcError(-32602, "Invalid argument urls: expected array of 1..3 URL strings")
        cleaned: list[str] = []
        for item in raw_urls:
            if not isinstance(item, str) or not item.strip():
                raise _RpcError(-32602, "Invalid argument urls: every element must be a non-empty string")
            cleaned.append(item.strip())
        if not cleaned:
            raise _RpcError(-32602, "Invalid argument urls: must provide 1..3 URLs")
        if len(cleaned) > STANDBY_MAX_URLS_PER_CALL:
            raise _RpcError(
                -32602,
                f"Invalid argument urls: Standby MCP supports at most {STANDBY_MAX_URLS_PER_CALL} URLs per call; use Apify batch run for up to 200 URLs.",
            )

        target_urls: list[str] = []
        if isinstance(raw_url, str) and raw_url.strip():
            target_urls.append(raw_url.strip())
        for item in cleaned:
            if item not in target_urls:
                target_urls.append(item)

        if len(target_urls) > STANDBY_MAX_URLS_PER_CALL:
            raise _RpcError(
                -32602,
                f"Invalid argument urls: Standby MCP supports at most {STANDBY_MAX_URLS_PER_CALL} URLs per call; use Apify batch run for up to 200 URLs.",
            )
        return target_urls, False

    clean_single = str(raw_url or "").strip()
    if not clean_single:
        raise _RpcError(-32602, "Missing required argument: url (or urls)")
    return [clean_single], True


def _call_audit_ai_readiness(
    args: Mapping[str, Any],
    fetcher: HttpFetcher,
    billing: BillingSession | None = None,
) -> dict[str, Any]:
    target_urls, single_mode = _validate_url_args(args)

    raw_gen = args.get("generate_llms_txt")
    if raw_gen is not None and not isinstance(raw_gen, bool):
        raise _RpcError(-32602, "Invalid argument generate_llms_txt: expected boolean")
    gen_llms = True if raw_gen is None else bool(raw_gen)

    raw_md = args.get("include_clean_markdown")
    if raw_md is not None and not isinstance(raw_md, bool):
        raise _RpcError(-32602, "Invalid argument include_clean_markdown: expected boolean")
    inc_md = True if raw_md is None else bool(raw_md)

    # Strictly ephemeral per-call HostBootstrapCache(): destroyed immediately on return for 0B cross-call growth & zero tenant leak.
    ephemeral_cache = HostBootstrapCache()
    try:
        if len(target_urls) == 1:
            single_kwargs: dict[str, Any] = {
                "fetcher": fetcher,
                "generate_llms_txt": gen_llms,
                "include_clean_markdown": inc_md,
            }
            if _supports_kwarg(audit_single_url, "host_cache"):
                single_kwargs["host_cache"] = ephemeral_cache
            raw_results = [audit_single_url(target_urls[0], **single_kwargs)]
        else:
            raw_results = audit_urls_concurrent(
                target_urls,
                fetcher=fetcher,
                generate_llms_txt=gen_llms,
                include_clean_markdown=inc_md,
                host_cache=ephemeral_cache,
                max_workers=min(STANDBY_MAX_URLS_PER_CALL, len(target_urls)),
                max_per_host=2,
            )
    finally:
        ephemeral_cache.clear()
        del ephemeral_cache

    try:
        settled_results, charge_limit_reached = settle_audit_results(raw_results, billing)
    except BillingError as exc:
        return _text_result(
            {
                "status": "billing_error",
                "error": exc.code,
                "error_detail": str(exc),
                "results": [],
                "items_count": 0,
            },
            is_error=True,
        )

    if single_mode:
        primary = dict(settled_results[0])
        payload: dict[str, Any] = {
            **primary,
            "results": settled_results,
            "items_count": len(settled_results),
            "charge_limit_reached": charge_limit_reached,
        }
    else:
        payload = {
            "results": settled_results,
            "items_count": len(settled_results),
            "summary": {
                "total": len(settled_results),
                "audited": sum(1 for r in settled_results if r.get("status") == "audited"),
                "charged_items": sum(1 for r in settled_results if r.get("charged") is True),
                "unique_billed_domains": len(
                    {
                        extract_registrable_domain(str(r.get("url") or ""))
                        for r in settled_results
                        if r.get("charged") is True
                    }
                ),
                "charge_limit_reached": charge_limit_reached,
            },
            "charge_limit_reached": charge_limit_reached,
        }

    if billing is not None:
        payload["billing"] = {"charge_limit_reached": charge_limit_reached}

    return _text_result(payload, is_error=False)


def _dispatch(
    method: str,
    params: Any,
    fetcher: HttpFetcher,
    billing: BillingSession | None = None,
) -> dict[str, Any]:
    if method == "initialize":
        req_ver = params.get("protocolVersion") if isinstance(params, Mapping) else None
        proto_ver = req_ver if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS else "2024-11-05"
        return {
            "protocolVersion": proto_ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": MCP_TOOLS}
    if method == "tools/call":
        if params is None:
            params = {}
        if not isinstance(params, Mapping):
            raise _RpcError(-32602, "Invalid params: expected object")
        tname = params.get("name")
        if not isinstance(tname, str) or not tname:
            raise _RpcError(-32602, "Invalid params: missing tool name")
        if tname != TOOL_NAME:
            raise _RpcError(-32601, f"Unknown tool: {tname}")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, Mapping):
            raise _RpcError(-32602, "Invalid params: arguments must be an object")
        return _call_audit_ai_readiness(args, fetcher, billing)
    raise _RpcError(-32601, f"Method not found: {method}")


def handle_mcp_request(
    req: Any,
    fetcher: HttpFetcher = default_http_fetcher,
    *,
    billing: BillingSession | None = None,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 MCP message; returns None for notifications."""
    if not isinstance(req, Mapping):
        return _error_response(None, -32600, "Invalid Request")
    method = req.get("method")
    if method == "notifications/initialized" or "id" not in req:
        return None
    req_id = req.get("id")
    try:
        if not isinstance(method, str) or not method:
            raise _RpcError(-32600, "Invalid Request: missing method")
        return _ok_response(req_id, _dispatch(method, req.get("params"), fetcher, billing))
    except _RpcError as exc:
        return _error_response(req_id, exc.code, exc.message)
    except Exception as exc:  # noqa: BLE001
        return _error_response(req_id, -32603, f"Internal error: {type(exc).__name__}: {exc}")


def process_line(line: str, *, fetcher: HttpFetcher = default_http_fetcher) -> str | None:
    try:
        req = json.loads(line)
    except json.JSONDecodeError:
        return json.dumps(_error_response(None, -32700, "Parse error"))
    if isinstance(req, list):
        return json.dumps(_error_response(None, -32600, "Invalid Request: batches are not supported"))
    resp = handle_mcp_request(req, fetcher=fetcher)
    return None if resp is None else json.dumps(resp, ensure_ascii=False)


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        out = process_line(line)
        if out is not None:
            sys.stdout.write(out + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
