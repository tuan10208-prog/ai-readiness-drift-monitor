#!/usr/bin/env python3
"""Apify Pay-Per-Event Actor & Local CLI Entrypoint for AI-Readiness Drift Monitor."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import re
import sys
from typing import Any

from .engine import audit_single_url, discover_sitemap_urls


def _safe_kv_key(monitor_key: str, target_url: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{monitor_key}__{target_url}")
    return clean[:120]


async def run_apify_actor() -> None:
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        actor_input: dict[str, Any] = await Actor.get_input() or {}
        seed_urls: list[str] = actor_input.get("urls") or ["https://docs.python.org"]
        crawl_sitemap = bool(actor_input.get("crawlSitemapUrls", False))
        max_sitemap_urls = max(1, min(int(actor_input.get("maxSitemapUrls") or 25), 200))
        monitor_key = str(actor_input.get("monitorKey") or "default-weekly-monitor")
        gen_llms = bool(actor_input.get("generateLlmsTxt", True))
        inc_md = bool(actor_input.get("includeCleanMarkdown", True))

        expanded_urls: list[str] = []
        seen_targets: set[str] = set()
        for raw_seed in seed_urls[:100]:
            targets = discover_sitemap_urls(raw_seed, max_urls=max_sitemap_urls) if crawl_sitemap else [raw_seed]
            for t in targets:
                norm = t.strip().rstrip("/")
                if norm and norm not in seen_targets:
                    seen_targets.add(norm)
                    expanded_urls.append(t.strip())
                    if len(expanded_urls) >= 200:
                        break
            if len(expanded_urls) >= 200:
                break

        kvs = await Actor.open_key_value_store(name="ai-readiness-snapshots")
        for raw_url in expanded_urls:
            target_slug = re.sub(r"^https?://", "", raw_url.strip())
            kv_key = _safe_kv_key(monitor_key, target_slug)
            prev_snap = await kvs.get_value(kv_key)
            res = audit_single_url(
                raw_url,
                previous_snapshot=prev_snap if isinstance(prev_snap, dict) else None,
                generate_llms_txt=gen_llms,
                include_clean_markdown=inc_md,
            )
            if res.get("status") == "audited":
                await kvs.set_value(
                    kv_key,
                    {
                        "checked_at": res["checked_at"],
                        "http_status": res["http_status"],
                        "ai_bots_allowed": res["ai_bots_allowed"],
                        "llms_txt_present": bool((res.get("llms_txt") or {}).get("present")),
                        "noai_directive_active": res["noai_directive_active"],
                    },
                )
                # Pay-Per-Event billing ($0.01/audited domain -> ~78% net margin at 256MB RAM)
                if hasattr(Actor, "charge"):
                    await Actor.charge(event_name="domain_audited", count=1)
            await Actor.push_data(res)


def run_local_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local 0-credit CLI for AI-Readiness Drift Monitor")
    parser.add_argument("urls", nargs="*", default=["https://example.com"])
    parser.add_argument("--snapshot-dir", default="", help="Optional local folder for weekly diff snapshots")
    args = parser.parse_args(argv)

    snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else None
    if snap_dir:
        snap_dir.mkdir(parents=True, exist_ok=True)

    outputs: list[dict[str, Any]] = []
    for u in args.urls:
        domain_guess = re.sub(r"^https?://", "", u.strip()).split("/")[0]
        snap_file = (snap_dir / f"{_safe_kv_key('local', domain_guess)}.json") if snap_dir else None
        prev = json.loads(snap_file.read_text(encoding="utf-8")) if (snap_file and snap_file.is_file()) else None
        res = audit_single_url(u, previous_snapshot=prev)
        if snap_file and res.get("status") == "audited":
            snap_file.write_text(
                json.dumps(
                    {
                        "checked_at": res["checked_at"],
                        "http_status": res["http_status"],
                        "ai_bots_allowed": res["ai_bots_allowed"],
                        "llms_txt_present": bool((res.get("llms_txt") or {}).get("present")),
                        "noai_directive_active": res["noai_directive_active"],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        outputs.append(res)

    print(json.dumps(outputs, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        import apify  # noqa: F401
        import os

        if os.environ.get("APIFY_IS_AT_HOME") == "1":
            asyncio.run(run_apify_actor())
        else:
            raise SystemExit(run_local_cli())
    except ImportError:
        raise SystemExit(run_local_cli())
