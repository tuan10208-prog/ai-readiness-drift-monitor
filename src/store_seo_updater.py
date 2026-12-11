#!/usr/bin/env python3
"""Apify Store Actor SEO metadata updater (`seoTitle`, `seoDescription`, `description`, optional `pictureUrl`).

Strictly updates ONLY Store SEO fields via `PUT /v2/acts/{actorId}`:
- NEVER sends `pricingInfos` or pricing configuration fields (avoiding accidental pricing resets).
- Enforces `len(seoTitle) <= 63`, `len(seoDescription) <= 160`, and `len(description) <= 300`.
- Ensures core target keywords (`GEO Audit`, `AEO`, `SEO technical audit`, `llms.txt`) are present.
- Attempts `pictureUrl` at most once; if rejected or errored, falls back cleanly without `pictureUrl`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any
import urllib.error
import urllib.parse

from .pricing_updater import (
    DEFAULT_ACTOR_ID,
    ApifyRequester,
    default_apify_request,
    load_apify_token,
)

MAX_SEO_TITLE_CHARS = 63
MAX_SEO_DESCRIPTION_CHARS = 160
MAX_STORE_DESCRIPTION_CHARS = 300

DEFAULT_SEO_TITLE = "AI-Readiness GEO Audit, AEO & SEO Audit | llms.txt"
DEFAULT_SEO_DESCRIPTION = (
    "GEO Audit, AEO & SEO technical audit for 20 AI crawlers (GPTBot, ClaudeBot). "
    "Detect drift, verify Accept: text/markdown & build llms.txt in 256MB HTTP."
)
DEFAULT_STORE_DESCRIPTION = (
    "GEO Audit, AEO & SEO technical audit for 20 AI crawlers (GPTBot, Claude-SearchBot, "
    "PerplexityBot, Meta-ExternalAgent). Pure-HTTP 256MB monitor with singleflight cache, "
    "Accept: text/markdown & llms.txt checks, SSRF IP-pinning & KV outputs "
    "(LLMS_TXT, LLMS_FULL_TXT, AGENCY_GEO_REPORT.md)."
)
DEFAULT_PICTURE_URL = "https://avatars.githubusercontent.com/u/350722703?v=4"

REQUIRED_SEO_KEYWORDS: tuple[str, ...] = (
    "geo audit",
    "aeo",
    "seo technical audit",
    "llms.txt",
)

_FORBIDDEN_ACTOR_UPDATE_KEYS: frozenset[str] = frozenset(
    {
        "pricingInfos",
        "pricingModel",
        "pricingPerEvent",
        "versions",
        "isPublic",
        "categories",
    }
)


def build_store_seo_payload(
    *,
    seo_title: str = DEFAULT_SEO_TITLE,
    seo_description: str = DEFAULT_SEO_DESCRIPTION,
    description: str = DEFAULT_STORE_DESCRIPTION,
    picture_url: str | None = None,
) -> dict[str, str]:
    """Validate and construct a minimal Store SEO `PUT /v2/acts/{actorId}` payload without `pricingInfos`."""
    clean_title = seo_title.strip()
    clean_seo_desc = seo_description.strip()
    clean_desc = description.strip()

    if not clean_title:
        raise ValueError("seoTitle must not be empty")
    if len(clean_title) > MAX_SEO_TITLE_CHARS:
        raise ValueError(f"seoTitle exceeds {MAX_SEO_TITLE_CHARS} chars (got {len(clean_title)})")

    if not clean_seo_desc:
        raise ValueError("seoDescription must not be empty")
    if len(clean_seo_desc) > MAX_SEO_DESCRIPTION_CHARS:
        raise ValueError(f"seoDescription exceeds {MAX_SEO_DESCRIPTION_CHARS} chars (got {len(clean_seo_desc)})")

    if not clean_desc:
        raise ValueError("description must not be empty")
    if len(clean_desc) > MAX_STORE_DESCRIPTION_CHARS:
        raise ValueError(f"description exceeds {MAX_STORE_DESCRIPTION_CHARS} chars (got {len(clean_desc)})")

    combined_lower = f"{clean_title} {clean_seo_desc} {clean_desc}".lower()
    missing = [kw for kw in REQUIRED_SEO_KEYWORDS if kw not in combined_lower]
    if missing:
        raise ValueError(f"Missing required SEO keywords: {', '.join(missing)}")

    payload: dict[str, str] = {
        "seoTitle": clean_title,
        "seoDescription": clean_seo_desc,
        "description": clean_desc,
    }

    if picture_url is not None and picture_url.strip():
        clean_pic = picture_url.strip()
        parsed = urllib.parse.urlparse(clean_pic)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"pictureUrl must be an HTTP(S) URL, got {clean_pic!r}")
        payload["pictureUrl"] = clean_pic

    forbidden_found = _FORBIDDEN_ACTOR_UPDATE_KEYS.intersection(payload.keys())
    if forbidden_found:
        raise AssertionError(f"Forbidden keys leaked into SEO payload: {sorted(forbidden_found)}")

    return payload


def _resolve_token(token: str | None, auth_path: Path | None) -> str:
    if token is not None:
        return token.strip()
    env_tok = os.environ.get("APIFY_TOKEN", "").strip()
    if env_tok:
        return env_tok
    return load_apify_token(auth_path)


def _send_put_safely(
    requester: ApifyRequester,
    actor_id: str,
    token: str,
    payload: dict[str, str],
) -> tuple[int, dict[str, Any]]:
    if "pricingInfos" in payload or _FORBIDDEN_ACTOR_UPDATE_KEYS.intersection(payload.keys()):
        raise AssertionError("pricingInfos and non-SEO keys must NEVER be included in SEO PUT payload")
    try:
        return requester("PUT", f"/v2/acts/{actor_id}", token, payload, 20.0)
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return 0, {"error": {"type": "network-error", "message": str(exc)[:300]}}


def update_actor_store_seo(
    actor_id: str = DEFAULT_ACTOR_ID,
    *,
    seo_title: str = DEFAULT_SEO_TITLE,
    seo_description: str = DEFAULT_SEO_DESCRIPTION,
    description: str = DEFAULT_STORE_DESCRIPTION,
    picture_url: str | None = DEFAULT_PICTURE_URL,
    token: str | None = None,
    auth_path: Path | None = None,
    requester: ApifyRequester = default_apify_request,
) -> dict[str, Any]:
    """Update Apify Actor Store SEO metadata, trying `pictureUrl` once and falling back cleanly on error."""
    resolved_token = _resolve_token(token, auth_path)
    if not resolved_token:
        return {
            "ok": False,
            "actor_id": actor_id,
            "status": "missing_token",
            "http_code": 0,
            "picture_attempted": False,
            "picture_applied": False,
        }

    base_payload = build_store_seo_payload(
        seo_title=seo_title,
        seo_description=seo_description,
        description=description,
        picture_url=None,
    )

    picture_attempted = False
    picture_error: dict[str, Any] | None = None

    if picture_url is not None and picture_url.strip():
        picture_attempted = True
        with_pic_payload = build_store_seo_payload(
            seo_title=seo_title,
            seo_description=seo_description,
            description=description,
            picture_url=picture_url,
        )
        code, resp = _send_put_safely(requester, actor_id, resolved_token, with_pic_payload)
        if code == 200:
            data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
            return {
                "ok": True,
                "actor_id": actor_id,
                "status": "updated_with_picture",
                "http_code": code,
                "picture_attempted": True,
                "picture_applied": bool(data.get("pictureUrl") or with_pic_payload.get("pictureUrl")),
                "seoTitle": data.get("seoTitle", base_payload["seoTitle"]),
                "seoDescription": data.get("seoDescription", base_payload["seoDescription"]),
                "description": data.get("description", base_payload["description"]),
                "pictureUrl": data.get("pictureUrl", with_pic_payload.get("pictureUrl")),
                "modifiedAt": data.get("modifiedAt"),
            }
        picture_error = {"http_code": code, "response": resp}

    # Fallback (or direct run when picture_url is None): single PUT with ONLY seoTitle, seoDescription, description.
    code, resp = _send_put_safely(requester, actor_id, resolved_token, base_payload)
    if code == 200:
        data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
        return {
            "ok": True,
            "actor_id": actor_id,
            "status": "updated_without_picture_fallback" if picture_attempted else "updated",
            "http_code": code,
            "picture_attempted": picture_attempted,
            "picture_applied": False,
            "picture_error": picture_error,
            "seoTitle": data.get("seoTitle", base_payload["seoTitle"]),
            "seoDescription": data.get("seoDescription", base_payload["seoDescription"]),
            "description": data.get("description", base_payload["description"]),
            "pictureUrl": data.get("pictureUrl"),
            "modifiedAt": data.get("modifiedAt"),
        }

    return {
        "ok": False,
        "actor_id": actor_id,
        "status": "put_error",
        "http_code": code,
        "picture_attempted": picture_attempted,
        "picture_applied": False,
        "picture_error": picture_error,
        "api_response_summary": resp,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update Apify Actor Store SEO metadata without touching pricingInfos")
    parser.add_argument("--actor-id", default=DEFAULT_ACTOR_ID)
    parser.add_argument("--seo-title", default=DEFAULT_SEO_TITLE)
    parser.add_argument("--seo-description", default=DEFAULT_SEO_DESCRIPTION)
    parser.add_argument("--description", default=DEFAULT_STORE_DESCRIPTION)
    parser.add_argument("--picture-url", default=DEFAULT_PICTURE_URL)
    parser.add_argument("--skip-picture", action="store_true")
    args = parser.parse_args(argv)

    res = update_actor_store_seo(
        actor_id=args.actor_id,
        seo_title=args.seo_title,
        seo_description=args.seo_description,
        description=args.description,
        picture_url=None if args.skip_picture else args.picture_url,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
