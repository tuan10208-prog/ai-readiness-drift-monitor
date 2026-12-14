#!/usr/bin/env python3
"""Deterministic unit tests ($0 live API calls) for Apify Store SEO metadata, README, and n8n workflow."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.store_seo_updater import (  # noqa: E402
    DEFAULT_ACTOR_ID,
    DEFAULT_PICTURE_URL,
    DEFAULT_SEO_DESCRIPTION,
    DEFAULT_SEO_TITLE,
    DEFAULT_STORE_DESCRIPTION,
    MAX_SEO_DESCRIPTION_CHARS,
    MAX_SEO_TITLE_CHARS,
    MAX_STORE_DESCRIPTION_CHARS,
    REQUIRED_SEO_KEYWORDS,
    build_store_seo_payload,
    update_actor_store_seo,
)


class StoreSeoUpdaterTests(unittest.TestCase):
    def test_default_payload_meets_apify_limits_and_never_includes_pricing_infos(self) -> None:
        payload = build_store_seo_payload()
        self.assertEqual(set(payload.keys()), {"seoTitle", "seoDescription", "description"})
        self.assertNotIn("pricingInfos", payload)
        self.assertLessEqual(len(payload["seoTitle"]), MAX_SEO_TITLE_CHARS)
        self.assertLessEqual(len(payload["seoDescription"]), MAX_SEO_DESCRIPTION_CHARS)
        self.assertLessEqual(len(payload["description"]), MAX_STORE_DESCRIPTION_CHARS)

        combined = " ".join(payload.values()).lower()
        for kw in REQUIRED_SEO_KEYWORDS:
            self.assertIn(kw, combined)

    def test_payload_validation_rejects_oversized_or_missing_keywords(self) -> None:
        with self.assertRaises(ValueError):
            build_store_seo_payload(seo_title="X" * 64)
        with self.assertRaises(ValueError):
            build_store_seo_payload(seo_description="X" * 161)
        with self.assertRaises(ValueError):
            build_store_seo_payload(description="X" * 301)
        with self.assertRaises(ValueError):
            build_store_seo_payload(
                seo_title="Short Title",
                seo_description="Short description without target terms.",
                description="Store desc missing target keywords.",
            )
        with self.assertRaises(ValueError):
            build_store_seo_payload(picture_url="ftp://invalid.example/icon.png")

    def test_update_actor_store_seo_succeeds_with_picture_in_single_put(self) -> None:
        calls: list[tuple[str, str, dict[str, Any] | None]] = []

        def fake_req(
            method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float
        ) -> tuple[int, dict[str, Any]]:
            calls.append((method, path, payload))
            assert payload is not None
            return 200, {
                "data": {
                    "id": DEFAULT_ACTOR_ID,
                    "modifiedAt": "2026-12-10T17:10:00.000Z",
                    **payload,
                }
            }

        res = update_actor_store_seo(token="fake-token", requester=fake_req)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "updated_with_picture")
        self.assertTrue(res["picture_attempted"])
        self.assertTrue(res["picture_applied"])
        self.assertEqual(len(calls), 1)
        method, path, sent = calls[0]
        self.assertEqual(method, "PUT")
        self.assertEqual(path, f"/v2/acts/{DEFAULT_ACTOR_ID}")
        self.assertIsNotNone(sent)
        assert sent is not None
        self.assertEqual(
            set(sent.keys()),
            {"seoTitle", "seoDescription", "description", "pictureUrl"},
        )
        self.assertEqual(sent["pictureUrl"], DEFAULT_PICTURE_URL)
        self.assertNotIn("pricingInfos", sent)

    def test_picture_error_falls_back_once_without_picture_and_never_retries_picture(self) -> None:
        calls: list[dict[str, Any]] = []

        def fake_req(
            method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float
        ) -> tuple[int, dict[str, Any]]:
            assert payload is not None
            calls.append(dict(payload))
            if "pictureUrl" in payload:
                return 400, {"error": {"type": "invalid-picture-url", "message": "Image fetch failed"}}
            return 200, {
                "data": {
                    "id": DEFAULT_ACTOR_ID,
                    "modifiedAt": "2026-12-10T17:10:01.000Z",
                    "pictureUrl": None,
                    **payload,
                }
            }

        res = update_actor_store_seo(token="fake-token", requester=fake_req)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "updated_without_picture_fallback")
        self.assertTrue(res["picture_attempted"])
        self.assertFalse(res["picture_applied"])
        self.assertEqual(len(calls), 2)
        self.assertIn("pictureUrl", calls[0])
        self.assertNotIn("pictureUrl", calls[1])
        self.assertEqual(set(calls[1].keys()), {"seoTitle", "seoDescription", "description"})
        self.assertTrue(all("pricingInfos" not in c for c in calls))

    def test_picture_network_exception_falls_back_cleanly(self) -> None:
        calls: list[dict[str, Any]] = []

        def fake_req(
            method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float
        ) -> tuple[int, dict[str, Any]]:
            assert payload is not None
            calls.append(dict(payload))
            if "pictureUrl" in payload:
                raise OSError("temporary upload issue")
            return 200, {"data": {"id": DEFAULT_ACTOR_ID, **payload}}

        res = update_actor_store_seo(token="fake-token", requester=fake_req)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "updated_without_picture_fallback")
        self.assertEqual(len(calls), 2)
        self.assertEqual(set(calls[1].keys()), {"seoTitle", "seoDescription", "description"})

    def test_skip_picture_sends_only_three_seo_fields(self) -> None:
        calls: list[dict[str, Any]] = []

        def fake_req(
            method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float
        ) -> tuple[int, dict[str, Any]]:
            assert payload is not None
            calls.append(dict(payload))
            return 200, {"data": {"id": DEFAULT_ACTOR_ID, **payload}}

        res = update_actor_store_seo(token="fake-token", picture_url=None, requester=fake_req)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "updated")
        self.assertFalse(res["picture_attempted"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(set(calls[0].keys()), {"seoTitle", "seoDescription", "description"})
        self.assertEqual(calls[0]["seoTitle"], DEFAULT_SEO_TITLE)
        self.assertEqual(calls[0]["seoDescription"], DEFAULT_SEO_DESCRIPTION)
        self.assertEqual(calls[0]["description"], DEFAULT_STORE_DESCRIPTION)

    def test_missing_token_returns_clean_error_without_network_call(self) -> None:
        called = False

        def fake_req(*args: Any) -> tuple[int, dict[str, Any]]:
            nonlocal called
            called = True
            return 200, {}

        res = update_actor_store_seo(token="", requester=fake_req)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "missing_token")
        self.assertFalse(called)

    def test_repo_actor_json_readme_and_n8n_hygiene(self) -> None:
        actor_json = json.loads((ROOT / ".actor" / "actor.json").read_text(encoding="utf-8"))
        self.assertLessEqual(len(actor_json["title"]), 63)
        self.assertLessEqual(len(actor_json["description"]), 300)
        desc_lower = actor_json["description"].lower()
        for kw in REQUIRED_SEO_KEYWORDS:
            self.assertIn(kw, desc_lower)

        n8n_raw = (ROOT / "n8n_weekly_ai_drift_monitor.json").read_text(encoding="utf-8")
        self.assertNotIn("YOUR_USERNAME", n8n_raw)
        n8n_data = json.loads(n8n_raw)
        http_nodes = [n for n in n8n_data["nodes"] if n.get("type") == "n8n-nodes-base.httpRequest"]
        self.assertEqual(len(http_nodes), 1)
        self.assertEqual(
            http_nodes[0]["parameters"]["url"],
            "https://api.apify.com/v2/acts/aurelia-labs~ai-readiness-drift-monitor/run-sync-get-dataset-items",
        )

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("glama.ai", readme.lower())
        self.assertIn("https://apify.com/aurelia-labs/ai-readiness-drift-monitor", readme)
        self.assertIn("https://mcp.apify.com/?tools=actors,docs,aurelia-labs/ai-readiness-drift-monitor", readme)
        readme_lower = readme.lower()
        for kw in REQUIRED_SEO_KEYWORDS:
            self.assertIn(kw, readme_lower)

    def test_actor_smoke_input_matches_input_schema(self) -> None:
        smoke_bytes = (ROOT / ".actor" / "smoke_input.json").read_bytes()
        self.assertFalse(smoke_bytes.startswith(b"\xef\xbb\xbf"), "smoke_input.json must not have UTF-8 BOM")
        smoke_input = json.loads(smoke_bytes.decode("utf-8"))
        input_schema = json.loads((ROOT / ".actor" / "input_schema.json").read_text(encoding="utf-8"))

        self.assertIsInstance(smoke_input, dict)
        self.assertNotIn("domains", smoke_input)
        for req_field in input_schema.get("required", []):
            self.assertIn(req_field, smoke_input)

        props = input_schema.get("properties", {})
        for key, value in smoke_input.items():
            self.assertIn(key, props, f"Unknown smoke_input key not in input_schema: {key}")
            expected_type = props[key].get("type")
            if expected_type == "array":
                self.assertIsInstance(value, list)
                self.assertGreater(len(value), 0)
                self.assertTrue(all(isinstance(item, str) and item.strip() for item in value))
            elif expected_type == "boolean":
                self.assertIsInstance(value, bool)
            elif expected_type == "integer":
                self.assertIsInstance(value, int)
                self.assertNotIsInstance(value, bool)
            elif expected_type == "string":
                self.assertIsInstance(value, str)

        self.assertEqual(
            smoke_input,
            {
                "urls": ["https://docs.python.org"],
                "crawlSitemapUrls": False,
                "generateLlmsTxt": True,
                "includeCleanMarkdown": True,
            },
        )

    def test_actor_json_store_seo_categories_and_standby_invariants(self) -> None:
        raw_bytes = (ROOT / ".actor" / "actor.json").read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "actor.json must not have UTF-8 BOM")
        actor_json = json.loads(raw_bytes.decode("utf-8"))

        self.assertEqual(actor_json["name"], "ai-readiness-drift-monitor")
        self.assertEqual(actor_json["title"], "SEO, GEO & AI-Readiness Audit Scraper | llms.txt & MCP")
        self.assertEqual(len(actor_json["title"]), 54)
        self.assertEqual(actor_json["categories"], ["SEO_TOOLS", "AI", "MCP_SERVERS"])
        self.assertIs(actor_json["usesStandbyMode"], True)
        self.assertEqual(actor_json["webServerMcpPath"], "/mcp")
        self.assertEqual(actor_json["version"], "1.3")
        self.assertEqual(actor_json["defaultRunOptions"]["memoryMbytes"], 256)

        policy_path = ROOT / ".actor" / "standby_policy.json"
        self.assertTrue(policy_path.is_file(), ".actor/standby_policy.json must exist")
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        self.assertIs(policy["isEnabled"], True)
        self.assertEqual(policy["tenancy"], "MULTI_TENANT")
        self.assertEqual(policy["memoryMbytes"], 256)
        self.assertEqual(policy["idleTimeoutSecs"], 30)
        self.assertEqual(policy["desiredRequestsPerActorRun"], 2)
        self.assertEqual(policy["maxRequestsPerActorRun"], 4)
        self.assertIs(policy["disableStandbyFieldsOverride"], True)
        self.assertIs(policy["shouldPassActorInput"], False)
        self.assertEqual(policy["smoke_call"]["tool"], "audit_ai_readiness")
        self.assertEqual(
            policy["smoke_call"]["arguments"],
            {"url": "https://docs.python.org", "generate_llms_txt": False, "include_clean_markdown": False},
        )

        # Actor #1 pricingInfos is frozen until 2027-01-10 -> MUST NOT create pay_per_event.json
        self.assertFalse((ROOT / ".actor" / "pay_per_event.json").exists())

        example_input = json.loads((ROOT / ".actor" / "example_run_input.json").read_text(encoding="utf-8"))
        self.assertEqual(example_input["urls"], ["https://stripe.com"])
        self.assertEqual(len(example_input["competitorUrls"]), 4)

        seo_title = actor_json["seoTitle"]
        seo_desc = actor_json["seoDescription"]
        self.assertEqual(seo_title, actor_json["title"])
        self.assertLessEqual(len(seo_title), 60)
        self.assertLessEqual(len(seo_desc), 158)
        payload = build_store_seo_payload(
            seo_title=seo_title,
            seo_description=seo_desc,
            description=actor_json["description"],
        )
        self.assertEqual(payload["seoTitle"], seo_title)
        self.assertEqual(payload["seoDescription"], seo_desc)

    def test_requirements_pin_apify_v4_3_series(self) -> None:
        raw_bytes = (ROOT / "requirements.txt").read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "requirements.txt must not have UTF-8 BOM")
        lines = [line.strip() for line in raw_bytes.decode("utf-8").splitlines() if line.strip() and not line.strip().startswith("#")]
        self.assertIn("apify>=4.3.0,<5", lines)

    def test_readme_icon_raw_url_and_icon_png_valid(self) -> None:
        import struct

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        expected_icon_url = "https://raw.githubusercontent.com/tuan10208-prog/ai-readiness-drift-monitor/main/assets/icon.png"
        self.assertIn(expected_icon_url, readme)
        self.assertIn("uvx --from git+https://github.com/tuan10208-prog/ai-readiness-drift-monitor ai-readiness-mcp", readme)
        self.assertNotIn("](./", readme)
        self.assertNotIn("](LICENSE)", readme)

        icon_path = ROOT / "assets" / "icon.png"
        self.assertTrue(icon_path.is_file(), "assets/icon.png must exist")
        icon_bytes = icon_path.read_bytes()
        self.assertTrue(icon_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(icon_bytes), 24)
        self.assertEqual(icon_bytes[12:16], b"IHDR")
        width, height = struct.unpack(">II", icon_bytes[16:24])
        self.assertEqual(width, 512)
        self.assertEqual(height, 512)


if __name__ == "__main__":
    unittest.main()
