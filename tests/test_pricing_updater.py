#!/usr/bin/env python3
"""Deterministic unit tests ($0 live API calls) for Apify `page_audited` pricingInfos updater."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.pricing_updater import (  # noqa: E402
    PAGE_AUDITED_EVENT_SPEC,
    add_page_audited_event,
    build_pricing_infos_with_page_audited,
    classify_effective_timing,
    is_monthly_pricing_limit_error,
)


def _sample_existing_pricing() -> list[dict[str, Any]]:
    return [
        {
            "pricingModel": "PAY_PER_EVENT",
            "pricingPerEvent": {
                "actorChargeEvents": {
                    "domain_audited": {
                        "eventTitle": "Domain AI-Readiness Audited",
                        "eventDescription": "Charged per audited domain (AI crawler rules, drift diff, clean Markdown & llms.txt).",
                        "eventPriceUsd": 0.01,
                    }
                }
            },
            "createdAt": "2026-12-10T15:10:19.474Z",
            "startedAt": "2026-12-10T15:10:19.474Z",
            "apifyMarginPercentage": 0.2,
            "notifiedAboutChangeAt": "2026-12-10T15:30:57.119Z",
        }
    ]


class PricingUpdaterTests(unittest.TestCase):
    def test_build_pricing_preserves_prefix_and_domain_audited(self) -> None:
        current = _sample_existing_pricing()
        updated, already = build_pricing_infos_with_page_audited(current)
        self.assertFalse(already)
        self.assertEqual(len(updated), 2)
        # Historical prefix must stay byte-for-byte identical
        self.assertEqual(updated[0], current[0])
        # New segment strips server-assigned timestamps and preserves domain_audited $0.01
        new_seg = updated[1]
        self.assertNotIn("createdAt", new_seg)
        self.assertNotIn("startedAt", new_seg)
        self.assertNotIn("apifyMarginPercentage", new_seg)
        events = new_seg["pricingPerEvent"]["actorChargeEvents"]
        self.assertEqual(events["domain_audited"]["eventPriceUsd"], 0.01)
        self.assertEqual(events["page_audited"], PAGE_AUDITED_EVENT_SPEC)

    def test_idempotent_when_page_audited_already_configured(self) -> None:
        existing = _sample_existing_pricing()
        existing[0]["pricingPerEvent"]["actorChargeEvents"]["page_audited"] = dict(PAGE_AUDITED_EVENT_SPEC)
        updated, already = build_pricing_infos_with_page_audited(existing)
        self.assertTrue(already)
        self.assertEqual(updated, existing)

    def test_add_page_audited_immediate_and_persists_state(self) -> None:
        calls: list[tuple[str, str, dict[str, Any] | None]] = []

        def fake_req(method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float) -> tuple[int, dict[str, Any]]:
            calls.append((method, path, payload))
            if method == "GET":
                return 200, {"data": {"id": "4TauI74BTG9PySDVw", "pricingInfos": _sample_existing_pricing()}}
            assert payload is not None
            returned_infos = [
                payload["pricingInfos"][0],
                {
                    **payload["pricingInfos"][1],
                    "createdAt": "2026-12-10T16:40:00.000Z",
                    "startedAt": "2026-12-10T16:40:00.000Z",
                    "apifyMarginPercentage": 0.2,
                },
            ]
            return 200, {"data": {"id": "4TauI74BTG9PySDVw", "modifiedAt": "2026-12-10T16:40:00.000Z", "pricingInfos": returned_infos}}

        recorded_mem: list[tuple[str, str, str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            dep_path = Path(tmp) / "apify_deployments.json"
            dep_path.write_text(json.dumps({"actor_id": "4TauI74BTG9PySDVw", "ok": True}), encoding="utf-8")
            res = add_page_audited_event(
                "4TauI74BTG9PySDVw",
                token="fake-token",
                deployments_path=dep_path,
                requester=fake_req,
                working_memory_recorder=lambda a, e, s, nf, m: recorded_mem.append((a, e, s)),
            )
            saved = json.loads(dep_path.read_text(encoding="utf-8"))

        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "updated")
        self.assertEqual(res["effective_timing"], "IMMEDIATE")
        self.assertEqual(len(calls), 2)
        self.assertEqual(saved["actor_id"], "4TauI74BTG9PySDVw")
        self.assertEqual(saved["effective_timing"], "IMMEDIATE")
        self.assertEqual(saved["pricing_update"]["status"], "updated")
        self.assertEqual(len(recorded_mem), 1)
        self.assertEqual(recorded_mem[0][1], "APIFY_PRICING_UPDATED")

    def test_add_page_audited_delayed_14_days_classified(self) -> None:
        timing = classify_effective_timing(
            [
                {
                    "createdAt": "2026-12-10T16:40:00.000Z",
                    "startedAt": "2026-12-24T16:40:00.000Z",
                }
            ]
        )
        self.assertEqual(timing["effective_timing"], "DELAYED_14_DAYS")
        self.assertEqual(timing["effective_at_utc"], "2026-12-24T16:40:00Z")
        self.assertEqual(timing["delay_days"], 14.0)

    def test_monthly_limit_error_skips_without_retry(self) -> None:
        calls: list[str] = []

        def fake_req(method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float) -> tuple[int, dict[str, Any]]:
            calls.append(method)
            if method == "GET":
                return 200, {"data": {"id": "4TauI74BTG9PySDVw", "pricingInfos": _sample_existing_pricing()}}
            return 400, {
                "error": {
                    "type": "pricing-change-limit",
                    "message": "Actor pricing can only be changed once per month.",
                }
            }

        recorded_mem: list[tuple[str, str, str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            dep_path = Path(tmp) / "apify_deployments.json"
            res = add_page_audited_event(
                "4TauI74BTG9PySDVw",
                token="fake-token",
                deployments_path=dep_path,
                requester=fake_req,
                working_memory_recorder=lambda a, e, s, nf, m: recorded_mem.append((a, e, s)),
            )
            saved = json.loads(dep_path.read_text(encoding="utf-8"))

        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "skipped_monthly_limit")
        self.assertTrue(res["monthly_limit_hit"])
        self.assertEqual(calls, ["GET", "PUT"])  # Zero retries!
        self.assertTrue(saved["pricing_update"]["monthly_limit_hit"])
        self.assertEqual(recorded_mem[0][1], "APIFY_PRICING_MONTHLY_LIMIT_SKIPPED")

    def test_add_page_audited_skips_put_when_already_configured(self) -> None:
        calls: list[str] = []
        existing = _sample_existing_pricing()
        existing[0]["pricingPerEvent"]["actorChargeEvents"]["page_audited"] = dict(PAGE_AUDITED_EVENT_SPEC)

        def fake_req(method: str, path: str, token: str, payload: dict[str, Any] | None, timeout: float) -> tuple[int, dict[str, Any]]:
            calls.append(method)
            return 200, {"data": {"id": "4TauI74BTG9PySDVw", "pricingInfos": existing}}

        with tempfile.TemporaryDirectory() as tmp:
            dep_path = Path(tmp) / "apify_deployments.json"
            dep_path.write_text(
                json.dumps({"pricing_update": {"status": "updated", "http_code": 200, "updated_at_vn": "2026-12-10 23:46:40 GMT+7"}}),
                encoding="utf-8",
            )
            res = add_page_audited_event(
                "4TauI74BTG9PySDVw",
                token="fake-token",
                deployments_path=dep_path,
                requester=fake_req,
            )
            saved = json.loads(dep_path.read_text(encoding="utf-8"))

        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "already_configured")
        self.assertEqual(calls, ["GET"])
        self.assertEqual(saved["pricing_update"]["initial_put"]["http_code"], 200)

    def test_monthly_limit_detector(self) -> None:
        self.assertTrue(
            is_monthly_pricing_limit_error(400, {"error": {"type": "cannot-add-second-future-pricing-info", "message": "Pending change"}})
        )
        self.assertFalse(
            is_monthly_pricing_limit_error(400, {"error": {"type": "invalid-input", "message": "Missing eventTitle"}})
        )


if __name__ == "__main__":
    unittest.main()
