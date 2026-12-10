#!/usr/bin/env python3
"""Unit tests for Apify Pay-Per-Event billing honesty, domain grouping, and charge limits."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.main import expand_and_group_urls, extract_registrable_domain, run_apify_actor  # noqa: E402


@dataclass(frozen=True)
class _FakeChargeResult:
    charged_count: int
    event_charge_limit_reached: bool = False


@dataclass
class _FakePricingInfo:
    pricing_model: str | None
    is_pay_per_event: bool
    per_event_prices: dict[str, Decimal]


class _FakeChargingManager:
    def __init__(self, pricing_info: _FakePricingInfo) -> None:
        self._pricing_info = pricing_info

    def get_pricing_info(self) -> _FakePricingInfo:
        return self._pricing_info


class _FakeKVS:
    def __init__(self) -> None:
        self.store: dict[str, object] = {}

    async def get_value(self, key: str) -> object | None:
        return self.store.get(key)

    async def set_value(self, key: str, value: object) -> None:
        self.store[key] = value


class _FakeActor:
    def __init__(
        self,
        actor_input: dict[str, object],
        *,
        charge_handler=None,
        pricing_info: _FakePricingInfo | None = None,
    ) -> None:
        self._input = actor_input
        self._charge_handler = charge_handler
        self._pricing_info = pricing_info
        self.kvs = _FakeKVS()
        self.charges: list[tuple[str, int]] = []
        self.pushed: list[dict[str, object]] = []
        self.timeline: list[tuple[str, str]] = []

    async def __aenter__(self) -> _FakeActor:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None

    async def get_input(self) -> dict[str, object]:
        return self._input

    async def open_key_value_store(self, name: str = "default") -> _FakeKVS:
        return self.kvs

    def get_charging_manager(self) -> _FakeChargingManager:
        if self._pricing_info is None:
            raise RuntimeError("No charging manager configured")
        return _FakeChargingManager(self._pricing_info)

    async def charge(self, event_name: str, count: int = 1) -> object:
        self.charges.append((event_name, count))
        self.timeline.append(("charge", event_name))
        if self._charge_handler is not None:
            return self._charge_handler(event_name, count, len(self.charges))
        return _FakeChargeResult(charged_count=count, event_charge_limit_reached=False)

    async def push_data(self, item: dict[str, object]) -> None:
        self.pushed.append(item)
        self.timeline.append(("push_data", str(item.get("url", ""))))


def _make_audit_result(url: str, *, status: str = "audited") -> dict[str, object]:
    return {
        "url": url,
        "domain": extract_registrable_domain(url),
        "checked_at": "2026-12-10T16:30:00Z",
        "status": status,
        "http_status": 200 if status == "audited" else 403,
        "ai_bots_allowed": {"GPTBot": True},
        "llms_txt": {"present": True},
        "noai_directive_active": False,
        "ai_readiness_score_100": 90 if status == "audited" else 0,
    }


class MainBillingHonestyTests(unittest.TestCase):
    def test_registrable_domain_grouping_variants(self) -> None:
        self.assertEqual(extract_registrable_domain("https://www.acme.dev/docs"), "acme.dev")
        self.assertEqual(extract_registrable_domain("http://docs.acme.dev/v2"), "acme.dev")
        self.assertEqual(extract_registrable_domain("https://shop.bbc.co.uk/news"), "bbc.co.uk")
        self.assertEqual(extract_registrable_domain("https://portal.corp.com.vn/"), "corp.com.vn")
        self.assertEqual(extract_registrable_domain("https://alice.github.io/site"), "alice.github.io")
        self.assertEqual(extract_registrable_domain("https://bob.github.io/site"), "bob.github.io")
        self.assertEqual(extract_registrable_domain("http://127.0.0.1:8080/health"), "http://127.0.0.1:8080")

        grouped = expand_and_group_urls(
            ["https://acme.dev/a", "https://other.io/x", "https://www.acme.dev/b"],
            ["https://docs.acme.dev/c", "https://rival.dev"],
        )
        self.assertEqual(list(grouped.keys()), ["acme.dev", "other.io", "rival.dev"])
        self.assertEqual(
            grouped["acme.dev"],
            ["https://acme.dev/a", "https://www.acme.dev/b", "https://docs.acme.dev/c"],
        )

    def test_single_domain_200_pages_charges_only_once(self) -> None:
        sitemap_urls = [f"https://acme.dev/page-{i}" for i in range(1, 201)]
        fake_actor = _FakeActor(
            {"urls": ["https://acme.dev"], "crawlSitemapUrls": True, "maxSitemapUrls": 200},
            pricing_info=_FakePricingInfo(
                pricing_model="PAY_PER_EVENT",
                is_pay_per_event=True,
                per_event_prices={"domain_audited": Decimal("0.01")},
            ),
        )
        fake_apify = types.SimpleNamespace(Actor=fake_actor)
        audited_calls: list[str] = []

        def fake_audit(url: str, **kwargs) -> dict[str, object]:
            audited_calls.append(url)
            return _make_audit_result(url)

        with (
            patch.dict(sys.modules, {"apify": fake_apify}),
            patch("src.main.discover_sitemap_urls", return_value=sitemap_urls),
            patch("src.main.audit_single_url", side_effect=fake_audit),
        ):
            asyncio.run(run_apify_actor())

        self.assertEqual(len(audited_calls), 200)
        self.assertEqual(len(fake_actor.pushed), 200)
        self.assertEqual(fake_actor.charges, [("domain_audited", 1)])
        self.assertEqual(fake_actor.timeline[0], ("charge", "domain_audited"))
        self.assertEqual(fake_actor.timeline[1][0], "push_data")

    def test_limit_reached_stops_and_never_pushes_unbilled_items(self) -> None:
        # Case A: 2nd domain receives charged_count=0 -> stops before pushing 2nd or auditing 3rd
        audited_a: list[str] = []

        def charge_zero_on_second(event_name: str, count: int, call_idx: int) -> _FakeChargeResult:
            if call_idx == 1:
                return _FakeChargeResult(charged_count=1, event_charge_limit_reached=False)
            return _FakeChargeResult(charged_count=0, event_charge_limit_reached=True)

        actor_a = _FakeActor(
            {"urls": ["https://alpha.dev", "https://beta.dev", "https://gamma.dev"]},
            charge_handler=charge_zero_on_second,
            pricing_info=_FakePricingInfo("PAY_PER_EVENT", True, {"domain_audited": Decimal("0.01")}),
        )
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=actor_a)}),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: audited_a.append(u) or _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        self.assertEqual(audited_a, ["https://alpha.dev", "https://beta.dev"])
        self.assertEqual([item["url"] for item in actor_a.pushed], ["https://alpha.dev"])
        self.assertEqual(len(actor_a.charges), 2)

        # Case B: 1st domain consumes exact budget (charged_count=1, event_charge_limit_reached=True)
        # Paid item 1 IS pushed, and execution halts immediately before domain 2 or 3.
        audited_b: list[str] = []
        actor_b = _FakeActor(
            {"urls": ["https://alpha.dev", "https://beta.dev", "https://gamma.dev"]},
            charge_handler=lambda e, c, idx: _FakeChargeResult(charged_count=1, event_charge_limit_reached=True),
            pricing_info=_FakePricingInfo("PAY_PER_EVENT", True, {"domain_audited": Decimal("0.01")}),
        )
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=actor_b)}),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: audited_b.append(u) or _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        self.assertEqual(audited_b, ["https://alpha.dev"])
        self.assertEqual([item["url"] for item in actor_b.pushed], ["https://alpha.dev"])
        self.assertEqual(actor_b.charges, [("domain_audited", 1)])

    def test_competitor_urls_charge_n_times_for_n_unique_domains(self) -> None:
        fake_actor = _FakeActor(
            {
                "urls": ["https://main-brand.dev"],
                "competitorUrls": [
                    "https://comp-one.com",
                    "https://www.comp-one.com/pricing",  # same registrable domain as comp-one.com
                    "https://comp-two.io",
                    "https://docs.comp-three.co.uk/api",
                    "https://main-brand.dev/blog",  # same registrable domain as primary
                ],
            },
            pricing_info=_FakePricingInfo("PAY_PER_EVENT", True, {"domain_audited": Decimal("0.01")}),
        )

        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=fake_actor)}),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        # 4 distinct registrable domains: main-brand.dev, comp-one.com, comp-two.io, comp-three.co.uk
        self.assertEqual(fake_actor.charges, [("domain_audited", 1)] * 4)
        self.assertEqual(len(fake_actor.pushed), 6)

        # Every charge precedes its pushed items
        charge_indices = [i for i, (kind, _) in enumerate(fake_actor.timeline) if kind == "charge"]
        self.assertEqual(charge_indices[0], 0)
        self.assertTrue(all(idx < len(fake_actor.timeline) - 1 for idx in charge_indices))

    def test_page_11_plus_charges_page_audited_only_when_configured(self) -> None:
        pages_15 = [f"https://acme.dev/p{i}" for i in range(1, 16)]

        fake_actor = _FakeActor(
            {"urls": ["https://acme.dev"], "crawlSitemapUrls": True, "maxSitemapUrls": 15},
            pricing_info=_FakePricingInfo(
                "PAY_PER_EVENT",
                True,
                {"domain_audited": Decimal("0.01"), "page_audited": Decimal("0.001")},
            ),
        )
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=fake_actor)}),
            patch("src.main.discover_sitemap_urls", return_value=pages_15),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        # 1 domain_audited (page 1) + 0 charges (pages 2..10) + 5 page_audited (pages 11..15)
        self.assertEqual(
            fake_actor.charges,
            [("domain_audited", 1)] + [("page_audited", 1)] * 5,
        )
        self.assertEqual(len(fake_actor.pushed), 15)

        # When limit is exhausted on page 12 (charged_count=0), stop without pushing page 12..15
        actor_page_limit = _FakeActor(
            {"urls": ["https://acme.dev"], "crawlSitemapUrls": True, "maxSitemapUrls": 15},
            charge_handler=lambda e, c, idx: _FakeChargeResult(
                charged_count=0 if idx >= 3 else 1,
                event_charge_limit_reached=(idx >= 3),
            ),
            pricing_info=_FakePricingInfo(
                "PAY_PER_EVENT",
                True,
                {"domain_audited": Decimal("0.01"), "page_audited": Decimal("0.001")},
            ),
        )
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=actor_page_limit)}),
            patch("src.main.discover_sitemap_urls", return_value=pages_15),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        # Charges attempted: page 1 (domain_audited=1), page 11 (page_audited=1), page 12 (page_audited=0 -> stop)
        self.assertEqual(
            actor_page_limit.charges,
            [("domain_audited", 1), ("page_audited", 1), ("page_audited", 1)],
        )
        self.assertEqual(len(actor_page_limit.pushed), 11)

    def test_waf_blocked_and_free_tier_do_not_charge(self) -> None:
        actor_waf = _FakeActor(
            {"urls": ["https://protected.dev"]},
            pricing_info=_FakePricingInfo("PAY_PER_EVENT", True, {"domain_audited": Decimal("0.01")}),
        )
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=actor_waf)}),
            patch(
                "src.main.audit_single_url",
                side_effect=lambda u, **kw: _make_audit_result(u, status="blocked_by_waf_or_captcha"),
            ),
        ):
            asyncio.run(run_apify_actor())

        self.assertEqual(actor_waf.charges, [])
        self.assertEqual(len(actor_waf.pushed), 1)

        actor_free = _FakeActor(
            {"urls": ["https://free-site.dev"]},
            pricing_info=_FakePricingInfo("FREE", False, {}),
        )
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=actor_free)}),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        self.assertEqual(actor_free.charges, [])
        self.assertEqual(len(actor_free.pushed), 1)

    def test_minimal_actor_without_charging_manager_charges_domain_only(self) -> None:
        class _MinimalActor:
            def __init__(self) -> None:
                self.kvs = _FakeKVS()
                self.charges: list[tuple[str, int]] = []
                self.pushed: list[dict[str, object]] = []

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def get_input(self):
                return {"urls": ["https://minimal.dev"], "crawlSitemapUrls": True, "maxSitemapUrls": 15}

            async def open_key_value_store(self, name: str = "default"):
                return self.kvs

            async def charge(self, event_name: str, count: int = 1):
                self.charges.append((event_name, count))
                return {"charged_count": 1, "event_charge_limit_reached": False}

            async def push_data(self, item: dict[str, object]):
                self.pushed.append(item)

        minimal = _MinimalActor()
        pages_15 = [f"https://minimal.dev/p{i}" for i in range(1, 16)]
        with (
            patch.dict(sys.modules, {"apify": types.SimpleNamespace(Actor=minimal)}),
            patch("src.main.discover_sitemap_urls", return_value=pages_15),
            patch("src.main.audit_single_url", side_effect=lambda u, **kw: _make_audit_result(u)),
        ):
            asyncio.run(run_apify_actor())

        self.assertEqual(minimal.charges, [("domain_audited", 1)])
        self.assertEqual(len(minimal.pushed), 15)


if __name__ == "__main__":
    unittest.main()
