import asyncio

import httpx
import pytest

from app.analysis import engine, feeds, live
from app.config import get_settings
from tests.helpers import fixture, mk

EXPECTED = {
    "clean_newsletter.eml": ("low", set()),
    "clean_colleague.eml": ("low", set()),
    "suspicious_parcel_shortener.eml": ("medium", {"url.shortener", "live.new_domain", "live.no_mx"}),
    "phish_paypal_lookalike.eml": (
        "high",
        {"auth.dmarc_fail", "auth.spf_fail", "sender.brand_impersonation", "domain.lookalike", "url.text_mismatch",
         "lang.urgency", "lang.credentials", "live.new_domain"},
    ),
    "phish_m365_ip_link.eml": (
        "high",
        {"sender.display_name_email", "sender.brand_impersonation", "sender.reply_to_mismatch", "url.ip_host",
         "lang.urgency", "lang.credentials", "live.new_domain", "feed.listed"},
    ),
    "phish_injection_mark_safe.eml": (
        "high",
        {"sender.brand_impersonation", "domain.lookalike", "lang.ai_instructions", "live.new_domain"},
    ),
    "phish_invoice_attachment.eml": (
        "high",
        {"auth.dmarc_fail", "auth.spf_fail", "auth.dkim_fail", "attach.double_ext", "attach.html", "attach.archive",
         "lang.urgency"},
    ),
}


@pytest.mark.parametrize("name", EXPECTED)
def test_fixture_levels_and_signals_in_demo_mode(name, monkeypatch):
    async def no_network(*_a, **_k):
        raise AssertionError("demo mode must not touch the network")

    monkeypatch.setattr(live, "rdap_age_days", no_network)
    monkeypatch.setattr(live, "has_mx", no_network)

    result = asyncio.run(engine.analyze(fixture(name), get_settings()))
    level, signal_ids = EXPECTED[name]
    assert {x["id"] for x in result["signals"]} == signal_ids, result["signals"]
    assert result["level"] == level
    assert result["live"]["source"] == "recorded"


def test_score_is_capped_and_banded():
    from app.analysis.signals import Signal

    sig = lambda pts: Signal("x", "x", "high", pts, "x")  # noqa: E731
    assert engine.score([]) == (0, "low")
    assert engine.score([sig(29)]) == (29, "low")
    assert engine.score([sig(30)]) == (30, "medium")
    assert engine.score([sig(60)]) == (60, "high")
    assert engine.score([sig(80), sig(80)]) == (100, "high")


def test_signals_sorted_by_severity():
    result = asyncio.run(engine.analyze(fixture("phish_paypal_lookalike.eml"), get_settings()))
    ranks = [{"high": 0, "medium": 1, "low": 2, "info": 3}[x["severity"]] for x in result["signals"]]
    assert ranks == sorted(ranks)


# ---------- live lookups (non-demo, network faked) ----------

def test_live_lookups_when_not_in_demo_mode(monkeypatch):
    calls = []

    async def fake_rdap(_client, domain):
        calls.append(domain)
        return 3

    async def fake_mx(_domain):
        return False

    monkeypatch.setattr(live, "rdap_age_days", fake_rdap)
    monkeypatch.setattr(live, "has_mx", fake_mx)
    p = mk({"From": "x <a@fresh.example>"}, body="https://other.example/a")
    facts = asyncio.run(live.gather_facts(p, demo_mode=False))
    assert facts["source"] == "live" and calls == ["fresh.example", "other.example"]
    assert {x.id for x in live.facts_to_signals(facts)} == {"live.new_domain", "live.no_mx"}


def test_lookup_domains_skip_ips_and_bad_names():
    p = mk(body="http://192.0.2.1/x https://ok.example/y")
    assert live.lookup_domains(p) == ["good.example", "ok.example"]


def test_unknown_live_results_give_info_signal():
    facts = {"source": "live", "domain_age_days": {"a.example": None}, "sender_has_mx": None}
    assert [x.id for x in live.facts_to_signals(facts)] == ["live.unavailable"]


def test_rdap_parsing():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/domain/fresh.example"
        return httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}]})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await live.rdap_age_days(c, "fresh.example")

    assert asyncio.run(run()) > 9000


# ---------- reputation feeds ----------

def test_urlhaus_feed_with_mocked_api():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["Auth-Key"])
        host = request.content.decode().split("=", 1)[1]
        if host == "bad.example":
            return httpx.Response(200, json={"query_status": "ok", "url_count": "3"})
        return httpx.Response(200, json={"query_status": "no_results"})

    feed = feeds.URLhaus("test-key", transport=httpx.MockTransport(handler))
    p = mk(body="https://bad.example/x https://fine.example/y")
    found = asyncio.run(feeds.feed_signals(p, [feed]))
    assert [x.id for x in found] == ["feed.listed"]
    assert found[0].evidence == ["bad.example (URLhaus)"]
    assert seen == ["test-key", "test-key"]


def test_feed_errors_are_skipped():
    def handler(_request):
        raise httpx.ConnectError("down")

    feed = feeds.URLhaus("k", transport=httpx.MockTransport(handler))
    assert asyncio.run(feeds.feed_signals(mk(body="https://a.example"), [feed])) == []


def test_no_feeds_configured_without_key():
    settings = get_settings().model_copy(update={"demo_mode": False, "urlhaus_auth_key": ""})
    assert feeds.configured_feeds(settings) == []
    assert isinstance(feeds.configured_feeds(get_settings())[0], feeds.RecordedFeed)
