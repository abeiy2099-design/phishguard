"""DNS blocklist answers and the "what we checked" table. No network: dns lookups are faked."""
import asyncio
from types import SimpleNamespace

import dns.exception
import dns.resolver
import pytest

from app.analysis import checklist, live
from app.analysis.parse import parse_message
from tests.helpers import fixture, mk


def _answer(*codes):
    return [SimpleNamespace(address=c) for c in codes]


@pytest.mark.parametrize(
    "outcome,expected",
    [
        (_answer("127.0.0.2"), "listed"),
        (_answer("127.0.1.2"), "listed"),  # DBL phishing domain
        (dns.resolver.NXDOMAIN(), "clean"),
        (_answer("127.255.255.254"), None),  # Spamhaus refused our resolver: unknown, never "clean"
        (_answer("127.0.1.255"), None),
        (dns.exception.Timeout(), None),
    ],
)
def test_dnsbl_query_reads_return_codes(monkeypatch, outcome, expected):
    async def resolve(_name, _type, lifetime):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(live.dns.asyncresolver, "resolve", resolve)
    assert asyncio.run(_REAL_QUERY("2.0.0.127.zen.spamhaus.org")) == expected


_REAL_QUERY = live.dnsbl_query  # captured at import, before the autouse fixture swaps it


def test_blocklist_queries_use_reversed_ip_and_domains(monkeypatch):
    asked = []

    async def fake(name):
        asked.append(name)
        return "listed" if name.startswith("9.113.0.203.zen") or name == "bad.example.dbl.spamhaus.org" else "clean"

    monkeypatch.setattr(live, "dnsbl_query", fake)
    ip, doms = asyncio.run(live.blocklists("203.0.113.9", ["bad.example", "good.example"]))
    assert ip == {"zen.spamhaus.org": "listed", "bl.spamcop.net": "clean"}
    assert doms == {"bad.example": {"dbl.spamhaus.org": "listed"}, "good.example": {"dbl.spamhaus.org": "clean"}}
    assert "9.113.0.203.bl.spamcop.net" in asked


def test_listings_become_high_signals():
    facts = {
        "domain_age_days": {"bad.example": 900}, "sender_has_mx": True, "origin_ip": "203.0.113.9",
        "ip_blocklists": {"zen.spamhaus.org": "listed", "bl.spamcop.net": None},
        "domain_blocklists": {"bad.example": {"dbl.spamhaus.org": "listed"}},
    }
    found = {s.id: s for s in live.facts_to_signals(facts)}
    assert found["rep.ip_listed"].severity == "high" and found["rep.ip_listed"].evidence == ["203.0.113.9 on zen.spamhaus.org"]
    assert found["rep.domain_listed"].severity == "high"


def _rows(p, signals, facts):
    return {r["id"]: r["status"] for r in checklist.build(p, signals, facts)}


def test_checklist_for_a_clean_message():
    p = parse_message(fixture("clean_colleague.eml"))
    rows = _rows(p, [], {"domain_age_days": {"x": 900}, "sender_has_mx": True, "origin_ip": "203.0.113.9",
                         "ip_blocklists": {"zen.spamhaus.org": "clean"}, "domain_blocklists": {"x": {"dbl.spamhaus.org": "clean"}}})
    assert rows["auth.spf"] == rows["auth.dkim"] == rows["auth.dmarc"] == "pass"
    assert rows["rep.ip"] == rows["rep.domain"] == rows["live.age"] == rows["live.mx"] == "pass"


def test_checklist_marks_unknowns_and_headers_only():
    p = mk({"Authentication-Results": None}, body="")
    rows = _rows(p, [], {"domain_age_days": {}, "sender_has_mx": None, "origin_ip": None, "ip_blocklists": {}, "domain_blocklists": {}})
    assert rows["auth.spf"] == "unavailable" and rows["rep.ip"] == "unavailable" and rows["live.mx"] == "unavailable"
    assert rows["content"] == "none" and "links" not in rows
