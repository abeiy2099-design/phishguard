"""DNS blocklist answers and the "what we checked" table. No network: dns lookups are faked."""
import asyncio

import dns.exception
import dns.resolver
import dns.message
import dns.rcode
import dns.rrset
import pytest

from app.analysis import checklist, live
from app.analysis.parse import parse_message
from tests.helpers import fixture, mk


@pytest.mark.parametrize(
    "codes,expected",
    [
        (["127.0.0.2"], "listed"),
        (["127.0.1.2"], "listed"),  # DBL phishing domain
        ([], "clean"),
        (["127.255.255.254"], None),  # Spamhaus refused the resolver: unknown, never "clean"
        (["127.0.1.255"], None),
        (["10.0.0.1"], None),
    ],
)
def test_dnsbl_status_reads_return_codes(codes, expected):
    assert live.dnsbl_status(codes) == expected


def _response(rcode, *codes):
    q = dns.message.make_query("x.zen.spamhaus.org", "A")
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    if codes:
        r.answer.append(dns.rrset.from_text("x.zen.spamhaus.org.", 60, "IN", "A", *codes))
    return r


@pytest.mark.parametrize(
    "outcome,expected",
    [
        (_response(dns.rcode.NOERROR, "127.0.0.2"), "listed"),
        (_response(dns.rcode.NXDOMAIN), "clean"),
        (_response(dns.rcode.SERVFAIL), None),
        (dns.exception.Timeout(), None),
    ],
)
def test_dnsbl_query_asks_the_lists_own_servers(monkeypatch, outcome, expected):
    asked = []

    async def udp(query, server, timeout):
        asked.append(server)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setitem(live._zone_servers, "zen.spamhaus.org", ["192.0.2.53"])
    monkeypatch.setattr(live.dns.asyncquery, "udp", udp)
    assert asyncio.run(_REAL_QUERY("2.0.0.127.zen.spamhaus.org", "zen.spamhaus.org")) == expected
    assert asked == ["192.0.2.53"]


_REAL_QUERY = live.dnsbl_query  # captured at import, before the autouse fixture swaps it


def test_blocklist_queries_use_reversed_ip_and_domains(monkeypatch):
    asked = []

    async def fake(name, _zone):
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


@pytest.mark.parametrize(
    "outcome,expected",
    [(["127.0.0.2"], "listed"), (dns.resolver.NXDOMAIN(), "clean"), (dns.exception.Timeout(), None)],
)
def test_lists_without_resolver_limits_use_the_normal_resolver(monkeypatch, outcome, expected):
    async def resolve(name, rtype, lifetime):
        assert name == "2.0.0.127.bl.spamcop.net" and rtype == "A"
        if isinstance(outcome, Exception):
            raise outcome
        return [type("A", (), {"address": c})() for c in outcome]

    monkeypatch.setattr(live.dns.asyncresolver, "resolve", resolve)
    assert asyncio.run(_REAL_QUERY("2.0.0.127.bl.spamcop.net", "bl.spamcop.net")) == expected
