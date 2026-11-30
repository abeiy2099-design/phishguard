"""Sender health check: rating a domain from an address alone, with DNS faked so tests never touch the network."""
import asyncio

import pytest

from app.analysis import live, sender
from app.config import get_settings

GOOD_DNS = {
    "example.com": ["v=spf1 include:_spf.google.com -all"],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIIB"],
}


@pytest.fixture
def fake_dns(monkeypatch):
    """Patch DNS and RDAP; returns the dicts so a test can change answers."""
    state = {"txt": dict(GOOD_DNS), "mx": {"example.com": ["aspmx.l.google.com"]}, "age": 4000, "dbl": "clean"}

    async def txt(name):
        return state["txt"].get(name, [])

    async def mx_hosts(domain):
        return state["mx"].get(domain, [])

    async def age(_client, _domain):
        return state["age"]

    async def dbl(_name, _zone):
        return state["dbl"]

    monkeypatch.setattr(sender, "txt", txt)
    monkeypatch.setattr(sender, "mx_hosts", mx_hosts)
    monkeypatch.setattr(live, "rdap_age_days", age)
    monkeypatch.setattr(live, "dnsbl_query", dbl)
    monkeypatch.setattr(get_settings(), "trusted_proxy_hops", 1)
    return state


def _status(result):
    return {r["id"]: r["status"] for r in result["checks"]}


@pytest.mark.parametrize("text, expected", [
    ("Ann@Example.COM", ("Ann@example.com", "example.com")),
    ('"PayPal" <service@paypa1-secure.com>', ("service@paypa1-secure.com", "paypa1-secure.com")),
    ("example.com.", ("", "example.com")),
    ("bücher.de", ("", "xn--bcher-kva.de")),
    ("not an email", None),
    ("a@b@example.com", None),
    ("localhost", None),
])
def test_parse_target(text, expected):
    assert sender.parse_target(text) == expected


@pytest.mark.parametrize("record, status", [
    ("v=spf1 -all", "pass"),
    ("v=spf1 include:x ~all", "pass"),
    ("v=spf1 include:x ?all", "warn"),
    ("v=spf1 include:x", "warn"),
    ("v=spf1 +all", "fail"),
    ("v=spf1 a mx all", "fail"),
])
def test_spf_qualifiers(record, status):
    assert sender.spf_row([record])["status"] == status


def test_spf_follows_one_redirect(fake_dns):
    fake_dns["txt"]["example.com"] = ["v=spf1 redirect=_spf.example.net"]
    fake_dns["txt"]["_spf.example.net"] = ["v=spf1 ip4:192.0.2.0/24 ~all"]
    assert _status(asyncio.run(sender.check("", "example.com")))["spf"] == "pass"
    assert sender.spf_redirect(["v=spf1 redirect=x.example -all"]) is None  # its own 'all' wins


def test_spf_missing_duplicate_and_unanswered():
    assert sender.spf_row(["google-site-verification=x"])["status"] == "fail"
    assert sender.spf_row(["v=spf1 -all", "v=spf1 ~all"])["status"] == "fail"
    assert sender.spf_row(None)["status"] == "unavailable"


def test_dmarc_policies():
    assert sender.dmarc_row(["v=DMARC1; p=quarantine"])["status"] == "pass"
    assert sender.dmarc_row(["v=DMARC1; p=none"])["status"] == "warn"
    assert sender.dmarc_row([])["status"] == "warn"


def test_null_mx_and_no_mx_fail():
    assert sender.mx_row([""])["status"] == "fail"
    assert sender.mx_row([])["status"] == "fail"
    assert sender.mx_row(None)["status"] == "unavailable"


def test_healthy_domain(fake_dns):
    r = asyncio.run(sender.check("ann@example.com", "example.com"))
    assert r["grade"] == "good"
    assert _status(r) == {"mx": "pass", "spf": "pass", "dmarc": "pass", "dkim": "pass", "age": "pass",
                          "blocklist": "pass", "lookalike": "pass"}
    assert any("not the mailbox" in n for n in r["notes"])


def test_new_lookalike_listed_domain_is_bad(fake_dns):
    fake_dns.update(age=6, dbl="listed")
    r = asyncio.run(sender.check("", "paypa1-secure.com"))
    s = _status(r)
    assert r["grade"] == "bad"
    assert s["age"] == "fail" and s["blocklist"] == "fail" and s["lookalike"] == "fail"
    assert s["spf"] == "fail" and s["mx"] == "fail"


def test_subdomain_uses_org_dmarc(fake_dns):
    fake_dns["mx"]["mail.example.com"] = ["mx.example.com"]
    r = asyncio.run(sender.check("", "mail.example.com"))
    assert _status(r)["dmarc"] == "pass"


def test_free_provider_gets_a_note(fake_dns):
    r = asyncio.run(sender.check("someone@gmail.com", "gmail.com"))
    assert any("free email service" in n for n in r["notes"])


def test_route_checks_and_limits(client, fake_dns):
    client.headers["x-forwarded-for"] = "198.51.100.9"
    r = client.post("/api/check/sender", json={"address": "ann@example.com"})
    assert r.status_code == 200
    body = r.json()
    assert body["grade"] == "good" and body["remaining"] == sender_limit() - 1
    assert client.post("/api/check/sender", json={"address": "nope"}).status_code == 422
    for _ in range(sender_limit() - 1):
        client.post("/api/check/sender", json={"address": "example.com"})
    r = client.post("/api/check/sender", json={"address": "example.com"})
    assert r.status_code == 429 and "sender checks" in r.json()["detail"]


def test_route_needs_csrf(client, fake_dns):
    client.event_hooks["request"] = []
    assert client.post("/api/check/sender", json={"address": "example.com"}).status_code == 403


def sender_limit():
    from app.public import SENDER_LIMIT
    return SENDER_LIMIT
