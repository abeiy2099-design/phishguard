"""Public routes: the read-only demo and the free one-off check. No account, and nothing stored."""
import pytest
from tests.conftest import sql
from tests.helpers import fixture

from app import public
from app.analysis import live, verdict
from app.config import get_settings
from tests.test_verdict import fake_client, out

PHISH = fixture("phish_paypal_lookalike.eml").decode()


def _client_ip(client, ip):
    """Send requests as if from `ip` (the API trusts one proxy hop in these tests)."""
    client.headers["x-forwarded-for"] = ip


@pytest.fixture(autouse=True)
def one_proxy_hop(monkeypatch):
    monkeypatch.setattr(get_settings(), "trusted_proxy_hops", 1)


def test_demo_lists_samples_without_signing_in(client):
    rows = client.get("/api/demo/analyses").json()
    assert len(rows) == 7
    assert {r["verdict"] for r in rows} >= {"phishing", "safe"}
    assert all("result" not in r for r in rows)


def test_demo_detail_has_recorded_verdict_and_unknown_is_404(client):
    a = client.get("/api/demo/analyses/phish_injection_mark_safe").json()
    assert a["status"] == "done" and a["verdict"] == "phishing"
    assert a["result"]["ai"]["status"] == "recorded"
    assert client.get("/api/demo/analyses/nope").status_code == 404
    assert client.get("/api/demo/analyses/..%2Fverdicts").status_code == 404


def test_demo_has_no_write_routes(client):
    assert client.delete("/api/demo/analyses/phish_injection_mark_safe").status_code == 405
    assert client.post("/api/demo/analyses", json={}).status_code == 405


def test_check_analyzes_without_storing_anything(client):
    _client_ip(client, "203.0.113.5")
    r = client.post("/api/check", json={"raw": PHISH})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] in ("phishing", "suspicious")
    assert body["result"]["signals"] and body["remaining"] == 4
    assert sql("SELECT count(*) FROM analyses")[0][0] == 0
    assert sql("SELECT count(*) FROM users")[0][0] == 0


def test_check_still_needs_the_csrf_token(client):
    client.event_hooks["request"] = []
    assert client.post("/api/check", json={"raw": PHISH}).status_code == 403


def test_check_allows_five_per_visitor_per_day(client):
    _client_ip(client, "203.0.113.6")
    for _ in range(5):
        assert client.post("/api/check", json={"raw": PHISH}).status_code == 200
    r = client.post("/api/check", json={"raw": PHISH})
    assert r.status_code == 429 and "5 free checks" in r.json()["detail"]
    _client_ip(client, "203.0.113.7")  # another visitor is unaffected
    assert client.post("/api/check", json={"raw": PHISH}).status_code == 200


def test_check_rejects_non_email_and_oversize_without_using_a_check(client):
    _client_ip(client, "203.0.113.8")
    assert client.post("/api/check", json={"raw": "just some words"}).status_code == 422
    assert client.post("/api/check", json={"raw": "x" * (public.MAX_CHECK_BYTES + 1)}).status_code == 422
    assert client.post("/api/check", json={"raw": PHISH}).json()["remaining"] == 4


def test_public_ai_checks_share_one_daily_cap_and_skip_the_cache(client, monkeypatch):
    live_settings = get_settings().model_copy(
        update={"demo_mode": False, "anthropic_api_key": "test-key", "public_ai_daily_limit": 2, "trusted_proxy_hops": 1}
    )
    monkeypatch.setattr(public, "get_settings", lambda: live_settings)
    fake, msgs = fake_client(output=out())
    monkeypatch.setattr(verdict, "_client", lambda _s: fake)
    rec = live.recorded()

    async def age(_c, d):
        return rec["domain_age_days"].get(d)

    async def mx(d):
        return rec["mx"].get(d)

    monkeypatch.setattr(live, "rdap_age_days", age)
    monkeypatch.setattr(live, "has_mx", mx)

    statuses = []
    for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):  # different visitors, same message
        _client_ip(client, ip)
        ai = client.post("/api/check", json={"raw": PHISH}).json()["result"]["ai"]
        statuses.append((ai["status"], ai.get("reason")))
        assert "request_id" not in ai and "usage" not in ai
    # identical message, yet no "cached" reuse; the third visitor is over the shared cap
    assert statuses == [("ok", None), ("ok", None), ("skipped", "daily_limit")]
    assert len(msgs.calls) == 2


HEADERS_ONLY_SOFTFAIL = """Received: from relay.bad.example (relay.bad.example [192.0.2.44]) by mx.recipient.example; Mon, 02 Nov 2026 10:00:00 +0000
Authentication-Results: mx.recipient.example; spf=softfail smtp.mailfrom=bank-alerts.example; dkim=none; dmarc=none
From: "Account Team" <alerts@bank-alerts.example>
To: me@recipient.example
Subject: Your statement is ready
Date: Mon, 02 Nov 2026 10:00:00 +0000
Message-ID: <1@bank-alerts.example>
"""


def test_headers_only_with_failed_spf_is_never_safe(client):
    """The reported miss: a pasted header with a failed check came back "safe" while other analyzers said suspicious."""
    _client_ip(client, "203.0.113.20")
    body = client.post("/api/check", json={"raw": HEADERS_ONLY_SOFTFAIL}).json()
    assert body["verdict"] == "suspicious"
    rows = {r["id"]: r["status"] for r in body["result"]["checks"]}
    assert rows["auth.spf"] == "fail" and rows["content"] == "none"
    assert "header.headers_only" in {s["id"] for s in body["result"]["signals"]}
