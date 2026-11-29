"""Gmail import against a fake Google (httpx.MockTransport). No network."""
import base64
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app import gmail
from app.config import get_settings
from tests.conftest import sql
from tests.helpers import fixture
from tests.test_auth import register_admin

RAW_ID = "18c2f00dfeedbeef"


class FakeGoogle:
    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.refresh_ok = True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        form = parse_qs(request.content.decode()) if request.method == "POST" else {}
        if url == gmail.TOKEN_URL and form.get("grant_type") == ["authorization_code"]:
            assert form["code"] == ["good-code"] and form["code_verifier"]
            return httpx.Response(200, json={"access_token": "at-1", "refresh_token": "rt-secret", "scope": gmail.SCOPE})
        if url == gmail.TOKEN_URL and form.get("grant_type") == ["refresh_token"]:
            if not self.refresh_ok:
                return httpx.Response(400, json={"error": "invalid_grant"})
            assert form["refresh_token"] == ["rt-secret"]
            return httpx.Response(200, json={"access_token": "at-2"})
        if url == gmail.REVOKE_URL:
            return httpx.Response(200)
        assert request.headers["Authorization"].startswith("Bearer at-")
        if url.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": "analyst@gmail.example"})
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": RAW_ID}]})
        if request.url.path.endswith(f"/messages/{RAW_ID}"):
            if request.url.params.get("format") == "raw":
                raw = base64.urlsafe_b64encode(fixture("phish_paypal_lookalike.eml")).decode().rstrip("=")
                return httpx.Response(200, json={"id": RAW_ID, "raw": raw})
            return httpx.Response(200, json={"id": RAW_ID, "snippet": "We noticed unusual activity",
                                             "payload": {"headers": [{"name": "Subject", "value": "Action required"},
                                                                     {"name": "From", "value": "PayPal <x@paypa1-secure.com>"}]}})
        return httpx.Response(404, json={"error": "not found"})


@pytest.fixture
def google(monkeypatch):
    fake = FakeGoogle()
    monkeypatch.setattr(gmail, "transport", httpx.MockTransport(fake))
    settings = get_settings()
    monkeypatch.setattr(settings, "google_client_id", "cid")
    monkeypatch.setattr(settings, "google_client_secret", "csecret")
    return fake


def connect(client) -> None:
    url = client.post("/api/gmail/connect").json()["url"]
    q = parse_qs(urlsplit(url).query)
    assert q["scope"] == [gmail.SCOPE] and q["code_challenge_method"] == ["S256"] and q["access_type"] == ["offline"]
    r = client.get("/api/gmail/callback", params={"state": q["state"][0], "code": "good-code"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/settings?gmail=connected"


def test_not_configured_by_default(client):
    register_admin(client)
    assert client.get("/api/gmail/status").json() == {"configured": False, "connected": False, "email": None}
    assert client.post("/api/gmail/connect").status_code == 404


def test_connect_stores_encrypted_refresh_token(client, google):
    register_admin(client)
    connect(client)
    assert client.get("/api/gmail/status").json() == {"configured": True, "connected": True, "email": "analyst@gmail.example"}
    [(stored,)] = sql("SELECT refresh_token FROM gmail_accounts")
    assert "rt-secret" not in stored


def test_state_is_single_use_and_bound_to_the_user(client, google):
    register_admin(client)
    url = client.post("/api/gmail/connect").json()["url"]
    state = parse_qs(urlsplit(url).query)["state"][0]
    client.get("/api/gmail/callback", params={"state": state, "code": "good-code"}, follow_redirects=False)
    again = client.get("/api/gmail/callback", params={"state": state, "code": "good-code"}, follow_redirects=False)
    assert again.headers["location"] == "/settings?gmail=expired"
    forged = client.get("/api/gmail/callback", params={"state": "made-up", "code": "good-code"}, follow_redirects=False)
    assert forged.headers["location"] == "/settings?gmail=expired"


def test_user_denies_consent(client, google):
    register_admin(client)
    url = client.post("/api/gmail/connect").json()["url"]
    state = parse_qs(urlsplit(url).query)["state"][0]
    r = client.get("/api/gmail/callback", params={"state": state, "error": "access_denied"}, follow_redirects=False)
    assert r.headers["location"] == "/settings?gmail=cancelled"
    assert sql("SELECT count(*) FROM gmail_accounts") == [(0,)]


def test_list_and_import(client, google):
    register_admin(client)
    connect(client)
    listed = client.get("/api/gmail/messages").json()
    assert listed == [{"id": RAW_ID, "from": "PayPal <x@paypa1-secure.com>", "subject": "Action required", "date": "", "snippet": "We noticed unusual activity"}]
    r = client.post("/api/gmail/import", json={"message_id": RAW_ID})
    assert r.status_code == 202 and r.json()["source"] == "gmail"
    assert r.json()["subject"] == "Action required: your account will be suspended"


def test_import_rejects_bad_ids(client, google):
    register_admin(client)
    connect(client)
    assert client.post("/api/gmail/import", json={"message_id": "../../profile"}).status_code == 422


def test_revoked_access_disconnects(client, google):
    register_admin(client)
    connect(client)
    google.refresh_ok = False
    assert client.get("/api/gmail/messages").status_code == 409
    assert client.get("/api/gmail/status").json()["connected"] is False


def test_disconnect_revokes_and_deletes(client, google):
    register_admin(client)
    connect(client)
    assert client.post("/api/gmail/disconnect").status_code == 204
    assert any(str(r.url) == gmail.REVOKE_URL for r in google.requests)
    assert sql("SELECT count(*) FROM gmail_accounts") == [(0,)]
