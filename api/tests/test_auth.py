import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from app.main import app
from tests.conftest import sql

ADMIN = {"email": "admin@example.com", "password": "correct horse battery"}
BOB = {"email": "bob@example.com", "password": "another long passphrase"}


def register_admin(client):
    r = client.post("/api/auth/register", json=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()


def invite(client, email: str) -> str:
    r = client.post("/api/admin/invites", json={"email": email})
    assert r.status_code == 201, r.text
    return r.json()["path"].split("invite=")[1]


# ---------- CSRF ----------

def test_unsafe_request_without_csrf_header_is_rejected():
    with TestClient(app) as c:
        c.get("/api/auth/csrf")
        assert c.post("/api/auth/login", json=ADMIN).status_code == 403


def test_unsafe_request_with_mismatched_csrf_is_rejected():
    with TestClient(app) as c:
        c.get("/api/auth/csrf")
        r = c.post("/api/auth/login", json=ADMIN, headers={"x-csrf-token": "forged"})
        assert r.status_code == 403


def test_csrf_cookie_rotates_on_login(client):
    before = client.cookies["pg_csrf"]
    register_admin(client)
    assert client.cookies["pg_csrf"] != before


# ---------- registration ----------

def test_first_user_becomes_admin_and_setup_closes(client):
    assert client.get("/api/auth/setup").json() == {"needs_setup": True}
    user = register_admin(client)
    assert user["is_admin"] is True and user["totp_enabled"] is False
    assert client.get("/api/auth/setup").json() == {"needs_setup": False}


def test_second_registration_without_invite_is_refused(client):
    register_admin(client)
    assert client.post("/api/auth/register", json=BOB).status_code == 403


def test_invite_is_email_bound_single_use_and_not_admin(client):
    register_admin(client)
    token = invite(client, BOB["email"])
    client.post("/api/auth/logout")

    wrong = client.post("/api/auth/register", json={**BOB, "email": "eve@example.com", "invite": token})
    assert wrong.status_code == 403

    ok = client.post("/api/auth/register", json={**BOB, "invite": token})
    assert ok.status_code == 201 and ok.json()["is_admin"] is False

    client.post("/api/auth/logout")
    again = client.post("/api/auth/register", json={**BOB, "email": "bob2@example.com", "invite": token})
    assert again.status_code == 403


def test_expired_invite_is_refused(client):
    register_admin(client)
    token = invite(client, BOB["email"])
    sql("UPDATE invites SET expires_at = now() - interval '1 minute'")
    client.post("/api/auth/logout")
    assert client.post("/api/auth/register", json={**BOB, "invite": token}).status_code == 403


def test_non_admin_cannot_create_invites(client):
    register_admin(client)
    token = invite(client, BOB["email"])
    client.post("/api/auth/logout")
    client.post("/api/auth/register", json={**BOB, "invite": token})
    assert client.post("/api/admin/invites", json={"email": "c@example.com"}).status_code == 403


def test_short_password_is_rejected(client):
    r = client.post("/api/auth/register", json={**ADMIN, "password": "short"})
    assert r.status_code == 422


def test_password_is_stored_as_argon2id(client):
    register_admin(client)
    [(stored,)] = sql("SELECT password_hash FROM users")
    assert stored.startswith("$argon2id$") and ADMIN["password"] not in stored


# ---------- sessions ----------

def test_login_logout_and_me(client):
    register_admin(client)
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/me").status_code == 401

    r = client.post("/api/auth/login", json={**ADMIN, "email": "Admin@Example.com "})
    assert r.status_code == 200
    assert client.get("/api/auth/me").json()["email"] == ADMIN["email"]


def test_session_cookie_flags(client):
    r = client.post("/api/auth/register", json=ADMIN)
    cookie = next(v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith("pg_session="))
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie


def test_session_token_is_not_stored_in_plain_text(client):
    register_admin(client)
    [(stored_id,)] = sql("SELECT id FROM sessions")
    assert stored_id != client.cookies["pg_session"]


def test_expired_session_is_rejected(client):
    register_admin(client)
    sql("UPDATE sessions SET expires_at = now() - interval '1 second'")
    assert client.get("/api/auth/me").status_code == 401


def test_logout_deletes_the_session_server_side(client):
    register_admin(client)
    token = client.cookies["pg_session"]
    client.post("/api/auth/logout")
    client.cookies.set("pg_session", token)  # replaying the old cookie must not work
    assert client.get("/api/auth/me").status_code == 401


# ---------- login failures ----------

def test_unknown_email_and_wrong_password_look_the_same(client):
    register_admin(client)
    client.post("/api/auth/logout")
    a = client.post("/api/auth/login", json={**ADMIN, "password": "wrong password!!"})
    b = client.post("/api/auth/login", json={**ADMIN, "email": "nobody@example.com"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_account_locks_after_five_failures(client):
    register_admin(client)
    client.post("/api/auth/logout")
    for _ in range(5):
        assert client.post("/api/auth/login", json={**ADMIN, "password": "wrong password!!"}).status_code == 401
    # even the right password is refused while locked
    assert client.post("/api/auth/login", json=ADMIN).status_code == 429


def test_ip_rate_limit_on_login(client):
    for _ in range(20):
        client.post("/api/auth/login", json={"email": f"x{_}@example.com", "password": "whatever-123"})
    r = client.post("/api/auth/login", json={"email": "y@example.com", "password": "whatever-123"})
    assert r.status_code == 429


# ---------- TOTP ----------

def enable_totp(client) -> tuple[str, list[str]]:
    setup = client.post("/api/auth/totp/setup").json()
    assert setup["qr"].startswith("data:image/svg+xml")
    r = client.post("/api/auth/totp/enable", json={"code": pyotp.TOTP(setup["secret"]).now()})
    assert r.status_code == 200, r.text
    return setup["secret"], r.json()["recovery_codes"]


def test_totp_enable_rejects_wrong_code(client):
    register_admin(client)
    totp = pyotp.TOTP(client.post("/api/auth/totp/setup").json()["secret"])
    valid = {totp.at(time.time() + step * 30) for step in (-1, 0, 1)}
    wrong = next(f"{n:06d}" for n in range(4) if f"{n:06d}" not in valid)
    assert client.post("/api/auth/totp/enable", json={"code": wrong}).status_code == 400
    assert client.post("/api/auth/totp/enable", json={"code": "12345"}).status_code == 400
    assert client.get("/api/auth/me").json()["totp_enabled"] is False


def test_totp_login_flow_with_replay_protection(client):
    register_admin(client)
    secret, _ = enable_totp(client)
    assert client.get("/api/auth/me").json()["totp_enabled"] is True
    client.post("/api/auth/logout")

    r = client.post("/api/auth/login", json=ADMIN)
    assert r.status_code == 401 and r.json()["detail"] == "totp_required"

    # the code used to enable TOTP has already been consumed, so the same step is refused
    r = client.post("/api/auth/login", json={**ADMIN, "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 401


def test_totp_login_with_next_step_code(client):
    register_admin(client)
    secret, _ = enable_totp(client)
    client.post("/api/auth/logout")
    sql("UPDATE users SET totp_last_counter = totp_last_counter - 5")  # pretend that step was long ago
    r = client.post("/api/auth/login", json={**ADMIN, "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200


def test_recovery_code_works_once(client):
    register_admin(client)
    _, codes = enable_totp(client)
    assert len(codes) == 10
    client.post("/api/auth/logout")

    assert client.post("/api/auth/login", json={**ADMIN, "recovery_code": codes[0].upper()}).status_code == 200
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={**ADMIN, "recovery_code": codes[0]}).status_code == 401


def test_totp_secret_is_encrypted_at_rest(client):
    register_admin(client)
    secret, codes = enable_totp(client)
    [(stored,)] = sql("SELECT totp_secret FROM users")
    assert secret not in stored
    hashes = [h for (h,) in sql("SELECT code_hash FROM recovery_codes")]
    assert not set(codes) & set(hashes)


def test_disable_totp_needs_password(client):
    register_admin(client)
    enable_totp(client)
    assert client.post("/api/auth/totp/disable", json={"password": "wrong password!!"}).status_code == 400
    assert client.post("/api/auth/totp/disable", json={"password": ADMIN["password"]}).status_code == 204
    assert client.get("/api/auth/me").json()["totp_enabled"] is False
    assert sql("SELECT count(*) FROM recovery_codes") == [(0,)]


@pytest.mark.parametrize("path", ["/api/auth/me", "/api/auth/totp/setup"])
def test_protected_routes_need_a_session(client, path):
    method = client.get if path.endswith("/me") else client.post
    assert method(path).status_code == 401


def test_spoofed_forwarded_for_does_not_bypass_ip_limit(client):
    # TRUSTED_PROXY_HOPS defaults to 0, so a client-supplied X-Forwarded-For is ignored
    for n in range(20):
        client.post("/api/auth/login", json={"email": f"x{n}@example.com", "password": "whatever-123"}, headers={"x-forwarded-for": f"198.51.100.{n}"})
    r = client.post("/api/auth/login", json={"email": "y@example.com", "password": "whatever-123"}, headers={"x-forwarded-for": "198.51.100.250"})
    assert r.status_code == 429


def test_client_ip_uses_trusted_hop(monkeypatch):
    from starlette.requests import Request

    from app import ratelimit

    req = Request({"type": "http", "headers": [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.7")], "client": ("172.18.0.6", 1)})
    monkeypatch.setattr(ratelimit.get_settings(), "trusted_proxy_hops", 1)
    assert ratelimit.client_ip(req) == "203.0.113.7"
    monkeypatch.setattr(ratelimit.get_settings(), "trusted_proxy_hops", 0)
    assert ratelimit.client_ip(req) == "172.18.0.6"
