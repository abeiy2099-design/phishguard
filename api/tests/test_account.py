import asyncio

from app.account import purge_expired
from tests.conftest import sql
from tests.helpers import fixture
from tests.test_auth import ADMIN, BOB, invite, register_admin


def submit(client, name="clean_colleague.eml"):
    return client.post("/api/analyses", json={"raw": fixture(name).decode()}).json()["id"]


def bob_session(client):
    """Admin invites Bob, then the client continues as Bob."""
    register_admin(client)
    token = invite(client, BOB["email"])
    client.post("/api/auth/logout")
    assert client.post("/api/auth/register", json={**BOB, "invite": token}).status_code == 201


# ---------- export ----------

def test_export_contains_account_and_analyses_but_no_secrets(client):
    register_admin(client)
    totp_secret = client.post("/api/auth/totp/setup").json()["secret"]
    analysis_id = submit(client)
    r = client.get("/api/account/export")
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith('attachment; filename="phishguard-export-')
    data = r.json()
    assert data["account"]["email"] == ADMIN["email"]
    assert [a["id"] for a in data["analyses"]] == [analysis_id]
    assert "Q4 report draft" in data["analyses"][0]["raw_message"]
    text = r.text
    [(pw_hash,)] = sql("SELECT password_hash FROM users")
    [(pending,)] = sql("SELECT totp_pending FROM users")
    assert pw_hash not in text and totp_secret not in text and pending not in text


def test_export_needs_sign_in(client):
    assert client.get("/api/account/export").status_code == 401


# ---------- delete one analysis ----------

def test_delete_own_analysis_only(client):
    register_admin(client)
    mine = submit(client)
    assert client.delete(f"/api/analyses/{mine}").status_code == 204
    assert client.get(f"/api/analyses/{mine}").status_code == 404
    assert client.delete(f"/api/analyses/{mine}").status_code == 404


def test_cannot_delete_someone_elses_analysis(client):
    register_admin(client)
    admins = submit(client)
    token = invite(client, BOB["email"])
    client.post("/api/auth/logout")
    client.post("/api/auth/register", json={**BOB, "invite": token})
    assert client.delete(f"/api/analyses/{admins}").status_code == 404
    assert sql("SELECT count(*) FROM analyses") == [(1,)]


# ---------- delete account ----------

def test_delete_account_removes_everything(client):
    bob_session(client)
    submit(client)
    assert client.post("/api/account/delete", json={"password": BOB["password"], "confirm": "DELETE"}).status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    assert sql("SELECT count(*) FROM users WHERE email = %s", BOB["email"]) == [(0,)]
    assert sql("SELECT count(*) FROM analyses") == [(0,)]
    assert sql("SELECT count(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = %s", BOB["email"]) == [(0,)]


def test_delete_account_needs_password_and_confirmation(client):
    bob_session(client)
    assert client.post("/api/account/delete", json={"password": "wrong password!!", "confirm": "DELETE"}).status_code == 400
    assert client.post("/api/account/delete", json={"password": BOB["password"], "confirm": "yes"}).status_code == 400
    assert client.get("/api/auth/me").status_code == 200


def test_admin_cannot_delete_while_others_have_accounts(client):
    bob_session(client)
    client.post("/api/auth/logout")
    client.post("/api/auth/login", json=ADMIN)
    r = client.post("/api/account/delete", json={"password": ADMIN["password"], "confirm": "DELETE"})
    assert r.status_code == 409


def test_last_admin_can_delete_and_setup_reopens(client):
    register_admin(client)
    assert client.post("/api/account/delete", json={"password": ADMIN["password"], "confirm": "DELETE"}).status_code == 204
    assert client.get("/api/auth/setup").json() == {"needs_setup": True}


# ---------- retention ----------

def test_purge_removes_only_expired_rows(client):
    register_admin(client)
    old, new = submit(client), submit(client, "clean_newsletter.eml")
    sql("UPDATE analyses SET created_at = now() - interval '91 days' WHERE id = %s", old)
    invite(client, "x@example.com")
    sql("UPDATE invites SET expires_at = now() - interval '31 days'")
    sql("INSERT INTO sessions (id, user_id, expires_at) SELECT 'expired', id, now() - interval '1 hour' FROM users")

    counts = asyncio.run(purge_expired())
    assert counts == {"analyses": 1, "sessions": 1, "invites": 1}
    assert [str(i) for (i,) in sql("SELECT id FROM analyses")] == [new]
    assert client.get("/api/auth/me").status_code == 200  # the live session survives
