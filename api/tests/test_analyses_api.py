import asyncio
import json

from app import worker
from app.analysis import engine
from tests.conftest import sql
from tests.helpers import fixture
from tests.test_auth import BOB, invite, register_admin


def submit(client, name: str, filename: str | None = None):
    body = {"raw": fixture(name).decode()}
    if filename:
        body["filename"] = filename
    return client.post("/api/analyses", json=body)


def run_job(analysis_id: str) -> None:
    asyncio.run(worker.analyze({"job_id": "t"}, analysis_id))


def test_submit_requires_sign_in(client):
    assert submit(client, "clean_colleague.eml").status_code == 401


def test_submit_queue_and_read_result(client):
    register_admin(client)
    r = submit(client, "phish_paypal_lookalike.eml")
    assert r.status_code == 202, r.text
    created = r.json()
    assert created["status"] == "queued" and created["source"] == "paste"
    assert created["subject"] == "Action required: your account will be suspended"

    run_job(created["id"])
    detail = client.get(f"/api/analyses/{created['id']}").json()
    assert detail["status"] == "done" and detail["level"] == "high" and detail["score"] == 100
    assert detail["verdict"] == "phishing"
    assert detail["result"]["ai"]["status"] == "recorded"  # tests run in demo mode
    assert detail["result"]["final"]["verdict"] == "phishing"
    assert any(x["id"] == "domain.lookalike" for x in detail["result"]["signals"])

    listed = client.get("/api/analyses").json()
    assert [a["id"] for a in listed] == [created["id"]]
    assert "result" not in listed[0]


def test_upload_with_filename(client):
    register_admin(client)
    r = submit(client, "clean_newsletter.eml", filename="newsletter.eml")
    assert r.status_code == 202 and r.json()["source"] == "upload"


def test_raw_message_is_stored_unchanged(client):
    register_admin(client)
    analysis_id = submit(client, "clean_colleague.eml").json()["id"]
    [(stored,)] = sql("SELECT raw_message FROM analyses WHERE id = %s", analysis_id)
    assert bytes(stored) == fixture("clean_colleague.eml")


def test_other_users_cannot_see_an_analysis(client):
    register_admin(client)
    analysis_id = submit(client, "clean_colleague.eml").json()["id"]
    token = invite(client, BOB["email"])
    client.post("/api/auth/logout")
    client.post("/api/auth/register", json={**BOB, "invite": token})

    assert client.get(f"/api/analyses/{analysis_id}").status_code == 404
    assert client.get("/api/analyses").json() == []


def test_rejects_non_email_and_unsupported_files(client):
    register_admin(client)
    r = client.post("/api/analyses", json={"raw": "hello, is this phishing?"})
    assert r.status_code == 422 and "doesn't look like an email" in r.json()["detail"]
    r = client.post("/api/analyses", json={"raw": fixture("clean_colleague.eml").decode(), "filename": "mail.msg"})
    assert r.status_code == 422
    r = client.post("/api/analyses", json={"raw": fixture("clean_colleague.eml").decode(), "filename": "evil.exe"})
    assert r.status_code == 422


def test_size_limits(client):
    register_admin(client)
    # under the character limit but over 5 MB once encoded as UTF-8
    body = json.dumps({"raw": "From: a@b.example\n\n" + "é" * 2_700_000}, ensure_ascii=False).encode()
    r = client.post("/api/analyses", content=body, headers={"content-type": "application/json"})
    assert r.status_code == 413
    # whole request over the middleware cap
    r = client.post("/api/analyses", content=b"x" * (13 * 1024 * 1024), headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_failed_analysis_is_recorded(client, monkeypatch):
    register_admin(client)
    analysis_id = submit(client, "clean_colleague.eml").json()["id"]

    async def boom(*_a, **_k):
        raise RuntimeError("parser exploded")

    monkeypatch.setattr(engine, "analyze", boom)
    run_job(analysis_id)
    detail = client.get(f"/api/analyses/{analysis_id}").json()
    assert detail["status"] == "failed" and detail["error"] and "exploded" not in detail["error"]


def test_unknown_id_is_404(client):
    register_admin(client)
    assert client.get("/api/analyses/00000000-0000-0000-0000-000000000000").status_code == 404
