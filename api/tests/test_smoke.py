import asyncio
import uuid

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import Analysis
from app.worker import ping


def test_healthz_reports_db_and_redis():
    with TestClient(app) as client:
        r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "db": "ok", "redis": "ok"}


def test_debug_ping_creates_queued_analysis():
    with TestClient(app) as client:
        r = client.post("/api/debug/ping")
        assert r.status_code == 202
        analysis_id = r.json()["id"]
        r = client.get(f"/api/debug/ping/{analysis_id}")
    assert r.status_code == 200
    assert r.json()["status"] == "queued"


def test_debug_ping_unknown_id_is_404():
    with TestClient(app) as client:
        r = client.get(f"/api/debug/ping/{uuid.uuid4()}")
    assert r.status_code == 404


def test_worker_ping_marks_analysis_done():
    async def run() -> Analysis:
        async with SessionLocal() as db:
            analysis = Analysis(source="ping")
            db.add(analysis)
            await db.commit()
        await ping({"job_id": "test-job"}, str(analysis.id))
        async with SessionLocal() as db:
            return await db.get(Analysis, analysis.id)

    done = asyncio.run(run())
    assert done.status == "done"
    assert done.result == {"pong": True, "job_id": "test-job"}
    assert done.finished_at is not None


def test_worker_ping_ignores_missing_analysis():
    asyncio.run(ping({"job_id": "x"}, str(uuid.uuid4())))  # must not raise


def test_migrations_downgrade_and_upgrade_cleanly():
    cfg = Config("alembic.ini")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
