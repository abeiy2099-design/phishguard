import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import undefer

from arq import cron

from app.account import purge_expired
from app.analysis import engine
from app.config import get_settings
from app.db import SessionLocal
from app.logs import setup_logging
from app.models import Analysis
from app.queue import redis_settings

log = logging.getLogger("phishguard.worker")


async def analyze(ctx: dict, analysis_id: str) -> None:
    async with SessionLocal() as db:
        a = await db.scalar(select(Analysis).options(undefer(Analysis.raw_message)).where(Analysis.id == uuid.UUID(analysis_id)))
        if a is None:
            log.warning("analyze: %s not found", analysis_id)
            return
        a.status = "running"
        await db.commit()
        try:
            ai = {"message_hash": a.message_hash, "user_id": str(a.user_id), "redis": ctx.get("redis")}
            result = await engine.analyze(a.raw_message, get_settings(), ai=ai)
        except Exception:
            log.exception("analyze failed for %s", analysis_id)
            a.status, a.error = "failed", "The analysis failed. Try again, or check that this is a complete email."
        else:
            a.status, a.result, a.score, a.level = "done", result, result["score"], result["level"]
            a.verdict = result["final"]["verdict"]
        a.finished_at = datetime.now(timezone.utc)
        await db.commit()
    log.info("analyze %s -> %s", analysis_id, a.status)


async def startup(ctx: dict) -> None:
    setup_logging(get_settings().log_level)
    logging.getLogger("arq").handlers.clear()  # arq adds its own plain handler; keep JSON only


async def nightly_purge(ctx: dict) -> None:
    log.info("retention purge: %s", await purge_expired())


class WorkerSettings:
    functions = [analyze]
    cron_jobs = [cron(nightly_purge, hour=3, minute=15, run_at_startup=False)]
    on_startup = startup
    redis_settings = redis_settings
    max_tries = 1  # a failed analysis is recorded on the row; retrying the same input won't help
