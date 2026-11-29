import logging
import uuid
from datetime import datetime, timezone

from app.config import get_settings
from app.db import SessionLocal
from app.logs import setup_logging
from app.models import Analysis
from app.queue import redis_settings

log = logging.getLogger("phishguard.worker")


async def ping(ctx: dict, analysis_id: str) -> None:
    """No-op job proving the API -> Redis -> worker -> Postgres round trip."""
    async with SessionLocal() as db:
        analysis = await db.get(Analysis, uuid.UUID(analysis_id))
        if analysis is None:
            log.warning("ping: analysis %s not found", analysis_id)
            return
        analysis.status = "done"
        analysis.result = {"pong": True, "job_id": ctx["job_id"]}
        analysis.finished_at = datetime.now(timezone.utc)
        await db.commit()
    log.info("ping done for %s", analysis_id)


async def startup(ctx: dict) -> None:
    setup_logging(get_settings().log_level)
    logging.getLogger("arq").handlers.clear()  # arq adds its own plain handler; keep JSON only


class WorkerSettings:
    functions = [ping]
    on_startup = startup
    redis_settings = redis_settings
