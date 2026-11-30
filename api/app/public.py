"""Routes anyone can use without an account: the read-only demo and the one-off email check.

Neither touches the database. Demo results come from the sample emails and recorded lookups in fixtures/; a
public check is analyzed in memory and only the result goes back to the browser.
"""
import asyncio
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app import ratelimit
from app.analysis import engine, sender
from app.analysis.parse import looks_like_email, parse_message
from app.config import get_settings

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
MAX_CHECK_BYTES = 1024 * 1024
CHECK_LIMIT, CHECK_WINDOW = 5, 24 * 3600
SENDER_LIMIT = 20  # DNS lookups only, so cheaper than a full check; still capped to stay inside free blocklist use

router = APIRouter(prefix="/api", tags=["public"])

_demo: dict[str, dict] = {}
_demo_lock = asyncio.Lock()


async def _samples() -> dict[str, dict]:
    """Analyze the sample emails once per process, in demo mode (recorded lookups and verdicts, no network)."""
    async with _demo_lock:
        if not _demo:
            settings = get_settings().model_copy(update={"demo_mode": True})
            now = datetime.now(timezone.utc)
            for i, path in enumerate(sorted(FIXTURES.glob("*.eml"))):
                raw = path.read_bytes()
                p = parse_message(raw)
                r = await engine.analyze(raw, settings, ai={"message_hash": "", "user_id": "demo", "redis": None})
                created = now - timedelta(minutes=7 * i)
                _demo[path.stem] = {
                    "id": path.stem, "status": "done", "source": "upload", "filename": path.name,
                    "subject": p.subject or None, "from_addr": p.from_addr or None,
                    "score": r["score"], "level": r["level"], "verdict": r["final"]["verdict"],
                    "created_at": created, "finished_at": created, "result": r, "error": None,
                }
    return _demo


@router.get("/demo/analyses")
async def demo_list() -> list[dict]:
    return [{k: v for k, v in a.items() if k not in ("result", "error")} for a in (await _samples()).values()]


@router.get("/demo/analyses/{sample_id}")
async def demo_detail(sample_id: str) -> dict:
    sample = (await _samples()).get(sample_id)
    if sample is None:
        raise HTTPException(404, "Sample not found")
    return sample


class CheckIn(BaseModel):
    raw: str = Field(min_length=1, max_length=MAX_CHECK_BYTES)


@router.post("/check")
async def check(body: CheckIn, request: Request) -> dict:
    """Analyze one email for a visitor. Nothing is stored: no database row, no verdict cache, no content in logs."""
    raw = body.raw.encode("utf-8")
    if len(raw) > MAX_CHECK_BYTES:
        raise HTTPException(413, "The free check takes emails up to 1 MB")
    if not looks_like_email(parse_message(raw)):
        raise HTTPException(422, "This doesn't look like an email. Paste the full raw source, including the headers.")

    redis = request.app.state.queue
    key = f"rl:check:{ratelimit.client_ip(request)}"
    try:
        await ratelimit.hit(redis, key, CHECK_LIMIT, CHECK_WINDOW)
    except HTTPException:
        raise HTTPException(429, f"You've used today's {CHECK_LIMIT} free checks. Try again tomorrow.") from None
    remaining = max(0, CHECK_LIMIT - int(await redis.get(key) or 0))

    settings = get_settings()
    settings = settings.model_copy(update={"claude_daily_limit": settings.public_ai_daily_limit})
    ai = {"message_hash": hashlib.sha256(raw).hexdigest(), "user_id": "public", "redis": redis, "cache": False}
    result = await engine.analyze(raw, settings, ai=ai)
    for internal in ("request_id", "usage"):
        result["ai"].pop(internal, None)
    return {"id": str(uuid.uuid4()), "verdict": result["final"]["verdict"], "result": result, "remaining": remaining}


class SenderIn(BaseModel):
    address: str = Field(min_length=3, max_length=320)


@router.post("/check/sender")
async def check_sender(body: SenderIn, request: Request) -> dict:
    """Rate a sender's domain from its address alone: DNS and blocklist lookups only, nothing stored, no AI."""
    target = sender.parse_target(body.address)
    if target is None:
        raise HTTPException(422, "Enter an email address like name@example.com, or just the domain.")
    redis = request.app.state.queue
    key = f"rl:sender:{ratelimit.client_ip(request)}"
    try:
        await ratelimit.hit(redis, key, SENDER_LIMIT, CHECK_WINDOW)
    except HTTPException:
        raise HTTPException(429, f"You've used today's {SENDER_LIMIT} sender checks. Try again tomorrow.") from None
    result = await sender.check(*target)
    return {"id": str(uuid.uuid4()), **result, "remaining": max(0, SENDER_LIMIT - int(await redis.get(key) or 0))}
