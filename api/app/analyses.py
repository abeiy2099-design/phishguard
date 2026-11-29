"""Submit an email for analysis and read results. Users only ever see their own analyses."""
import hashlib
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import ratelimit
from app.analysis.parse import looks_like_email, parse_message
from app.auth import current_user
from app.db import get_db
from app.models import Analysis, User

MAX_EMAIL_BYTES = 5 * 1024 * 1024
SUBMIT_LIMIT, SUBMIT_WINDOW = 30, 600

router = APIRouter(prefix="/api/analyses", tags=["analyses"])


class SubmitIn(BaseModel):
    raw: str = Field(min_length=1, max_length=MAX_EMAIL_BYTES)
    filename: str | None = Field(default=None, max_length=255)


class AnalysisSummary(BaseModel):
    id: uuid.UUID
    status: str
    source: str
    filename: str | None
    subject: str | None
    from_addr: str | None
    score: int | None
    level: str | None
    verdict: str | None
    created_at: datetime
    finished_at: datetime | None


class AnalysisDetail(AnalysisSummary):
    result: dict | None
    error: str | None


def _summary(a: Analysis) -> dict:
    return {k: getattr(a, k) for k in AnalysisSummary.model_fields}


@router.post("", status_code=202)
async def submit(body: SubmitIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> AnalysisSummary:
    await ratelimit.hit(request.app.state.queue, f"rl:submit:{user.id}", SUBMIT_LIMIT, SUBMIT_WINDOW)
    raw = body.raw.encode("utf-8")
    if body.filename and not body.filename.lower().endswith((".eml", ".txt", ".msg")):
        raise HTTPException(422, "Upload an .eml file (the raw message source)")
    if body.filename and body.filename.lower().endswith(".msg"):
        raise HTTPException(422, "Outlook .msg files aren't supported yet. Use File > Save As > .eml, or paste the source.")

    analysis = await create_analysis(db, request.app.state.queue, user, raw, "upload" if body.filename else "paste", body.filename)
    return AnalysisSummary(**_summary(analysis))


async def create_analysis(db: AsyncSession, queue, user: User, raw: bytes, source: str, filename: str | None) -> Analysis:
    """Validate raw message bytes, store them and queue the analysis. Shared by paste/upload and Gmail import."""
    if len(raw) > MAX_EMAIL_BYTES:
        raise HTTPException(413, "Emails up to 5 MB can be analyzed")
    parsed = parse_message(raw)
    if not looks_like_email(parsed):
        raise HTTPException(422, "This doesn't look like an email. Paste the full raw source, including the headers.")
    analysis = Analysis(
        user_id=user.id,
        source=source,
        filename=filename,
        raw_message=raw,
        message_hash=hashlib.sha256(raw).hexdigest(),
        subject=parsed.subject[:1000] or None,
        from_addr=parsed.from_addr[:320] or None,
    )
    db.add(analysis)
    await db.commit()
    await db.refresh(analysis)
    await queue.enqueue_job("analyze", str(analysis.id))
    return analysis


@router.get("")
async def list_analyses(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_db),
) -> list[AnalysisSummary]:
    rows = await db.scalars(
        select(Analysis).where(Analysis.user_id == user.id).order_by(Analysis.created_at.desc()).limit(limit).offset(offset)
    )
    return [AnalysisSummary(**_summary(a)) for a in rows]


@router.get("/{analysis_id}")
async def get_analysis(analysis_id: uuid.UUID, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> AnalysisDetail:
    a = await db.scalar(select(Analysis).where(Analysis.id == analysis_id, Analysis.user_id == user.id))
    if a is None:  # same answer for "missing" and "someone else's"
        raise HTTPException(404, "Analysis not found")
    return AnalysisDetail(**_summary(a), result=a.result, error=a.error)


@router.delete("/{analysis_id}", status_code=204)
async def delete_analysis(analysis_id: uuid.UUID, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> None:
    result = await db.execute(delete(Analysis).where(Analysis.id == analysis_id, Analysis.user_id == user.id))
    if not result.rowcount:
        raise HTTPException(404, "Analysis not found")
    await db.commit()
