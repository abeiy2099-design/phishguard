"""Your data: download everything we hold about you, or delete your account and all of it."""
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import undefer

from app import gmail, ratelimit, security
from app.auth import SESSION_COOKIE, current_user, set_csrf_cookie
from app.config import get_settings
from app.db import SessionLocal, get_db
from app.models import Analysis, GmailAccount, Invite, Session, User

router = APIRouter(prefix="/api/account", tags=["account"])


class DeleteIn(BaseModel):
    password: str = Field(max_length=security.PASSWORD_MAX)
    confirm: str = Field(max_length=16)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


@router.get("/export")
async def export(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> Response:
    analyses = await db.scalars(
        select(Analysis).options(undefer(Analysis.raw_message)).where(Analysis.user_id == user.id).order_by(Analysis.created_at)
    )
    invites = await db.scalars(select(Invite).where(Invite.created_by == user.id).order_by(Invite.created_at))
    gmail_account = await db.get(GmailAccount, user.id)
    data = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "account": {
            "email": user.email,
            "role": "admin" if user.is_admin else "analyst",
            "two_factor_enabled": user.totp_secret is not None,
            "created_at": _iso(user.created_at),
        },
        "gmail_connection": {"google_email": gmail_account.google_email, "connected_at": _iso(gmail_account.created_at)} if gmail_account else None,
        "invites_sent": [{"email": i.email, "created_at": _iso(i.created_at), "used_at": _iso(i.used_at)} for i in invites],
        "analyses": [
            {
                "id": str(a.id),
                "created_at": _iso(a.created_at),
                "status": a.status,
                "source": a.source,
                "filename": a.filename,
                "subject": a.subject,
                "from": a.from_addr,
                "verdict": a.verdict,
                "rule_score": a.score,
                "result": a.result,
                "raw_message": a.raw_message.decode("utf-8", errors="replace"),
            }
            for a in analyses
        ],
        "not_included": "Password hash, two-factor secret, recovery codes and the Gmail token are secrets and are never exported.",
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return Response(
        json.dumps(data, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="phishguard-export-{stamp}.json"'},
    )


@router.post("/delete", status_code=204)
async def delete_account(body: DeleteIn, request: Request, response: Response, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> None:
    await ratelimit.hit(request.app.state.queue, f"rl:delete:{user.id}", 5, 900)
    if body.confirm != "DELETE":
        raise HTTPException(400, 'Type DELETE to confirm')
    if not security.verify_password(user.password_hash, body.password):
        raise HTTPException(400, "Wrong password")
    if user.is_admin and await db.scalar(select(func.count()).select_from(User).where(User.id != user.id)):
        raise HTTPException(409, "You're the admin and other people still have accounts. Ask them to delete theirs first, or keep this account.")

    account = await db.get(GmailAccount, user.id)
    if account:
        await gmail.revoke(account)
    await db.delete(user)  # cascades to analyses, sessions, recovery codes, invites, Gmail connection
    await db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    set_csrf_cookie(response)


async def purge_expired(ctx: dict | None = None) -> dict:
    """Nightly retention: analyses past RETENTION_DAYS, expired sessions, invites expired more than 30 days ago."""
    now = datetime.now(timezone.utc)
    async with SessionLocal() as db:
        analyses = await db.execute(delete(Analysis).where(Analysis.created_at < now - timedelta(days=get_settings().retention_days)))
        sessions = await db.execute(delete(Session).where(Session.expires_at < now))
        invites = await db.execute(delete(Invite).where(Invite.expires_at < now - timedelta(days=30)))
        await db.commit()
    return {"analyses": analyses.rowcount, "sessions": sessions.rowcount, "invites": invites.rowcount}
