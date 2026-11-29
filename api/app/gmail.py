"""Read-only Gmail import over OAuth 2.0 (authorization code + PKCE).

Only the gmail.readonly scope is requested. The refresh token is stored Fernet-encrypted; access tokens are fetched
per action and never stored. Messages are read only when the user picks one to analyze.
"""
import base64
import hashlib
import logging
import re
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import ratelimit, security
from app.analyses import AnalysisSummary, _summary, create_analysis
from app.auth import current_user
from app.config import Settings, get_settings
from app.db import get_db
from app.models import GmailAccount, User

log = logging.getLogger("phishguard.gmail")

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
API = "https://gmail.googleapis.com/gmail/v1/users/me"
SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
STATE_TTL = 600
LIST_MAX = 20
MESSAGE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# tests swap this for an httpx.MockTransport
transport: httpx.AsyncBaseTransport | None = None

router = APIRouter(prefix="/api/gmail", tags=["gmail"])


class GmailError(Exception):
    pass


class ImportIn(BaseModel):
    message_id: str = Field(max_length=64)


def configured(settings: Settings) -> bool:
    return bool(settings.google_client_id and settings.google_client_secret)


def _require_configured() -> Settings:
    settings = get_settings()
    if not configured(settings):
        raise HTTPException(404, "Gmail import isn't set up on this server")
    return settings


def redirect_uri(settings: Settings) -> str:
    return f"{settings.public_base_url.rstrip('/')}/api/gmail/callback"


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=15, transport=transport)


async def _access_token(settings: Settings, account: GmailAccount) -> str:
    async with _client() as c:
        r = await c.post(TOKEN_URL, data={
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "refresh_token": security.decrypt(account.refresh_token),
            "grant_type": "refresh_token",
        })
    if r.status_code != 200:
        raise GmailError(r.json().get("error", "token_error") if r.headers.get("content-type", "").startswith("application/json") else "token_error")
    return r.json()["access_token"]


async def revoke(account: GmailAccount) -> None:
    """Best effort: the row is deleted either way."""
    try:
        async with _client() as c:
            await c.post(REVOKE_URL, data={"token": security.decrypt(account.refresh_token)})
    except httpx.HTTPError:
        log.info("gmail revoke failed; token deleted locally anyway")


async def _account(db: AsyncSession, user: User) -> GmailAccount:
    account = await db.get(GmailAccount, user.id)
    if account is None:
        raise HTTPException(409, "Connect Gmail first")
    return account


async def _token_or_reconnect(db: AsyncSession, settings: Settings, account: GmailAccount) -> str:
    try:
        return await _access_token(settings, account)
    except GmailError as exc:
        if str(exc) == "invalid_grant":  # access revoked in the Google account
            await db.delete(account)
            await db.commit()
            raise HTTPException(409, "Gmail access was removed. Connect Gmail again.") from exc
        raise HTTPException(502, "Couldn't reach Gmail. Try again in a moment.") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, "Couldn't reach Gmail. Try again in a moment.") from exc


# ---------- routes ----------

@router.get("/status")
async def status(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> dict:
    account = await db.get(GmailAccount, user.id)
    return {"configured": configured(get_settings()), "connected": account is not None, "email": account.google_email if account else None}


@router.post("/connect")
async def connect(request: Request, user: User = Depends(current_user)) -> dict:
    settings = _require_configured()
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    await request.app.state.queue.set(f"gmail:state:{state}", f"{user.id}:{verifier}", ex=STATE_TTL)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode({
        "client_id": settings.google_client_id,
        "redirect_uri": redirect_uri(settings),
        "response_type": "code",
        "scope": SCOPE,
        "access_type": "offline",
        "prompt": "consent",  # always return a refresh token
        "include_granted_scopes": "false",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return {"url": f"{AUTH_URL}?{query}"}


@router.get("/callback")
async def callback(
    request: Request,
    state: str = Query(max_length=128),
    code: str | None = Query(default=None, max_length=2048),
    error: str | None = Query(default=None, max_length=128),
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    settings = _require_configured()
    stored = await request.app.state.queue.getdel(f"gmail:state:{state}")
    owner, _, verifier = (stored.decode() if stored else "").partition(":")
    # state must exist, be unused, and belong to the signed-in user (stops login CSRF and code injection)
    if not stored or owner != str(user.id):
        return RedirectResponse("/settings?gmail=expired", status_code=303)
    if error or not code:
        return RedirectResponse("/settings?gmail=cancelled", status_code=303)

    try:
        async with _client() as c:
            r = await c.post(TOKEN_URL, data={
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "code": code,
                "code_verifier": verifier,
                "grant_type": "authorization_code",
                "redirect_uri": redirect_uri(settings),
            })
            tokens = r.json() if r.status_code == 200 else {}
            if not tokens.get("refresh_token") or SCOPE not in tokens.get("scope", "").split():
                return RedirectResponse("/settings?gmail=error", status_code=303)
            profile = await c.get(f"{API}/profile", headers={"Authorization": f"Bearer {tokens['access_token']}"})
            google_email = profile.json().get("emailAddress", "") if profile.status_code == 200 else ""
    except (httpx.HTTPError, ValueError):
        return RedirectResponse("/settings?gmail=error", status_code=303)

    await db.execute(delete(GmailAccount).where(GmailAccount.user_id == user.id))
    db.add(GmailAccount(user_id=user.id, google_email=google_email[:320], refresh_token=security.encrypt(tokens["refresh_token"])))
    await db.commit()
    return RedirectResponse("/settings?gmail=connected", status_code=303)


@router.get("/messages")
async def list_messages(
    q: str = Query(default="in:inbox", max_length=200),
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    settings = _require_configured()
    account = await _account(db, user)
    token = await _token_or_reconnect(db, settings, account)
    headers = {"Authorization": f"Bearer {token}"}
    try:
        async with _client() as c:
            r = await c.get(f"{API}/messages", params={"q": q, "maxResults": LIST_MAX}, headers=headers)
            r.raise_for_status()
            out = []
            for item in r.json().get("messages", [])[:LIST_MAX]:
                m = await c.get(
                    f"{API}/messages/{item['id']}",
                    params=[("format", "metadata"), ("metadataHeaders", "From"), ("metadataHeaders", "Subject"), ("metadataHeaders", "Date")],
                    headers=headers,
                )
                if m.status_code != 200:
                    continue
                body = m.json()
                h = {x["name"].lower(): x["value"] for x in body.get("payload", {}).get("headers", [])}
                out.append({"id": body["id"], "from": h.get("from", ""), "subject": h.get("subject", ""), "date": h.get("date", ""), "snippet": body.get("snippet", "")})
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise HTTPException(502, "Couldn't read your Gmail messages. Try again in a moment.") from exc
    return out


@router.post("/import", status_code=202)
async def import_message(body: ImportIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> AnalysisSummary:
    settings = _require_configured()
    if not MESSAGE_ID.match(body.message_id):
        raise HTTPException(422, "Invalid message id")
    await ratelimit.hit(request.app.state.queue, f"rl:submit:{user.id}", 30, 600)
    account = await _account(db, user)
    token = await _token_or_reconnect(db, settings, account)
    try:
        async with _client() as c:
            r = await c.get(f"{API}/messages/{body.message_id}", params={"format": "raw"}, headers={"Authorization": f"Bearer {token}"})
        if r.status_code == 404:
            raise HTTPException(404, "That message is no longer in your Gmail")
        r.raise_for_status()
        raw = base64.urlsafe_b64decode(r.json()["raw"] + "==")
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise HTTPException(502, "Couldn't fetch that message from Gmail.") from exc
    analysis = await create_analysis(db, request.app.state.queue, user, raw, "gmail", None)
    return AnalysisSummary(**_summary(analysis))


@router.post("/disconnect", status_code=204)
async def disconnect(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> None:
    account = await db.scalar(select(GmailAccount).where(GmailAccount.user_id == user.id))
    if account:
        await revoke(account)
        await db.delete(account)
        await db.commit()
