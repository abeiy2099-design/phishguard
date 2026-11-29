"""Sign-in: invite-only registration, cookie sessions, TOTP, recovery codes, admin invites."""
import hmac
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import ratelimit, security
from app.config import get_settings
from app.db import get_db
from app.models import Invite, RecoveryCode, Session, User

SESSION_COOKIE = "pg_session"
CSRF_COOKIE = "pg_csrf"
INVITE_DAYS = 7
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
BAD_LOGIN = "Invalid email or password"

router = APIRouter(prefix="/api/auth", tags=["auth"])
admin_router = APIRouter(prefix="/api/admin", tags=["admin"])


# ---------- schemas ----------

def normalize_email(v: str) -> str:
    v = v.strip().lower()
    if not EMAIL_RE.match(v):
        raise ValueError("Enter a valid email address")
    return v


class EmailPassword(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=security.PASSWORD_MAX)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return normalize_email(v)


class LoginIn(EmailPassword):
    totp_code: str | None = Field(default=None, max_length=16)
    recovery_code: str | None = Field(default=None, max_length=32)


class RegisterIn(EmailPassword):
    invite: str | None = Field(default=None, max_length=128)

    @field_validator("password")
    @classmethod
    def _strength(cls, v: str) -> str:
        if len(v) < security.PASSWORD_MIN:
            raise ValueError(f"Use at least {security.PASSWORD_MIN} characters")
        return v


class CodeIn(BaseModel):
    code: str = Field(max_length=16)


class PasswordIn(BaseModel):
    password: str = Field(max_length=security.PASSWORD_MAX)


class InviteIn(BaseModel):
    email: str = Field(max_length=320)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return normalize_email(v)


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    is_admin: bool
    totp_enabled: bool

    @classmethod
    def of(cls, u: User) -> "UserOut":
        return cls(id=u.id, email=u.email, is_admin=u.is_admin, totp_enabled=u.totp_secret is not None)


# ---------- helpers ----------

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _redis(request: Request):
    return request.app.state.queue


def set_csrf_cookie(response: Response) -> None:
    response.set_cookie(
        CSRF_COOKIE, security.new_token(), samesite="lax", secure=get_settings().cookie_secure, path="/"
    )


async def _start_session(db: AsyncSession, response: Response, user: User) -> None:
    settings = get_settings()
    await db.execute(delete(Session).where(Session.user_id == user.id, Session.expires_at <= _now()))
    token = security.new_token()
    db.add(Session(id=security.token_hash(token), user_id=user.id, expires_at=_now() + timedelta(hours=settings.session_hours)))
    await db.commit()
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    set_csrf_cookie(response)  # rotate on privilege change


async def current_user(request: Request, db: AsyncSession = Depends(get_db)) -> User:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        user = await db.scalar(
            select(User)
            .join(Session, Session.user_id == User.id)
            .where(Session.id == security.token_hash(token), Session.expires_at > _now())
        )
        if user:
            return user
    raise HTTPException(401, "Not signed in")


async def require_admin(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(403, "Admins only")
    return user


async def _use_recovery_code(db: AsyncSession, user: User, code: str) -> bool:
    wanted = security.token_hash(security.normalize_recovery_code(code))
    rows = await db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None)))
    for row in rows:
        if hmac.compare_digest(row.code_hash, wanted):
            row.used_at = _now()
            return True
    return False


# ---------- routes ----------

@router.get("/csrf", status_code=204)
async def csrf(request: Request, response: Response) -> None:
    if not request.cookies.get(CSRF_COOKIE):
        set_csrf_cookie(response)


@router.get("/setup")
async def setup_status(db: AsyncSession = Depends(get_db)) -> dict:
    """Whether the first (admin) account still needs to be created."""
    return {"needs_setup": not await db.scalar(select(func.count()).select_from(User))}


@router.post("/register", status_code=201)
async def register(body: RegisterIn, request: Request, response: Response, db: AsyncSession = Depends(get_db)) -> UserOut:
    await ratelimit.hit(_redis(request), f"rl:register:{ratelimit.client_ip(request)}", ratelimit.REGISTER_IP_LIMIT, ratelimit.REGISTER_IP_WINDOW)
    # serialize registrations so two "first users" can't both become admin
    await db.execute(text("SELECT pg_advisory_xact_lock(4207001)"))
    first = not await db.scalar(select(func.count()).select_from(User))

    if not first:
        invite = body.invite and await db.scalar(
            select(Invite)
            .where(Invite.token_hash == security.token_hash(body.invite), Invite.used_at.is_(None), Invite.expires_at > _now())
            .with_for_update()
        )
        if not invite or invite.email != body.email:
            raise HTTPException(403, "This invite link is invalid, used or expired")
        invite.used_at = _now()

    if await db.scalar(select(User.id).where(User.email == body.email)):
        raise HTTPException(409, "An account with this email already exists")

    user = User(email=body.email, password_hash=security.hash_password(body.password), is_admin=first)
    db.add(user)
    await db.flush()
    await _start_session(db, response, user)
    return UserOut.of(user)


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response, db: AsyncSession = Depends(get_db)) -> UserOut:
    redis = _redis(request)
    await ratelimit.hit(redis, f"rl:login:{ratelimit.client_ip(request)}", ratelimit.LOGIN_IP_LIMIT, ratelimit.LOGIN_IP_WINDOW)
    await ratelimit.ensure_not_locked(redis, body.email)

    user = await db.scalar(select(User).where(User.email == body.email))
    if not security.verify_password(user.password_hash if user else None, body.password):
        await ratelimit.record_failure(redis, body.email)
        raise HTTPException(401, BAD_LOGIN)

    if user.totp_secret:
        if not body.totp_code and not body.recovery_code:
            raise HTTPException(401, "totp_required")
        ok = False
        if body.totp_code:
            counter = security.verify_totp(security.decrypt(user.totp_secret), body.totp_code, user.totp_last_counter)
            if counter is not None:
                user.totp_last_counter = counter
                ok = True
        elif body.recovery_code:
            ok = await _use_recovery_code(db, user, body.recovery_code)
        if not ok:
            await ratelimit.record_failure(redis, body.email)
            raise HTTPException(401, "That code didn't work. Check it and try again.")

    await ratelimit.clear_failures(redis, body.email)
    if security.needs_rehash(user.password_hash):
        user.password_hash = security.hash_password(body.password)
    await _start_session(db, response, user)
    return UserOut.of(user)


@router.post("/logout", status_code=204)
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_db)) -> None:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        await db.execute(delete(Session).where(Session.id == security.token_hash(token)))
        await db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    set_csrf_cookie(response)


@router.get("/me")
async def me(user: User = Depends(current_user)) -> UserOut:
    return UserOut.of(user)


@router.post("/totp/setup")
async def totp_setup(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> dict:
    if user.totp_secret:
        raise HTTPException(409, "Two-factor sign-in is already on")
    secret = security.new_totp_secret()
    user.totp_pending = security.encrypt(secret)
    await db.commit()
    uri = security.totp_uri(secret, user.email)
    return {"secret": secret, "otpauth_uri": uri, "qr": security.qr_data_uri(uri)}


@router.post("/totp/enable")
async def totp_enable(body: CodeIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> dict:
    await ratelimit.hit(_redis(request), f"rl:totp:{user.id}", ratelimit.TOTP_USER_LIMIT, ratelimit.TOTP_USER_WINDOW)
    if user.totp_secret:
        raise HTTPException(409, "Two-factor sign-in is already on")
    if not user.totp_pending:
        raise HTTPException(400, "Start setup first")
    secret = security.decrypt(user.totp_pending)
    counter = security.verify_totp(secret, body.code, 0)
    if counter is None:
        raise HTTPException(400, "That code didn't work. Check the time on your phone and try again.")

    codes = security.new_recovery_codes()
    user.totp_secret, user.totp_pending, user.totp_last_counter = user.totp_pending, None, counter
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    db.add_all(RecoveryCode(user_id=user.id, code_hash=security.token_hash(c)) for c in codes)
    await db.commit()
    return {"recovery_codes": codes}


@router.post("/totp/disable", status_code=204)
async def totp_disable(body: PasswordIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)) -> None:
    await ratelimit.hit(_redis(request), f"rl:totp:{user.id}", ratelimit.TOTP_USER_LIMIT, ratelimit.TOTP_USER_WINDOW)
    if not security.verify_password(user.password_hash, body.password):
        raise HTTPException(400, "Wrong password")
    await db.execute(
        update(User).where(User.id == user.id).values(totp_secret=None, totp_pending=None, totp_last_counter=0)
    )
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    await db.commit()


@admin_router.post("/invites", status_code=201)
async def create_invite(body: InviteIn, admin: User = Depends(require_admin), db: AsyncSession = Depends(get_db)) -> dict:
    if await db.scalar(select(User.id).where(User.email == body.email)):
        raise HTTPException(409, "That person already has an account")
    token = secrets.token_urlsafe(32)
    invite = Invite(token_hash=security.token_hash(token), email=body.email, created_by=admin.id, expires_at=_now() + timedelta(days=INVITE_DAYS))
    db.add(invite)
    await db.commit()
    # the token is shown once; only its hash is stored
    return {"email": invite.email, "path": f"/register?invite={token}", "expires_at": invite.expires_at}
