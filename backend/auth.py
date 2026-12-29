"""Single-admin login. Every request that changes data needs a signed, expiring token."""
import hashlib
import hmac
import os
import time
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select

import db  # also loads backend/.env for local runs

LIFETIME = 2 * 3600  # seconds
MAX_FAILURES = 10    # per 15 minutes, for everyone together
router = APIRouter()


def secrets_ready():
    """Fail closed: no login and no writes unless both secrets are set and long enough."""
    password = os.getenv("ADMIN_PASSWORD", "")
    key = os.getenv("AUTH_SECRET", "")
    if len(password) < 16 or len(key) < 32:
        raise HTTPException(503, "login is not configured")
    return password.encode(), key.encode()


def sign(expires):
    password, key = secrets_ready()
    # Including the password means changing it cancels old tokens.
    return hmac.new(key, f"{expires}.".encode() + password, hashlib.sha256).hexdigest()


def guard(request: Request):
    """Runs on every route. Reading is open; anything else needs a token."""
    if request.method in ("GET", "HEAD", "OPTIONS") or request.url.path == "/api/login":
        return
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    expires, _, signature = token.partition(".")
    valid = (expires.isdecimal() and int(expires) > time.time()
             and hmac.compare_digest(signature.encode(), sign(expires).encode()))
    if not valid:
        raise HTTPException(401, "login required")


class Login(BaseModel):
    password: str = Field(max_length=200)


@router.post("/api/login")
def login(body: Login):
    password, _ = secrets_ready()
    db.init_db()
    with db.SessionLocal() as session:
        failures = session.scalar(select(func.count()).select_from(db.AuditLog).where(
            db.AuditLog.event == "login_failed",
            db.AuditLog.ts >= db.utcnow() - timedelta(minutes=15)))
        if failures >= MAX_FAILURES:
            raise HTTPException(429, "too many failed logins; try again later")
        ok = hmac.compare_digest(body.password.encode(), password)
        db.audit(session, "login_ok" if ok else "login_failed", actor="admin")
        session.commit()
    if not ok:
        raise HTTPException(401, "wrong password")
    expires = int(time.time()) + LIFETIME
    return {"token": f"{expires}.{sign(expires)}", "expires_in": LIFETIME}