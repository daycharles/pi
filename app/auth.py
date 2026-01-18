"""Admin auth for the GateWise web UI.

- Admin password is stored as a bcrypt hash in the database.
- The service refuses to start until the admin password is initialized.
  (See `pi/scripts/init_admin.py`.)

The web UI uses a JWT bearer token.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

import jwt
from passlib.context import CryptContext

from .config import settings

_pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plaintext: str) -> str:
    return _pwd_ctx.hash(plaintext)


def verify_password(plaintext: str, hashed: str) -> bool:
    return _pwd_ctx.verify(plaintext, hashed)


@dataclass(frozen=True)
class Token:
    token: str
    expires_at: str  # ISO8601 UTC


def issue_admin_jwt() -> Token:
    now = dt.datetime.now(dt.timezone.utc)
    exp = now + dt.timedelta(minutes=settings.JWT_EXPIRES_MIN)
    payload = {
        "iss": settings.JWT_ISSUER,
        "sub": "admin",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, settings.JWT_SECRET, algorithm="HS256")
    return Token(token=token, expires_at=exp.isoformat())


def verify_admin_jwt(token: str) -> bool:
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"], issuer=settings.JWT_ISSUER)
        return payload.get("sub") == "admin"
    except Exception:
        return False


def issue_token(subject: str) -> str:
    """Issue a JWT token for a subject (typically 'admin')."""
    token_obj = issue_admin_jwt()
    return token_obj.token


from fastapi import Depends, HTTPException, Header
from typing import Optional

async def require_admin_token(authorization: Optional[str] = Header(None)) -> str:
    """Dependency for endpoints that require a valid admin JWT.
    
    Returns the token if valid, raises HTTPException otherwise.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    
    token = authorization[7:]  # Remove "Bearer " prefix
    if not verify_admin_jwt(token):
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return token
