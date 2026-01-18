"""Admin-facing API.

These endpoints are used by the web UI.
They require a JWT bearer token, except /login.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

import requests
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .auth import require_admin_token, issue_token, verify_password
from .config import settings
from .db import (
    bump_bundle_version,
    get_conn,
    get_setting,
    init_db,
    list_blackout_windows,
    list_devices,
    list_events,
    list_users,
    upsert_blackout_windows,
    upsert_device,
    upsert_setting,
    upsert_user,
    delete_user,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])


class LoginReq(BaseModel):
    username: str
    password: str


class LoginResp(BaseModel):
    token: str


@router.post("/login", response_model=LoginResp)
def login(body: LoginReq):
    if body.username != "admin":
        raise HTTPException(status_code=401, detail="invalid credentials")
    with get_conn() as conn:
        stored_hash = get_setting(conn, "admin_password_hash", "")
    if not stored_hash:
        raise HTTPException(
            status_code=503,
            detail="Admin password not initialized. Run init_admin.py",
        )
    if not verify_password(body.password, stored_hash):
        raise HTTPException(status_code=401, detail="invalid credentials")
    return LoginResp(token=issue_token("admin"))


@router.get("/status")
def status(_: str = Depends(require_admin_token)):
    with get_conn() as conn:
        return {
            "ok": True,
            "bundle_version": int(get_setting(conn, "bundle_version", 1)),
        }


# -------- Users --------

class UserIn(BaseModel):
    uid: str = Field(..., min_length=4, max_length=32, description="RFID UID hex")
    name: str = Field(..., min_length=1, max_length=64)
    role: str = Field(..., pattern="^(admin|user)$")
    enabled: bool = True


@router.get("/users")
def users(_: str = Depends(require_admin_token)):
    with get_conn() as conn:
        return list_users(conn)


@router.post("/users")
def create_user(body: UserIn, _: str = Depends(require_admin_token)):
    with get_conn() as conn:
        upsert_user(conn, body.uid.upper(), body.name, body.role, int(body.enabled))
        bump_bundle_version(conn)
    return {"ok": True}


@router.delete("/users/{uid}")
def remove_user(uid: str, _: str = Depends(require_admin_token)):
    with get_conn() as conn:
        delete_user(conn, uid.upper())
        bump_bundle_version(conn)
    return {"ok": True}


# -------- Settings + blackout --------

class SettingsIn(BaseModel):
    max_cache_age_days: int = Field(30, ge=1, le=365)
    stale_mode: str = Field("warn_only", pattern="^(warn_only|admins_only)$")
    default_unlock_ms: int = Field(5000, ge=500, le=60000)


class Window(BaseModel):
    start: str = Field(..., pattern=r"^\d\d:\d\d$")
    end: str = Field(..., pattern=r"^\d\d:\d\d$")


class BlackoutIn(BaseModel):
    timezone: str = "America/New_York"
    windows: Dict[str, List[Window]]


@router.get("/settings")
def get_settings(_: str = Depends(require_admin_token)):
    with get_conn() as conn:
        s = {
            "max_cache_age_days": int(get_setting(conn, "max_cache_age_days", 30)),
            "stale_mode": get_setting(conn, "stale_mode", "warn_only"),
            "default_unlock_ms": int(get_setting(conn, "default_unlock_ms", 5000)),
        }
        b = {
            "timezone": get_setting(conn, "timezone", "America/New_York"),
            "windows": list_blackout_windows(conn),
        }
    return {"settings": s, "blackout": b}


@router.post("/settings")
def set_settings(body: Dict[str, Any], _: str = Depends(require_admin_token)):
    # Accept both settings and blackout in one call.
    settings_obj = body.get("settings") or {}
    blackout_obj = body.get("blackout") or {}

    with get_conn() as conn:
        if settings_obj:
            si = SettingsIn(**settings_obj)
            upsert_setting(conn, "max_cache_age_days", si.max_cache_age_days)
            upsert_setting(conn, "stale_mode", si.stale_mode)
            upsert_setting(conn, "default_unlock_ms", si.default_unlock_ms)

        if blackout_obj:
            bi = BlackoutIn(**blackout_obj)
            upsert_setting(conn, "timezone", bi.timezone)
            upsert_blackout_windows(conn, bi.windows)

        bump_bundle_version(conn)

    return {"ok": True}


# -------- Devices --------

class DeviceClaimIn(BaseModel):
    device_ip: str
    name: str = "Door"


@router.get("/devices")
def devices(_: str = Depends(require_admin_token)):
    with get_conn() as conn:
        return list_devices(conn)


@router.post("/devices/claim")
def claim_device(body: DeviceClaimIn, request: Request, _: str = Depends(require_admin_token)):
    """Claim/pair a device.

    Requires the ESP32 to be in pairing mode.

    Flow:
    - GET  http://<device_ip>/pair/info
    - POST http://<device_ip>/pair/claim  (Pi provides secret + base_url)
    - Persist device in DB
    """
    base_url = settings.PUBLIC_BASE_URL
    if not base_url:
        # infer from incoming request
        base_url = str(request.base_url).rstrip("/")

    try:
        info = requests.get(f"http://{body.device_ip}/pair/info", timeout=5).json()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"pair/info failed: {e}")

    device_id = info.get("device_id")
    pairing_token = info.get("pairing_token")
    if not device_id or not pairing_token:
        raise HTTPException(status_code=400, detail="device did not provide pairing info")

    import secrets

    device_secret = secrets.token_hex(32)

    payload = {
        "pairing_token": pairing_token,
        "device_name": body.name,
        "pi_base_url": base_url,
        "device_secret": device_secret,
    }

    try:
        r = requests.post(f"http://{body.device_ip}/pair/claim", json=payload, timeout=8)
        if r.status_code != 200:
            raise RuntimeError(r.text)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"pair/claim failed: {e}")

    with get_conn() as conn:
        upsert_device(conn, device_id=device_id, name=body.name, ip=body.device_ip, secret=device_secret)
        bump_bundle_version(conn)

    return {"ok": True, "device_id": device_id}


class UnlockIn(BaseModel):
    device_id: str
    duration_ms: Optional[int] = None


@router.post("/devices/unlock")
def unlock(body: UnlockIn, _: str = Depends(require_admin_token)):
    """Remote unlock from the web UI.

    IMPORTANT: During blackout, only admins should unlock. The UI is admin-only,
    so this endpoint is permitted. The ESP32 also enforces blackout locally for
    RFID; remote unlock can be configured later if you want it restricted.
    """
    from .signing import sign_request_headers

    with get_conn() as conn:
        dev = next((d for d in list_devices(conn) if d["device_id"] == body.device_id), None)
        if not dev:
            raise HTTPException(status_code=404, detail="unknown device")
        secret = dev["secret"]
        ip = dev["ip"]
        default_unlock_ms = int(get_setting(conn, "default_unlock_ms", 5000))

    duration = body.duration_ms or default_unlock_ms
    path = "/cmd/unlock"
    payload = {"duration_ms": int(duration)}
    headers = sign_request_headers(secret=secret, device_id=body.device_id, method="POST", path=path, json_body=payload)

    try:
        r = requests.post(f"http://{ip}{path}", headers=headers, json=payload, timeout=6)
        return {"status": r.status_code, "body": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text}
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.get("/events")
def events(limit: int = 200, _: str = Depends(require_admin_token)):
    with get_conn() as conn:
        return list_events(conn, limit=limit)
