"""Device-facing API.

ESP32 door modules call these endpoints.
All device endpoints require HMAC signatures.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from .db import bump_bundle_version, get_conn, get_setting, list_blackout, list_users
from .signing import DeviceAuthResult, verify_device_request

router = APIRouter(prefix="/api/device", tags=["device"])


class HeartbeatIn(BaseModel):
    cache_state: str = Field(..., pattern="^(fresh|stale|empty)$")
    bundle_version: int = 0
    rssi: Optional[int] = None
    ip: Optional[str] = None


class EventIn(BaseModel):
    ts: str
    uid: Optional[str] = None
    result: str = Field(..., pattern="^(granted|denied|door_unlock|door_lock|boot|error)$")
    reason: Optional[str] = None
    cache_state: Optional[str] = None
    blackout_active: Optional[bool] = None


@router.get("/bundle")
async def get_bundle(request: Request):
    auth: DeviceAuthResult = verify_device_request(request)
    with get_conn() as conn:
        # Basic settings / policy
        max_cache_age_days = int(get_setting(conn, "max_cache_age_days", 30))
        stale_mode = get_setting(conn, "stale_mode", "warn_only")
        default_unlock_ms = int(get_setting(conn, "default_unlock_ms", 5000))
        tz = get_setting(conn, "timezone", "America/New_York")
        bundle_version = int(get_setting(conn, "bundle_version", 1))

        users = list_users(conn)
        blackout = list_blackout(conn)

    return {
        "bundle_version": bundle_version,
        "generated_at": dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "settings": {
            "max_cache_age_days": max_cache_age_days,
            "stale_mode": stale_mode,
            "default_unlock_ms": default_unlock_ms,
        },
        "blackout": {
            "timezone": tz,
            "windows": blackout,
        },
        "users": users,
    }


@router.post("/heartbeat")
async def heartbeat(request: Request, body: HeartbeatIn):
    auth: DeviceAuthResult = verify_device_request(request)
    with get_conn() as conn:
        conn.execute(
            "UPDATE devices SET last_seen=?, last_ip=? WHERE device_id=?",
            (dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z", body.ip or auth.client_ip, auth.device_id),
        )
        conn.commit()
    return {"ok": True}


@router.post("/events")
async def post_events(request: Request, events: List[EventIn]):
    auth: DeviceAuthResult = verify_device_request(request)
    with get_conn() as conn:
        for e in events:
            conn.execute(
                "INSERT INTO events(ts, device_id, uid, result, reason, cache_state, blackout_active) VALUES (?,?,?,?,?,?,?)",
                (e.ts, auth.device_id, e.uid, e.result, e.reason, e.cache_state, 1 if e.blackout_active else 0 if e.blackout_active is not None else None),
            )
        conn.commit()
    return {"ok": True, "count": len(events)}
