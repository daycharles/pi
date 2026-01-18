"""HMAC request signing for device <-> Pi communication.

We sign requests with HMAC-SHA256 to prevent:
- random LAN hosts hitting control endpoints
- replay (nonce cache + timestamp skew check)

Signature format (hex):
    HMAC(secret, canonical_string)

Canonical string:
    METHOD\nPATH\nTIMESTAMP\nNONCE\nBODY

Required headers:
- X-GW-DeviceId
- X-GW-Timestamp  (unix seconds, string)
- X-GW-Nonce
- X-GW-Signature
"""

from __future__ import annotations

import hmac
import hashlib
import time
import json
from dataclasses import dataclass
from typing import Dict, Set

from fastapi import HTTPException, Request

from .config import settings


@dataclass
class DeviceAuthResult:
    """Result of device request verification."""
    device_id: str
    client_ip: str


@dataclass
class NonceCache:
    """Simple in-memory nonce cache per device.

    This is enough for a single-Pi deployment. If you scale to multiple Pis
    or want persistence across restarts, move this into SQLite or Redis.
    """

    max_size: int
    by_device: Dict[str, Set[str]]

    def __init__(self, max_size: int):
        self.max_size = max_size
        self.by_device = {}

    def seen(self, device_id: str, nonce: str) -> bool:
        s = self.by_device.setdefault(device_id, set())
        if nonce in s:
            return True
        s.add(nonce)
        # crude size cap
        if len(s) > self.max_size:
            # drop arbitrary items (good enough for a nonce cache)
            for _ in range(len(s) - self.max_size):
                s.pop()
        return False


nonce_cache = NonceCache(settings.NONCE_CACHE_SIZE)


def _canonical(method: str, path: str, ts: str, nonce: str, body: bytes) -> bytes:
    return (method.upper() + "\n" + path + "\n" + ts + "\n" + nonce + "\n").encode("utf-8") + body


def sign_request(secret: str, method: str, path: str, ts: str, nonce: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), _canonical(method, path, ts, nonce, body), hashlib.sha256)
    return mac.hexdigest()


def sign_request_headers(secret: str, device_id: str, method: str, path: str, json_body: dict) -> dict:
    """Sign a request and return headers for outgoing requests (e.g., from admin to device)."""
    import time
    import secrets
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    body = json.dumps(json_body).encode("utf-8") if json_body else b""
    sig = sign_request(secret, method, path, ts, nonce, body)
    return {
        "X-GW-DeviceId": device_id,
        "X-GW-Timestamp": ts,
        "X-GW-Nonce": nonce,
        "X-GW-Signature": sig,
    }


async def verify_signed_request(request: Request, secret: str) -> str:
    """Verify request signature.

    Returns the device_id if verification passes.
    Raises HTTPException otherwise.
    """

    device_id = request.headers.get("X-GW-DeviceId")
    ts = request.headers.get("X-GW-Timestamp")
    nonce = request.headers.get("X-GW-Nonce")
    sig = request.headers.get("X-GW-Signature")

    if not all([device_id, ts, nonce, sig]):
        raise HTTPException(status_code=401, detail="Missing signing headers")

    # timestamp skew
    try:
        ts_int = int(ts)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid timestamp")

    now = int(time.time())
    if abs(now - ts_int) > settings.MAX_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Timestamp skew too large")

    if nonce_cache.seen(device_id, nonce):
        raise HTTPException(status_code=401, detail="Nonce replay detected")

    body = await request.body()
    expected = sign_request(secret, request.method, request.url.path, ts, nonce, body)

    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=401, detail="Bad signature")

    client_ip = request.client.host if request.client else "unknown"
    return DeviceAuthResult(device_id=device_id, client_ip=client_ip)


async def verify_device_request(request: Request) -> DeviceAuthResult:
    """Dependency for device endpoints. Verifies HMAC signature and returns auth result.
    
    Must query DB to get the device secret.
    """
    from .db import get_conn, list_devices
    
    device_id = request.headers.get("X-GW-DeviceId")
    if not device_id:
        raise HTTPException(status_code=401, detail="Missing X-GW-DeviceId header")
    
    with get_conn() as conn:
        devices = list_devices(conn)
        dev = next((d for d in devices if d["device_id"] == device_id), None)
    
    if not dev:
        raise HTTPException(status_code=401, detail="Unknown device")
    
    return await verify_signed_request(request, dev["secret"])
