"""GateWise Pi service.

Run (dev):
  cd pi
  python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

Run (prod):
  cd pi
  uvicorn app.main:app --host 0.0.0.0 --port 8000

First-time setup:
  python pi/scripts/init_admin.py --password "your-strong-password"
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from .config import settings
from .db import get_conn, get_setting, init_db
from .routes_admin import router as admin_router
from .routes_device import router as device_router


app = FastAPI(title="GateWise", version="2.0")


@app.on_event("startup")
def _startup() -> None:
    init_db(settings.DB_PATH)
    # Secure-by-default: do not start until the admin password is set.
    with get_conn(settings.DB_PATH) as conn:
        if not get_setting(conn, "admin_password_hash", ""):
            raise RuntimeError(
                "Admin password not initialized. Run: python pi/scripts/init_admin.py --password \"...\""
            )


# API routers
app.include_router(admin_router)
app.include_router(device_router)

# Static web UI
app.mount("/", StaticFiles(directory="static", html=True), name="static")
