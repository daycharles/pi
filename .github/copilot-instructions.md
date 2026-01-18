# GateWise Pi: AI Agent Instructions

## Architecture Overview

**GateWise** is a self-hosted access control system for Raspberry Pi. It manages door entry via:

- **FastAPI backend** (`app/`) — REST API with SQLite persistence
- **Vanilla JS UI** (`static/`) — Admin dashboard served via FastAPI static mount
- **ESP32 devices** — Door controllers that fetch access bundles and report events via HMAC-signed requests

### Core Components

| Component      | Purpose                                                           | Key Files                              |
| -------------- | ----------------------------------------------------------------- | -------------------------------------- |
| **Web UI**     | Admin login, user/device management, settings                     | `static/{index.html,app.js,style.css}` |
| **Admin API**  | User/device/event CRUD, bundle versioning                         | `app/routes_admin.py`                  |
| **Device API** | ESP32 pairing, heartbeat, event reporting                         | `app/routes_device.py`                 |
| **Auth**       | Admin JWT tokens, bcrypt password hashing                         | `app/auth.py`                          |
| **Signing**    | HMAC-SHA256 device request verification, nonce replay protection  | `app/signing.py`                       |
| **Database**   | SQLite schema: users, devices, events, blackout windows, settings | `app/db.py`                            |

### Security Model

- **Admin access**: username=`admin` + password hash stored in DB. Service refuses startup until `init_admin.py` runs.
- **Device access**: Asymmetric HMAC signatures prevent unauthorized LAN requests.
  - Canonical string: `METHOD\nPATH\nTIMESTAMP\nNONCE\nBODY`
  - Headers required: `X-GW-DeviceId`, `X-GW-Timestamp`, `X-GW-Nonce`, `X-GW-Signature`
  - Nonce cache (in-memory, single-Pi only) blocks replay attacks.
  - Timestamp skew tolerance: configurable `MAX_SKEW_SECONDS` (default 60).

## Development Workflows

### Initial Setup

```bash
cd pi
python pi/scripts/init_admin.py --password "your-strong-password"
```

Creates admin password hash in SQLite. Service will not start without this.

### Run Development Server

```bash
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Hot-reload enabled. Access UI at `http://localhost:8000`.

### Run Production Server

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Environment Variables

All prefixed with `GATEWISE_`:

- `HOST`, `PORT` — Web binding (default: `0.0.0.0:8000`)
- `DB_PATH` — SQLite location (default: `./gatewise.db`)
- `JWT_SECRET` — Token signing key (stored in `data_jwt_secret.txt`)
- `JWT_ISSUER`, `JWT_EXPIRES_MIN` — Token config (default: `gatewise`, 720 min)
- `NONCE_CACHE_SIZE`, `MAX_SKEW_SECONDS` — Security params for device requests

## Key Patterns & Conventions

### Database Access

- Use `get_conn(db_path)` context manager for all DB transactions.
- All timestamps stored as ISO8601 strings in UTC.
- Schema auto-created on startup via `init_db()`.
- Uses WAL mode + PRAGMA `synchronous=NORMAL` for Raspberry Pi reliability.

### API Response Pattern

- Admin endpoints require JWT bearer token (`require_admin_token` dependency).
- Device endpoints require HMAC signature verification (`verify_signed_request`).
- Request/response models use Pydantic `BaseModel`.
- Detailed error responses via `HTTPException(status_code=X, detail="...")`

### Bundle Versioning

- Devices request access bundle (users + blackout windows + settings) via `/api/device/bundle`.
- Bundle version incremented when users/settings change → triggers device refresh.
- Devices report `cache_state` (fresh/stale/empty) to track sync status.

### User Access Control

- Users identified by RFID UID (hex string, 4-32 chars).
- Roles: `admin` (unused in events) or `user` (access control).
- Blackout windows block access by day-of-week and time range.

## Testing & Validation

### Signature Verification (for device requests)

Device signing example in `app/signing.py`:

```python
canonical = METHOD\nPATH\nTIMESTAMP\nNONCE\nBODY
signature = HMAC-SHA256(device_secret, canonical).hexdigest()
```

Headers must match request headers exactly. Nonce must be unique per device.

### Admin JWT

Issued by `/api/admin/login` (username=`admin`, password hash validated).
Token includes `iss`, `sub` (always `admin`), `iat`, `exp` claims.

## File Structure (Immutable Patterns)

- `app/__init__.py` — Package marker
- `app/main.py` — FastAPI app setup, router mounting, startup validation
- `app/config.py` — Settings dataclass (environment-aware)
- `app/db.py` — SQLite context manager, schema, CRUD operations
- `app/auth.py` — JWT + bcrypt password utilities
- `app/signing.py` — Device HMAC verification, nonce cache
- `app/routes_*.py` — Endpoint definitions (prefix with `/api/admin` or `/api/device`)
- `scripts/init_admin.py` — One-time password initialization
- `static/` — HTML/CSS/JS UI (served as static mount at `/`)
- `requirements.txt` — FastAPI, Uvicorn, Pydantic, PyJWT, passlib, requests

## Common Tasks

**Add new admin endpoint**: Update `routes_admin.py`, require `require_admin_token`, use `get_conn()` for DB access.

**Add device config**: Add row to `settings` table, retrieve in `/api/device/bundle`, devices consume via JSON.

**Debug signing failures**: Check `X-GW-Timestamp` (unix seconds, not ms), canonical string byte order, nonce uniqueness per device.

**Scale to multiple Pis**: Migrate `nonce_cache` (in `signing.py`) from in-memory `Dict` to Redis/shared DB.
