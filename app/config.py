"""GateWise Pi service configuration.

Override with environment variables.

Security
--------
- The service refuses to start until an admin password hash is initialized.
  Run:
    python pi/scripts/init_admin.py --password "your-strong-password"
- JWT signing key is stored in `pi/data_jwt_secret.txt` by default.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    # Web binding
    HOST: str = os.getenv("GATEWISE_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("GATEWISE_PORT", "8000"))

    # Database path
    DB_PATH: str = os.getenv("GATEWISE_DB_PATH", "./gatewise.db")

    # JWT
    JWT_SECRET: str = os.getenv("GATEWISE_JWT_SECRET", "T_FPIe9exRqUa9pwUJ7jqDPnfZMLjth2bAqAu3ZUPjcTcUvCY4TGQl37Opq-N3Dy")
    JWT_ISSUER: str = os.getenv("GATEWISE_JWT_ISSUER", "gatewise")
    JWT_EXPIRES_MIN: int = int(os.getenv("GATEWISE_JWT_EXPIRES_MIN", "720"))  # 12h

    # Nonce replay window for HMAC signed device requests
    NONCE_CACHE_SIZE: int = int(os.getenv("GATEWISE_NONCE_CACHE_SIZE", "4096"))
    MAX_SKEW_SECONDS: int = int(os.getenv("GATEWISE_MAX_SKEW_SECONDS", "60"))

    # Public base URL to hand to devices during pairing (optional).
    # Example: http://gatewise.local:8000
    PUBLIC_BASE_URL: str = os.getenv("GATEWISE_PUBLIC_BASE_URL", "")


settings = Settings()
