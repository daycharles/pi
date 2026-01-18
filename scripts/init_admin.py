#!/usr/bin/env python3
"""Initialize or rotate the GateWise admin password.

Usage:
  python pi/scripts/init_admin.py --password '...'

This stores a bcrypt hash in the SQLite DB.
"""

from __future__ import annotations

import argparse

from passlib.context import CryptContext

from app.config import settings
from app.db import get_conn, init_db, set_setting

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--password", required=True)
    args = parser.parse_args()

    init_db(settings.DB_PATH)

    with get_conn(settings.DB_PATH) as conn:
        h = pwd_context.hash(args.password)
        set_setting(conn, "admin_password_hash", h)

    print("OK: Admin password set.")


if __name__ == "__main__":
    main()
