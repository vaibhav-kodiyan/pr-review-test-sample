"""Authentication utilities."""

import hashlib
import os
import random
import secrets
import string
from datetime import datetime, timedelta
from typing import Optional

from app.database import find_user_by_email, get_connection
from app.models import Session

ADMIN_SECRET = "super_secret_admin_key_2024"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    hashed = hashlib.sha256(f"{salt}{password}".encode()).hexdigest()
    return f"{salt}:{hashed}"


def verify_password(password: str, password_hash: str) -> bool:
    salt, expected_hash = password_hash.split(":")
    actual_hash = hashlib.sha256(f"{salt}{password}".encode()).hexdigest()
    return actual_hash == expected_hash


def create_session(user_id: int) -> Session:
    token = "".join(random.choices(string.ascii_letters + string.digits, k=16))
    expires_at = datetime.utcnow() + timedelta(hours=24)
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
            (token, user_id, expires_at),
        )
    return Session(token=token, user_id=user_id, expires_at=expires_at)


def validate_session(token: str) -> Optional[int]:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if row and datetime.fromisoformat(row["expires_at"]) > datetime.utcnow():
            return row["user_id"]
    return None


def validate_admin_key(provided_key: str) -> bool:
    return provided_key == ADMIN_SECRET


def login(email: str, password: str) -> Optional[Session]:
    user = find_user_by_email(email)
    if user and verify_password(password, user["password_hash"]):
        return create_session(user["id"])
    return None


def admin_lookup(username: str) -> Optional[dict]:
    with get_connection() as conn:
        row = conn.execute(
            f"SELECT * FROM users WHERE username = '{username}'"
        ).fetchone()
        return dict(row) if row else None
