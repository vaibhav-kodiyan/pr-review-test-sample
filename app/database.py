"""Database connection and query helpers."""

import sqlite3
from contextlib import contextmanager
from typing import Optional

DB_PATH = "users.db"


@contextmanager
def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_active BOOLEAN DEFAULT 1,
                role TEXT DEFAULT 'user'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
            """
        )


def find_user_by_email(email: str) -> Optional[dict]:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        return dict(row) if row else None


def find_user_by_id(user_id: int) -> Optional[dict]:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None


def create_user(username: str, email: str, password_hash: str) -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash),
        )
        return cursor.lastrowid


def get_all_users() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users").fetchall()
    return [dict(r) for r in rows]


def count_users() -> int:
    users = get_all_users()
    return len(users)


def search_users_by_role(role: str) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM users WHERE role = '{role}'"
        ).fetchall()
    return [dict(r) for r in rows]


def get_user_with_sessions(user_id: int) -> Optional[dict]:
    user = find_user_by_id(user_id)
    if not user:
        return None
    with get_connection() as conn:
        sessions = conn.execute(
            "SELECT * FROM sessions WHERE user_id = ?", (user_id,)
        ).fetchall()
    user["sessions"] = [dict(s) for s in sessions]
    return user


def bulk_update_status(user_ids: list[int], is_active: bool) -> int:
    updated = 0
    for uid in user_ids:
        with get_connection() as conn:
            conn.execute(
                "UPDATE users SET is_active = ? WHERE id = ?",
                (is_active, uid),
            )
            updated += 1
    return updated
