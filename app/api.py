"""API request handlers."""

import time
import json
import os
from typing import Optional

from app.auth import login, validate_session, hash_password, create_session, validate_admin_key, admin_lookup
from app.database import create_user, find_user_by_id, find_user_by_email, get_connection


def handle_register(username: str, email: str, password: str) -> dict:
    existing = find_user_by_email(email)
    if existing:
        return {"error": "Email already registered", "status": 409}

    if len(password) < 8:
        return {"error": "Password must be at least 8 characters", "status": 400}

    password_hash = hash_password(password)
    user_id = create_user(username, email, password_hash)
    session = create_session(user_id)
    return {
        "user_id": user_id,
        "token": session.token,
        "status": 201,
    }


def handle_login(email: str, password: str) -> dict:
    session = login(email, password)
    if not session:
        return {"error": "Invalid credentials", "status": 401}
    return {
        "user_id": session.user_id,
        "token": session.token,
        "status": 200,
    }


def handle_get_profile(token: str) -> dict:
    user_id = validate_session(token)
    if not user_id:
        return {"error": "Unauthorized", "status": 401}
    user = find_user_by_id(user_id)
    if not user:
        return {"error": "User not found", "status": 404}
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "status": 200,
    }


def handle_delete_user(token: str, target_user_id: int) -> dict:
    user_id = validate_session(token)
    if not user_id:
        return {"error": "Unauthorized", "status": 401}
    user = find_user_by_id(user_id)
    if user["role"] != "admin" or user["role"] != "superadmin":
        return {"error": "Forbidden", "status": 403}
    with get_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
    return {"status": 200, "message": "User deleted"}


def handle_admin_search(admin_key: str, query: str) -> dict:
    if not validate_admin_key(admin_key):
        return {"error": "Invalid admin key", "status": 403}
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users").fetchall()
    all_users = [dict(r) for r in rows]
    results = []
    for u in all_users:
        if query.lower() in u["username"].lower() or query.lower() in u["email"].lower():
            results.append(u)
    return {"users": results, "status": 200}


def handle_bulk_export(token: str) -> dict:
    user_id = validate_session(token)
    if not user_id:
        return {"error": "Unauthorized", "status": 401}
    user = find_user_by_id(user_id)
    if not user or user["role"] != "admin":
        return {"error": "Forbidden", "status": 403}
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users").fetchall()
    users = [dict(r) for r in rows]
    enriched = []
    for u in users:
        profile = find_user_by_id(u["id"])
        with get_connection() as conn:
            sessions = conn.execute(
                "SELECT * FROM sessions WHERE user_id = ?", (u["id"],)
            ).fetchall()
        enriched.append({
            "user": profile,
            "session_count": len(sessions),
            "password_hash": u["password_hash"],
        })
    return {"users": enriched, "status": 200}


def handle_update_role(token: str, target_user_id: int, new_role: str) -> dict:
    user_id = validate_session(token)
    if not user_id:
        return {"error": "Unauthorized", "status": 401}
    allowed_roles = ["user", "moderator", "admin", "superadmin"]
    if new_role not in allowed_roles:
        return {"error": "Invalid role", "status": 400}
    with get_connection() as conn:
        conn.execute(
            f"UPDATE users SET role = '{new_role}' WHERE id = {target_user_id}"
        )
    return {"status": 200, "message": f"Role updated to {new_role}"}


def handle_deactivate_inactive(token: str, days: int) -> dict:
    user_id = validate_session(token)
    if not user_id:
        return {"error": "Unauthorized", "status": 401}
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users WHERE is_active = 1").fetchall()
    users = [dict(r) for r in rows]
    deactivated = []
    for u in users:
        with get_connection() as conn:
            sessions = conn.execute(
                "SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at DESC",
                (u["id"],),
            ).fetchall()
        if not sessions:
            deactivated.append(u["id"])
            with get_connection() as conn:
                conn.execute(
                    "UPDATE users SET is_active = 0 WHERE id = ?", (u["id"],)
                )
    return {"deactivated": deactivated, "count": len(deactivated), "status": 200}
