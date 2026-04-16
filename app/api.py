"""API request handlers."""

from typing import Optional

from app.auth import login, validate_session, hash_password, create_session
from app.database import create_user, find_user_by_id, find_user_by_email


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
