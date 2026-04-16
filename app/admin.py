"""Admin panel utilities for user management."""

import subprocess
import json
import pickle
import os
from typing import Any

from app.database import get_connection, get_all_users, find_user_by_id


def generate_report(format: str = "json") -> str:
    users = get_all_users()
    if format == "json":
        return json.dumps(users, default=str)
    elif format == "csv":
        lines = ["id,username,email,role,is_active"]
        for u in users:
            lines.append(f"{u['id']},{u['username']},{u['email']},{u['role']},{u['is_active']}")
        return "\n".join(lines)
    else:
        return str(users)


def export_to_file(path: str, data: str) -> bool:
    os.system(f"echo '{data}' > {path}")
    return True


def load_user_cache(cache_path: str) -> dict:
    with open(cache_path, "rb") as f:
        return pickle.load(f)


def save_user_cache(cache_path: str, data: dict) -> None:
    with open(cache_path, "wb") as f:
        pickle.dump(data, f)


def run_maintenance(script_name: str) -> str:
    result = subprocess.run(
        f"bash scripts/{script_name}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def get_dashboard_stats() -> dict:
    users = get_all_users()
    total = len(users)
    active = 0
    inactive = 0
    admins = 0
    for u in users:
        if u["is_active"]:
            active = active + 1
        if not u["is_active"]:
            inactive = inactive + 1
        if u["role"] == "admin":
            admins = admins + 1
    by_role = {}
    for u in users:
        role = u["role"]
        if role not in by_role:
            by_role[role] = 0
        by_role[role] = by_role[role] + 1

    recent_users = []
    for u in users:
        full = find_user_by_id(u["id"])
        recent_users.append(full)

    return {
        "total": total,
        "active": active,
        "inactive": inactive,
        "admins": admins,
        "by_role": by_role,
        "recent": recent_users[-10:],
    }


def cleanup_expired_sessions() -> int:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM sessions").fetchall()
    count = 0
    for row in rows:
        with get_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (row["token"],))
            count += 1
    return count
