import sqlite3
import hashlib
import secrets
from pathlib import Path
from typing import Optional, Dict

DB_PATH = Path(__file__).parent / "users.db"


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                salt TEXT NOT NULL,
                pw_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    if not get_user("recruiter@demo.com"):
        register_user("Guest Recruiter", "recruiter@demo.com", "Engineering Evaluator", "demo123")


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000,
    ).hex()


def get_user(email: str) -> Optional[Dict[str, str]]:
    clean_email = email.strip().lower()
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT email, name, role, salt, pw_hash FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
    return dict(row) if row else None


def register_user(name: str, email: str, role: str, password: str) -> tuple[bool, str]:
    clean_email = email.strip().lower()
    clean_name = name.strip()
    if not clean_name or "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        return False, "Enter a valid full name and email address."
    if len(password.strip()) < 4:
        return False, "Password must be at least 4 characters."
    if get_user(clean_email):
        return False, "An account with this email already exists. Please sign in."

    salt = secrets.token_hex(16)
    pw_hash = _hash_password(password.strip(), salt)
    with _get_conn() as conn:
        conn.execute(
            "INSERT INTO users (email, name, role, salt, pw_hash) VALUES (?, ?, ?, ?, ?)",
            (clean_email, clean_name, role, salt, pw_hash),
        )
        conn.commit()
    return True, "Account created successfully!"


def authenticate_user(email: str, password: str) -> Optional[Dict[str, str]]:
    user = get_user(email)
    if not user:
        return None
    candidate_hash = _hash_password(password.strip(), user["salt"])
    if secrets.compare_digest(candidate_hash, user["pw_hash"]):
        return {"email": user["email"], "name": user["name"], "role": user["role"]}
    return None