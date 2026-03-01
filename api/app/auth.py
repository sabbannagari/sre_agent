"""JWT session handling, password hashing, and auth helpers."""

import os
import time
import hashlib
import hmac as hmac_mod
import jwt
from fastapi import Request, HTTPException

JWT_SECRET = os.getenv("JWT_SECRET", "change-me-in-production")
POLLER_API_KEY = os.getenv("POLLER_API_KEY", "")
TOKEN_EXPIRY = int(os.getenv("TOKEN_EXPIRY_HOURS", "24")) * 3600
COOKIE_NAME = "agentic_session"

PUBLIC_PATHS = {
    "/api/health",
    "/api/auth/login",
    "/api/auth/setup",
    "/api/auth/providers",
    "/api/auth/me",
    "/api/auth/logout",
    "/api/auth/invite/accept",
    "/api/auth/invite/info",
    "/api/auth/google/callback",
    "/api/auth/microsoft/callback",
    "/api/auth/google",
    "/api/auth/microsoft",
    "/api/config/agents",
    "/api/rbac/config",
    "/docs",
    "/openapi.json",
    "/redoc",
}

POLLER_PREFIXES = ["/api/alerts", "/api/runbook/", "/api/fingerprints"]


def create_token(payload: dict) -> str:
    data = {**payload, "exp": int(time.time()) + TOKEN_EXPIRY, "iat": int(time.time())}
    return jwt.encode(data, JWT_SECRET, algorithm="HS256")


def verify_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = os.urandom(32).hex()
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return h, salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return hmac_mod.compare_digest(h, stored_hash)


def get_current_user(request: Request) -> dict | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
    if not token:
        return None
    return verify_token(token)


def create_session_token(user_row, roles: list[dict]) -> str:
    """Create JWT with multi-role payload."""
    return create_token({
        "id": user_row["id"],
        "email": user_row["email"],
        "name": user_row["name"],
        "roles": roles,
        "role": _primary_role_display(roles),
        "provider": user_row["provider"],
    })


def _primary_role_display(roles: list[dict]) -> str:
    """Return single display role for v1 backward compat."""
    priority = ["super_admin", "admin", "writer", "reader", "system_reader"]
    for p in priority:
        if any(r["role"] == p for r in roles):
            if p == "super_admin":
                return "superadmin"
            return p
    return "reader"


def is_poller_request(request: Request) -> bool:
    if not POLLER_API_KEY:
        return False
    key = request.headers.get("x-poller-key", "")
    return hmac_mod.compare_digest(key, POLLER_API_KEY)
