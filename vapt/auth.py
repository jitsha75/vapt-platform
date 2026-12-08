"""Password hashing, sessions, CSRF and login throttling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections import defaultdict

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from vapt.models import Role, User

N, R, P = 2**15, 8, 1  # scrypt cost parameters


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=64 * 1024 * 1024)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, digest_b64 = stored.split("$")
        salt, digest = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
    except ValueError:
        return False
    check = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=64 * 1024 * 1024)
    return hmac.compare_digest(check, digest)


def password_problem(password: str) -> str | None:
    if len(password) < 12:
        return "Use at least 12 characters."
    if password.lower() == password or password.upper() == password or not any(c.isdigit() for c in password):
        return "Mix upper and lower case letters and at least one digit."
    return None


def generate_password() -> str:
    return secrets.token_urlsafe(12) + "A7"


# ---------------------------------------------------------------- throttle ----

_attempts: dict[str, list[float]] = defaultdict(list)
WINDOW, LIMIT = 15 * 60, 5


def throttled(key: str) -> bool:
    now = time.time()
    _attempts[key] = [t for t in _attempts[key] if now - t < WINDOW]
    return len(_attempts[key]) >= LIMIT


def record_failure(key: str) -> None:
    _attempts[key].append(time.time())


def clear_failures(key: str) -> None:
    _attempts.pop(key, None)


# ------------------------------------------------------------ sessions ----

def csrf_token(request: Request) -> str:
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


def check_csrf(request: Request, submitted: str | None) -> None:
    expected = request.session.get("csrf")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        raise HTTPException(status_code=400, detail="Form expired. Reload the page and try again.")


class NotLoggedIn(Exception):
    pass


def current_user(request: Request, session: Session) -> User:
    uid = request.session.get("uid")
    user = session.get(User, uid) if uid else None
    if not user or not user.active:
        raise NotLoggedIn()
    return user


ROLE_RANK = {Role.viewer.value: 0, Role.analyst.value: 1, Role.admin.value: 2}


def require_role(user: User, role: Role) -> None:
    if ROLE_RANK.get(user.role, 0) < ROLE_RANK[role.value]:
        raise HTTPException(status_code=403, detail=f"This action needs the {role.value} role.")
