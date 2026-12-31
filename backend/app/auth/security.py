"""Password hashing and tokens."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
from pwdlib import PasswordHash
from starlette.concurrency import run_in_threadpool

from app.auth.models import User
from app.config import settings

ALGORITHM = "HS256"
ISSUER = "wearix-api"
AUDIENCE = "wearix-app"

_hasher = PasswordHash.recommended()  # Argon2id
# Checked when the email is unknown, so that login takes the same time either way.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


async def hash_password(password: str) -> str:
    return await run_in_threadpool(_hasher.hash, password)


async def verify_password(password: str, password_hash: str | None) -> bool:
    matches = await run_in_threadpool(_hasher.verify, password, password_hash or _DUMMY_HASH)
    return matches and password_hash is not None


def create_access_token(user: User) -> str:
    now = datetime.now(UTC)
    claims = {
        "sub": user.id,
        "role": user.role,
        "ver": user.token_version,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        "jti": uuid4().hex,
    }
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), ALGORITHM)


def read_access_token(token: str) -> tuple[str, int] | None:
    """Return the user id and token version, or None if the token is not valid."""
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "ver", "exp", "iat", "iss", "aud"]},
        )
    except jwt.InvalidTokenError:
        return None
    return claims["sub"], claims["ver"]


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def hash_secret(secret: str) -> str:
    # The secret is long and random, so a fast hash is enough here.
    return hashlib.sha256(secret.encode()).hexdigest()
