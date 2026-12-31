"""Login rules, independent of HTTP and of the database used."""

import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.auth import security
from app.auth.models import User
from app.auth.store import AuthStore, EmailTakenError
from app.auth.totp import matching_step
from app.config import settings
from app.errors import AppError

ATTEMPT_WINDOW_SECONDS = 15 * 60
MAX_ATTEMPTS_PER_ACCOUNT = 5
MAX_ATTEMPTS_PER_IP = 30


@dataclass(frozen=True)
class Tokens:
    access: str
    refresh: str


class AuthService:
    def __init__(self, store: AuthStore) -> None:
        self._store = store

    async def register(self, email: str, name: str, password: str, ip: str) -> Tokens:
        await self._limit(f"register-ip:{ip}", MAX_ATTEMPTS_PER_IP)
        password_hash = await security.hash_password(password)
        try:
            user = await self._store.create_user(email.lower(), name, password_hash)
        except EmailTakenError as exc:
            raise AppError(409, "EMAIL_TAKEN", "An account with this email already exists") from exc
        return await self._start_session(user)

    async def login(self, username: str, password: str, code: str | None, ip: str) -> Tokens:
        username = username.lower()
        await self._limit(f"login-ip:{ip}", MAX_ATTEMPTS_PER_IP)
        # A username never contains "@", so it cannot be mistaken for someone's email.
        if "@" in username:
            user = await self._store.get_user_by_email(username)
        else:
            user = await self._store.get_user_by_username(username)
        # Counted before the password check, so parallel guesses cannot slip through.
        # Counted per user, so email and username share one limit.
        account_key = await self._limit(
            f"login-account:{user.id if user else username}", MAX_ATTEMPTS_PER_ACCOUNT
        )
        valid = await security.verify_password(password, user.password_hash if user else None)
        if user is None or not valid or not user.active:
            raise AppError(401, "INVALID_CREDENTIALS", "Username or password is incorrect")
        if user.role != "customer" and (settings.require_staff_mfa or user.totp_secret):
            await self._check_code(user, code)
        # Only now, so that wrong codes count towards the limit too.
        await self._store.clear_attempts(account_key)
        return await self._start_session(user)

    async def refresh(self, refresh_token: str | None) -> Tokens:
        session_id, secret = _split(refresh_token)
        new_secret = security.new_secret()
        user_id = await self._store.rotate_session(
            session_id,
            security.hash_secret(secret),
            security.hash_secret(new_secret),
            _refresh_expiry(),
        )
        user = await self._store.get_user(user_id) if user_id else None
        if user is None or not user.active:
            # A real session with an old secret means the token was used twice, so it
            # may be stolen. End the session for everyone holding it.
            await self._store.delete_session(session_id)
            raise _invalid_refresh_token()
        return Tokens(security.create_access_token(user), f"{session_id}.{new_secret}")

    async def logout(self, refresh_token: str | None) -> None:
        try:
            session_id, _ = _split(refresh_token)
        except AppError:
            return
        await self._store.delete_session(session_id)

    async def logout_everywhere(self, user: User) -> None:
        await self._store.bump_token_version(user.id)
        await self._store.delete_user_sessions(user.id)

    async def authenticate(self, access_token: str) -> User:
        claims = security.read_access_token(access_token)
        user = await self._store.get_user(claims[0]) if claims else None
        if claims is None or user is None or not user.active or user.token_version != claims[1]:
            raise AppError(
                401,
                "INVALID_TOKEN",
                "Please sign in again",
                {"WWW-Authenticate": "Bearer"},
            )
        return user

    async def _check_code(self, user: User, code: str | None) -> None:
        if user.totp_secret is None:
            raise AppError(403, "MFA_NOT_SET_UP", "This account has no authenticator app set up")
        if code is None:
            raise AppError(401, "MFA_REQUIRED", "Enter the code from your authenticator app")
        step = matching_step(user.totp_secret, code)
        if step is None or not await self._store.use_totp_step(user.id, step):
            raise AppError(401, "INVALID_CODE", "The code is wrong or was already used")

    async def _start_session(self, user: User) -> Tokens:
        session_id, secret = security.new_secret(), security.new_secret()
        await self._store.create_session(
            session_id, user.id, security.hash_secret(secret), _refresh_expiry()
        )
        return Tokens(security.create_access_token(user), f"{session_id}.{secret}")

    async def _limit(self, name: str, maximum: int) -> str:
        """Count one attempt in the current time window. Return the counter's key."""
        now = time.time()
        window = int(now // ATTEMPT_WINDOW_SECONDS)
        window_end = (window + 1) * ATTEMPT_WINDOW_SECONDS
        key = f"{name}:{window}"
        count = await self._store.count_attempt(key, datetime.fromtimestamp(window_end, UTC))
        if count > maximum:
            raise AppError(
                429,
                "TOO_MANY_ATTEMPTS",
                "Too many attempts. Please try again later",
                {"Retry-After": str(int(window_end - now) + 1)},
            )
        return key


def _refresh_expiry() -> datetime:
    return datetime.now(UTC) + timedelta(days=settings.refresh_token_days)


def _split(refresh_token: str | None) -> tuple[str, str]:
    session_id, _, secret = (refresh_token or "").partition(".")
    if not session_id or not secret:
        raise _invalid_refresh_token()
    return session_id, secret


def _invalid_refresh_token() -> AppError:
    return AppError(401, "INVALID_REFRESH_TOKEN", "Please sign in again")
