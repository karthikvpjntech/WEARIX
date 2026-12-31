from dataclasses import replace
from datetime import UTC, datetime

from bson import ObjectId

from app.auth.models import Role, User
from app.auth.store import EmailTakenError


class MemoryAuthStore:
    """Stands in for MongoDB, so the login rules can be tested without a database."""

    def __init__(self) -> None:
        self.users: dict[str, User] = {}
        self.sessions: dict[str, tuple[str, str, datetime]] = {}
        self.attempts: dict[str, int] = {}
        self.totp_steps: dict[str, int] = {}

    async def create_user(
        self,
        email: str,
        name: str,
        password_hash: str,
        role: Role = "customer",
        totp_secret: str | None = None,
        username: str | None = None,
    ) -> User:
        if await self.get_user_by_email(email) or (
            username and await self.get_user_by_username(username)
        ):
            raise EmailTakenError
        user = User(
            id=str(ObjectId()),
            email=email,
            name=name,
            password_hash=password_hash,
            role=role,
            totp_secret=totp_secret,
            username=username,
            token_version=1,
            active=True,
            email_verified=False,
            created_at=datetime.now(UTC),
        )
        self.users[user.id] = user
        return user

    async def get_user(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    async def get_user_by_email(self, email: str) -> User | None:
        return next((u for u in self.users.values() if u.email == email), None)

    async def get_user_by_username(self, username: str) -> User | None:
        return next((u for u in self.users.values() if u.username == username), None)

    async def bump_token_version(self, user_id: str) -> None:
        user = self.users[user_id]
        self.users[user_id] = replace(user, token_version=user.token_version + 1)

    async def use_totp_step(self, user_id: str, step: int) -> bool:
        if self.totp_steps.get(user_id, 0) >= step:
            return False
        self.totp_steps[user_id] = step
        return True

    async def create_session(
        self, session_id: str, user_id: str, token_hash: str, expires_at: datetime
    ) -> None:
        self.sessions[session_id] = (user_id, token_hash, expires_at)

    async def rotate_session(
        self, session_id: str, old_hash: str, new_hash: str, expires_at: datetime
    ) -> str | None:
        session = self.sessions.get(session_id)
        if session is None or session[1] != old_hash or session[2] <= datetime.now(UTC):
            return None
        self.sessions[session_id] = (session[0], new_hash, expires_at)
        return session[0]

    async def delete_session(self, session_id: str) -> None:
        self.sessions.pop(session_id, None)

    async def delete_user_sessions(self, user_id: str) -> None:
        self.sessions = {k: v for k, v in self.sessions.items() if v[0] != user_id}

    async def count_attempt(self, key: str, expires_at: datetime) -> int:
        self.attempts[key] = self.attempts.get(key, 0) + 1
        return self.attempts[key]

    async def clear_attempts(self, key: str) -> None:
        self.attempts.pop(key, None)
