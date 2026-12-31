"""Everything login reads from or writes to the database."""

from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from bson import ObjectId
from pymongo import AsyncMongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.auth.models import Role, User


class EmailTakenError(Exception):
    pass


class AuthStore(Protocol):
    async def create_user(
        self,
        email: str,
        name: str,
        password_hash: str,
        role: Role = "customer",
        totp_secret: str | None = None,
        username: str | None = None,
    ) -> User: ...
    async def get_user(self, user_id: str) -> User | None: ...
    async def get_user_by_email(self, email: str) -> User | None: ...
    async def get_user_by_username(self, username: str) -> User | None: ...
    async def bump_token_version(self, user_id: str) -> None: ...
    async def use_totp_step(self, user_id: str, step: int) -> bool:
        """Mark a login code as used. Return False if it, or a newer one, was used before."""
        ...

    async def create_session(
        self, session_id: str, user_id: str, token_hash: str, expires_at: datetime
    ) -> None: ...
    async def rotate_session(
        self, session_id: str, old_hash: str, new_hash: str, expires_at: datetime
    ) -> str | None:
        """Swap the token hash in one step. Return the user id, or None if it did not match."""
        ...

    async def delete_session(self, session_id: str) -> None: ...
    async def delete_user_sessions(self, user_id: str) -> None: ...

    async def count_attempt(self, key: str, expires_at: datetime) -> int:
        """Add one attempt to a counter and return the new total."""
        ...

    async def clear_attempts(self, key: str) -> None: ...


class MongoAuthStore:
    def __init__(self, client: AsyncMongoClient[dict[str, Any]], database: str) -> None:
        db = client[database]
        self._users = db["users"]
        self._sessions = db["refresh_tokens"]
        self._attempts = db["login_attempts"]

    async def ensure_indexes(self) -> None:
        await self._users.create_index("email", unique=True)
        # Customers have no username, so only real usernames must be unique.
        await self._users.create_index(
            "username", unique=True, partialFilterExpression={"username": {"$type": "string"}}
        )
        await self._sessions.create_index("user_id")
        # MongoDB deletes these documents by itself once expires_at has passed.
        await self._sessions.create_index("expires_at", expireAfterSeconds=0)
        await self._attempts.create_index("expires_at", expireAfterSeconds=0)

    async def create_user(
        self,
        email: str,
        name: str,
        password_hash: str,
        role: Role = "customer",
        totp_secret: str | None = None,
        username: str | None = None,
    ) -> User:
        now = datetime.now(UTC)
        doc = {
            "_id": ObjectId(),
            "email": email,
            "username": username,
            "name": name,
            "password_hash": password_hash,
            "role": role,
            "totp_secret": totp_secret,
            "last_totp_step": 0,
            "token_version": 1,
            "active": True,
            "email_verified": False,
            "created_at": now,
            "updated_at": now,
        }
        try:
            await self._users.insert_one(doc)
        except DuplicateKeyError as exc:
            raise EmailTakenError from exc
        return _to_user(doc)

    async def get_user(self, user_id: str) -> User | None:
        if not ObjectId.is_valid(user_id):
            return None
        doc = await self._users.find_one({"_id": ObjectId(user_id)})
        return _to_user(doc) if doc else None

    async def get_user_by_email(self, email: str) -> User | None:
        doc = await self._users.find_one({"email": email})
        return _to_user(doc) if doc else None

    async def get_user_by_username(self, username: str) -> User | None:
        doc = await self._users.find_one({"username": username})
        return _to_user(doc) if doc else None

    async def bump_token_version(self, user_id: str) -> None:
        await self._users.update_one(
            {"_id": ObjectId(user_id)},
            {"$inc": {"token_version": 1}, "$set": {"updated_at": datetime.now(UTC)}},
        )

    async def use_totp_step(self, user_id: str, step: int) -> bool:
        result = await self._users.update_one(
            {"_id": ObjectId(user_id), "last_totp_step": {"$lt": step}},
            {"$set": {"last_totp_step": step}},
        )
        return result.modified_count == 1

    async def create_session(
        self, session_id: str, user_id: str, token_hash: str, expires_at: datetime
    ) -> None:
        await self._sessions.insert_one(
            {
                "_id": session_id,
                "user_id": user_id,
                "token_hash": token_hash,
                "expires_at": expires_at,
            }
        )

    async def rotate_session(
        self, session_id: str, old_hash: str, new_hash: str, expires_at: datetime
    ) -> str | None:
        doc = await self._sessions.find_one_and_update(
            {
                "_id": session_id,
                "token_hash": old_hash,
                "expires_at": {"$gt": datetime.now(UTC)},
            },
            {"$set": {"token_hash": new_hash, "expires_at": expires_at}},
            return_document=ReturnDocument.AFTER,
        )
        return str(doc["user_id"]) if doc else None

    async def delete_session(self, session_id: str) -> None:
        await self._sessions.delete_one({"_id": session_id})

    async def delete_user_sessions(self, user_id: str) -> None:
        await self._sessions.delete_many({"user_id": user_id})

    async def count_attempt(self, key: str, expires_at: datetime) -> int:
        doc = await self._attempts.find_one_and_update(
            {"_id": key},
            # The extra minute keeps the counter until its time window is really over.
            {
                "$inc": {"count": 1},
                "$setOnInsert": {"expires_at": expires_at + timedelta(minutes=1)},
            },
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        assert doc is not None  # noqa: S101 (an upsert always returns the document)
        return int(doc["count"])

    async def clear_attempts(self, key: str) -> None:
        await self._attempts.delete_one({"_id": key})


def _to_user(doc: dict[str, Any]) -> User:
    return User(
        id=str(doc["_id"]),
        email=doc["email"],
        name=doc["name"],
        password_hash=doc["password_hash"],
        role=doc["role"],
        token_version=doc["token_version"],
        active=doc["active"],
        email_verified=doc["email_verified"],
        created_at=doc["created_at"],
        totp_secret=doc.get("totp_secret"),
        username=doc.get("username"),
    )
