"""The same checks for the in-memory store and for real MongoDB.

The MongoDB run is skipped unless RUN_MONGO_TESTS=1. It uses MONGODB_URI from .env and a
temporary database, which it deletes afterwards.
"""

import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from dotenv import dotenv_values
from pymongo import AsyncMongoClient

from app.auth.store import AuthStore, EmailTakenError, MongoAuthStore
from app.config import ENV_FILE
from tests.memory_store import MemoryAuthStore

pytestmark = pytest.mark.anyio
LATER = datetime.now(UTC) + timedelta(days=1)
EARLIER = datetime.now(UTC) - timedelta(days=1)


@pytest.fixture(params=["memory", "mongo"])
async def any_store(request: pytest.FixtureRequest) -> AsyncIterator[AuthStore]:
    if request.param == "memory":
        yield MemoryAuthStore()
        return
    if os.environ.get("RUN_MONGO_TESTS") != "1":
        pytest.skip("set RUN_MONGO_TESTS=1 to test against MongoDB")
    uri = dotenv_values(ENV_FILE).get("MONGODB_URI")
    assert uri, "MONGODB_URI is empty in .env"
    client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(
        uri, serverSelectionTimeoutMS=5000, tz_aware=True
    )
    database = f"wearix_test_{uuid4().hex[:12]}"
    try:
        mongo = MongoAuthStore(client, database)
        await mongo.ensure_indexes()
        yield mongo
    finally:
        await client.drop_database(database)
        await client.close()


async def test_users(any_store: AuthStore) -> None:
    user = await any_store.create_user("a@example.com", "A", "hash")
    assert (await any_store.get_user(user.id)) is not None
    assert (await any_store.get_user("not-an-id")) is None
    with pytest.raises(EmailTakenError):
        await any_store.create_user("a@example.com", "B", "hash")

    await any_store.bump_token_version(user.id)
    found = await any_store.get_user_by_email("a@example.com")
    assert found is not None
    assert (found.id, found.token_version) == (user.id, 2)
    assert found.created_at.tzinfo is not None
    assert (found.role, found.totp_secret) == ("customer", None)

    admin = await any_store.create_user("b@example.com", "B", "hash", "admin", "SECRET", "boss")
    assert await any_store.get_user_by_username("boss") == await any_store.get_user(admin.id)
    assert await any_store.get_user_by_username("nobody") is None
    with pytest.raises(EmailTakenError):
        await any_store.create_user("c@example.com", "C", "hash", "admin", "SECRET", "boss")
    # Several customers without a username are fine.
    await any_store.create_user("d@example.com", "D", "hash")
    assert (admin.role, admin.totp_secret) == ("admin", "SECRET")
    assert await any_store.use_totp_step(admin.id, 10)
    assert not await any_store.use_totp_step(admin.id, 10)
    assert not await any_store.use_totp_step(admin.id, 9)
    assert await any_store.use_totp_step(admin.id, 11)


async def test_sessions(any_store: AuthStore) -> None:
    await any_store.create_session("s1", "u1", "h1", LATER)
    assert await any_store.rotate_session("s1", "wrong", "h2", LATER) is None
    assert await any_store.rotate_session("s1", "h1", "h2", LATER) == "u1"
    assert await any_store.rotate_session("s1", "h1", "h3", LATER) is None

    await any_store.create_session("s2", "u1", "h1", EARLIER)
    assert await any_store.rotate_session("s2", "h1", "h2", LATER) is None

    await any_store.create_session("s3", "u2", "h1", LATER)
    await any_store.delete_user_sessions("u1")
    assert await any_store.rotate_session("s1", "h2", "h3", LATER) is None
    assert await any_store.rotate_session("s3", "h1", "h2", LATER) == "u2"
    await any_store.delete_session("s3")
    assert await any_store.rotate_session("s3", "h2", "h3", LATER) is None


async def test_attempts(any_store: AuthStore) -> None:
    assert await any_store.count_attempt("k", LATER) == 1
    assert await any_store.count_attempt("k", LATER) == 2
    await any_store.clear_attempts("k")
    assert await any_store.count_attempt("k", LATER) == 1
