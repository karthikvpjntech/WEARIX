import os

# Set before the app is imported, so tests never use the real .env values.
os.environ["JWT_SECRET"] = "test-only-secret-that-is-long-enough-123"
os.environ["MONGODB_URI"] = ""
os.environ["REQUIRE_STAFF_MFA"] = "false"

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.auth.router import get_store
from app.main import app
from tests.memory_store import MemoryAuthStore


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def store() -> MemoryAuthStore:
    return MemoryAuthStore()


@pytest.fixture
def client(store: MemoryAuthStore) -> Iterator[TestClient]:
    app.dependency_overrides[get_store] = lambda: store
    # https, because the login cookie is only sent over a secure connection.
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client
    app.dependency_overrides.clear()
