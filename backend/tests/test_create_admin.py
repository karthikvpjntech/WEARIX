from collections.abc import Iterator

import pytest

from app import create_admin
from app.auth import security, totp
from app.config import settings
from tests.memory_store import MemoryAuthStore

pytestmark = pytest.mark.anyio
PASSWORD = "a long enough password"


def answer(monkeypatch: pytest.MonkeyPatch, inputs: list[str], passwords: list[str]) -> None:
    typed: Iterator[str] = iter(inputs)
    hidden: Iterator[str] = iter(passwords)
    monkeypatch.setattr("builtins.input", lambda _: next(typed))
    monkeypatch.setattr(create_admin, "getpass", lambda _: next(hidden))


async def test_creates_an_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    answer(monkeypatch, ["admin", "boss@example.com", "Boss"], [PASSWORD, PASSWORD])
    store = MemoryAuthStore()
    await create_admin.create_admin(store)
    admin = await store.get_user_by_username("admin")
    assert admin is not None
    assert (admin.role, admin.totp_secret) == ("admin", None)


async def test_creates_an_admin_with_authenticator(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "require_staff_mfa", True)
    secret = totp.new_totp_secret()
    monkeypatch.setattr(create_admin, "new_totp_secret", lambda: secret)
    monkeypatch.setattr("time.time", lambda: 1_800_000_001.0)
    code = totp.totp_code(secret, 1_800_000_001 // 30)
    answer(
        monkeypatch,
        ["a b", "Boss", "nope", "Boss@Example.com", "Boss", "not it", code],
        ["short", PASSWORD, "different", PASSWORD, PASSWORD],
    )
    store = MemoryAuthStore()
    await create_admin.create_admin(store)

    admin = await store.get_user_by_email("boss@example.com")
    assert admin is not None
    assert (admin.role, admin.username, admin.totp_secret) == ("admin", "boss", secret)
    assert await security.verify_password(PASSWORD, admin.password_hash)


async def test_refuses_an_existing_email(monkeypatch: pytest.MonkeyPatch) -> None:
    store = MemoryAuthStore()
    await store.create_user("boss@example.com", "Boss", "hash")
    answer(monkeypatch, ["boss", "boss@example.com"], [])
    with pytest.raises(SystemExit, match="already exists"):
        await create_admin.create_admin(store)
