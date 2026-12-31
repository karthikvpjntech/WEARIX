"""Create an admin account. Run it from the backend folder:

python -m app.create_admin
"""

import asyncio
import re
from getpass import getpass
from typing import Any

from pydantic import EmailStr, TypeAdapter, ValidationError
from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError

from app.auth.security import hash_password
from app.auth.store import AuthStore, EmailTakenError, MongoAuthStore
from app.auth.totp import matching_step, new_totp_secret
from app.config import settings

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


async def main() -> None:
    uri = settings.mongodb_uri.get_secret_value()
    if not uri:
        raise SystemExit("MONGODB_URI is not set in .env")
    client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(
        uri, serverSelectionTimeoutMS=5000, tz_aware=True
    )
    try:
        store = MongoAuthStore(client, settings.mongodb_database)
        await store.ensure_indexes()
        await create_admin(store)
    except PyMongoError as exc:
        raise SystemExit(f"Could not use the database ({type(exc).__name__})") from exc
    finally:
        await client.close()


async def create_admin(store: AuthStore) -> None:
    username = _ask_username()
    if await store.get_user_by_username(username):
        raise SystemExit("This username already exists. Use another one.")
    email = _ask_email()
    if await store.get_user_by_email(email):
        raise SystemExit("An account with this email already exists. Use another email.")
    name = input("Name: ").strip()[:100] or "Admin"
    password = _ask_password()

    secret = _set_up_authenticator() if settings.require_staff_mfa else None
    try:
        await store.create_user(
            email,
            name,
            await hash_password(password),
            role="admin",
            totp_secret=secret,
            username=username,
        )
    except EmailTakenError as exc:
        raise SystemExit("This email or username already exists.") from exc
    print(f"\nAdmin account created. Sign in with the username {username}.")


def _set_up_authenticator() -> str:
    secret = new_totp_secret()
    print("\nOpen an authenticator app (Google Authenticator or Microsoft Authenticator),")
    print("add an account, choose to enter a setup key, and type this key:\n")
    print("   ", " ".join(secret[i : i + 4] for i in range(0, len(secret), 4)))
    print("\nKeep this key private. It is shown only once.\n")
    while matching_step(secret, input("6-digit code from the app: ").strip()) is None:
        print("That code does not match. Try the newest code.")
    return secret


def _ask_username() -> str:
    while True:
        username = input("Admin username: ").strip().lower()
        if re.fullmatch(r"[a-z0-9._-]{3,30}", username):
            return username
        print("Use 3 to 30 letters, numbers, dots, dashes or underscores.")


def _ask_email() -> str:
    while True:
        try:
            email: str = TypeAdapter(EmailStr).validate_python(input("Admin email: ").strip())
            return email.lower()
        except ValidationError:
            print("That is not a valid email address.")


def _ask_password() -> str:
    while True:
        password = getpass("Password (nothing shows while you type): ")
        if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
            print(f"Use {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters.")
        elif getpass("Repeat the password: ") != password:
            print("The passwords do not match.")
        else:
            return password


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, EOFError):
        raise SystemExit("\nCancelled. No account was created.") from None
