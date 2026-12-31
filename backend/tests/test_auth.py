import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from httpx2 import Response

from app.auth import security, service, totp
from app.auth.router import COOKIE_NAME
from app.config import settings
from app.main import app
from tests.memory_store import MemoryAuthStore

ACCOUNT = {"email": "Asha@Example.com", "name": "Asha", "password": "correct horse"}
LOGIN = {"username": "asha@example.com", "password": "correct horse"}
MOBILE = {"X-Client": "mobile"}


@pytest.fixture(autouse=True)
def fixed_time_window(monkeypatch: pytest.MonkeyPatch) -> None:
    # Keeps a test from crossing into the next 15-minute window halfway through.
    monkeypatch.setattr("time.time", lambda: 1_800_000_001.0)


def register(client: TestClient, **headers: str) -> Response:
    return client.post("/api/v1/auth/register", json=ACCOUNT, headers=headers)


def me(client: TestClient, token: str) -> Response:
    return client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token}"})


def refresh(client: TestClient, token: str) -> Response:
    return client.post("/api/v1/auth/refresh", json={"refresh_token": token}, headers=MOBILE)


def test_register_and_read_profile(client: TestClient, store: MemoryAuthStore) -> None:
    response = register(client)
    assert response.status_code == 201
    assert response.json()["refresh_token"] is None
    cookie = response.headers["set-cookie"]
    for part in ("HttpOnly", "Secure", "SameSite=lax", "Path=/api/v1/auth"):
        assert part in cookie

    profile = me(client, response.json()["access_token"])
    assert profile.status_code == 200
    assert profile.json()["email"] == "asha@example.com"
    assert "password_hash" not in profile.json()
    assert next(iter(store.users.values())).password_hash.startswith("$argon2id$")


def test_register_rejects_duplicate_email(client: TestClient) -> None:
    register(client)
    response = register(client)
    assert response.status_code == 409
    assert response.json()["code"] == "EMAIL_TAKEN"
    assert response.headers["content-type"] == "application/problem+json"


@pytest.mark.parametrize(
    "change",
    [{"password": "short"}, {"email": "nope"}, {"name": "  "}, {"role": "admin"}],
)
def test_register_rejects_bad_input(client: TestClient, change: dict[str, str]) -> None:
    response = client.post("/api/v1/auth/register", json=ACCOUNT | change)
    assert response.status_code == 422
    assert response.json()["errors"][0]["field"] == next(iter(change))
    assert "short" not in response.text


def test_login(client: TestClient) -> None:
    register(client)
    assert client.post("/api/v1/auth/login", json=LOGIN).status_code == 200


def test_wrong_password_and_unknown_email_look_the_same(client: TestClient) -> None:
    register(client)
    wrong = client.post("/api/v1/auth/login", json=LOGIN | {"password": "wrong"})
    unknown = client.post("/api/v1/auth/login", json=LOGIN | {"username": "x@example.com"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_account_is_locked_after_five_failures(client: TestClient) -> None:
    register(client)
    for _ in range(5):
        response = client.post("/api/v1/auth/login", json=LOGIN | {"password": "wrong"})
        assert response.status_code == 401
    locked = client.post("/api/v1/auth/login", json=LOGIN)
    assert locked.status_code == 429
    assert 0 < int(locked.headers["retry-after"]) <= 900


def test_successful_login_resets_the_counter(client: TestClient) -> None:
    register(client)
    for password in ["wrong"] * 4 + [LOGIN["password"]] + ["wrong"] * 4:
        client.post("/api/v1/auth/login", json=LOGIN | {"password": password})
    assert client.post("/api/v1/auth/login", json=LOGIN).status_code == 200


def test_ip_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service, "MAX_ATTEMPTS_PER_IP", 2)
    codes = [
        client.post(
            "/api/v1/auth/login", json=LOGIN | {"username": f"u{i}@example.com"}
        ).status_code
        for i in range(3)
    ]
    assert codes == [401, 401, 429]


def test_refresh_with_cookie(client: TestClient) -> None:
    register(client)
    before = client.cookies[COOKIE_NAME]
    response = client.post("/api/v1/auth/refresh")
    assert response.status_code == 200
    assert client.cookies[COOKIE_NAME] != before
    assert me(client, response.json()["access_token"]).status_code == 200


def test_reused_refresh_token_ends_the_session(client: TestClient) -> None:
    first = register(client, **MOBILE).json()["refresh_token"]
    second = refresh(client, first).json()["refresh_token"]
    assert refresh(client, first).status_code == 401
    assert refresh(client, second).status_code == 401


@pytest.mark.parametrize("token", ["", "x", ".", "a.b"])
def test_invalid_refresh_token(client: TestClient, token: str) -> None:
    assert refresh(client, token).status_code == 401


def test_logout(client: TestClient) -> None:
    token = register(client).json()["access_token"]
    refresh_token = client.cookies[COOKIE_NAME]
    assert client.post("/api/v1/auth/logout").status_code == 204
    assert COOKIE_NAME not in client.cookies
    assert refresh(client, refresh_token).status_code == 401
    # The access token itself runs out within 15 minutes.
    assert me(client, token).status_code == 200


def test_logout_everywhere(client: TestClient) -> None:
    first = register(client, **MOBILE).json()
    second = client.post("/api/v1/auth/login", json=LOGIN, headers=MOBILE).json()
    response = client.post(
        "/api/v1/auth/logout-all", headers={"Authorization": f"Bearer {first['access_token']}"}
    )
    assert response.status_code == 204
    for tokens in (first, second):
        assert me(client, tokens["access_token"]).status_code == 401
        assert refresh(client, tokens["refresh_token"]).status_code == 401


def test_bad_access_tokens(client: TestClient, store: MemoryAuthStore) -> None:
    good = register(client).json()["access_token"]
    secret = settings.jwt_secret.get_secret_value()
    claims = jwt.decode(good, options={"verify_signature": False})
    expired = claims | {"exp": datetime.now(UTC) - timedelta(minutes=1)}
    for token in (
        "nonsense",
        jwt.encode(claims, "x" * 40, "HS256"),
        jwt.encode(expired, secret, "HS256"),
        jwt.encode(claims | {"aud": "other"}, secret, "HS256"),
        jwt.encode(claims, None, "none"),
    ):
        assert me(client, token).status_code == 401
    assert client.get("/api/v1/users/me").status_code == 401


def test_disabled_account(client: TestClient, store: MemoryAuthStore) -> None:
    tokens = register(client, **MOBILE).json()
    user = next(iter(store.users.values()))
    store.users[user.id] = replace(user, active=False)
    assert me(client, tokens["access_token"]).status_code == 401
    assert refresh(client, tokens["refresh_token"]).status_code == 401
    assert client.post("/api/v1/auth/login", json=LOGIN).status_code == 401


def make_admin(store: MemoryAuthStore, totp_secret: str | None) -> None:
    user = next(iter(store.users.values()))
    store.users[user.id] = replace(user, role="admin", totp_secret=totp_secret, username="admin")


def test_admin_needs_a_code(client: TestClient, store: MemoryAuthStore) -> None:
    register(client)
    secret = totp.new_totp_secret()
    make_admin(store, secret)
    now = 1_800_000_001 // 30

    def login(**extra: str) -> tuple[int, str | None]:
        response = client.post("/api/v1/auth/login", json=LOGIN | extra)
        return response.status_code, response.json().get("code")

    assert login() == (401, "MFA_REQUIRED")
    assert login(password="wrong") == (401, "INVALID_CREDENTIALS")
    assert login(code=totp.totp_code(secret, now - 5)) == (401, "INVALID_CODE")
    assert login(code=totp.totp_code(secret, now)) == (200, None)
    # The same code cannot be used twice.
    assert login(code=totp.totp_code(secret, now)) == (401, "INVALID_CODE")
    assert login(code=totp.totp_code(secret, now + 1)) == (200, None)


def test_username_and_email_share_one_limit(client: TestClient, store: MemoryAuthStore) -> None:
    register(client)
    secret = totp.new_totp_secret()
    make_admin(store, secret)
    code = {"code": totp.totp_code(secret, 1_800_000_001 // 30)}
    good = client.post("/api/v1/auth/login", json=LOGIN | code | {"username": " Admin "})
    assert good.status_code == 200

    names = ["admin", "asha@example.com"] * 3
    wrong = [LOGIN | {"username": name, "password": "wrong"} for name in names]
    statuses = [client.post("/api/v1/auth/login", json=body).status_code for body in wrong]
    assert statuses == [401] * 5 + [429]


def test_wrong_codes_lock_the_account(client: TestClient, store: MemoryAuthStore) -> None:
    register(client)
    secret = totp.new_totp_secret()
    make_admin(store, secret)
    now = 1_800_000_001 // 30
    old = {"code": totp.totp_code(secret, now - 5)}
    codes = [client.post("/api/v1/auth/login", json=LOGIN | old).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_admin_without_authenticator(
    client: TestClient, store: MemoryAuthStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    register(client)
    make_admin(store, None)
    assert client.post("/api/v1/auth/login", json=LOGIN).status_code == 200

    monkeypatch.setattr(settings, "require_staff_mfa", True)
    response = client.post("/api/v1/auth/login", json=LOGIN | {"code": "123456"})
    assert (response.status_code, response.json()["code"]) == (403, "MFA_NOT_SET_UP")


@pytest.mark.parametrize(
    ("seconds", "code"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")],
)
def test_totp_matches_the_standard(seconds: int, code: str) -> None:
    # Test values from RFC 6238, appendix B.
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.totp_code(secret, seconds // 30) == code


def test_access_token_has_no_personal_data(client: TestClient) -> None:
    token = register(client).json()["access_token"]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert set(claims) == {"sub", "role", "ver", "iss", "aud", "iat", "exp", "jti"}
    assert claims["exp"] - claims["iat"] == 900
    assert security.read_access_token(token) == (claims["sub"], 1)


def test_without_a_database() -> None:
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        response = client.post("/api/v1/auth/login", json=LOGIN)
        assert response.status_code == 503
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"


def test_api_page_asks_only_for_username_and_password(client: TestClient) -> None:
    schema = client.get("/openapi.json").json()
    assert set(schema["components"]["schemas"]["LoginRequest"]["properties"]) == {
        "username",
        "password",
    }
    assert "parameters" not in schema["paths"]["/api/v1/auth/login"]["post"]
