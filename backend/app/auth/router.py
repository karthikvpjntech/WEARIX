from typing import Annotated, Literal

from fastapi import APIRouter, Cookie, Depends, Header, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.models import (
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    User,
    UserResponse,
)
from app.auth.service import AuthService, Tokens
from app.auth.store import AuthStore, MongoAuthStore
from app.config import settings
from app.errors import AppError

COOKIE_NAME = "wearix_refresh"
COOKIE_PATH = "/api/v1/auth"

router = APIRouter(prefix="/api/v1")
bearer = HTTPBearer(auto_error=False)


async def get_store(request: Request) -> AuthStore:
    state = request.app.state
    if state.mongo is None:
        raise AppError(503, "DATABASE_UNAVAILABLE", "MONGODB_URI is not set in .env")
    if state.auth_store is None:
        store = MongoAuthStore(state.mongo, settings.mongodb_database)
        await store.ensure_indexes()
        state.auth_store = store
    ready: AuthStore = state.auth_store
    return ready


def get_service(store: Annotated[AuthStore, Depends(get_store)]) -> AuthService:
    return AuthService(store)


Service = Annotated[AuthService, Depends(get_service)]
Client = Annotated[
    Literal["web", "mobile"],
    # Mobile apps send "mobile" to get the refresh token in the reply instead of a cookie.
    Header(alias="X-Client", include_in_schema=False),
]
RefreshCookie = Annotated[str | None, Cookie(alias=COOKIE_NAME, include_in_schema=False)]


async def current_user(
    service: Service,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> User:
    return await service.authenticate(credentials.credentials if credentials else "")


CurrentUser = Annotated[User, Depends(current_user)]


@router.post("/auth/register", status_code=201, tags=["auth"])
async def register(
    body: RegisterRequest,
    request: Request,
    response: Response,
    service: Service,
    client: Client = "web",
) -> TokenResponse:
    tokens = await service.register(
        body.email, body.name, body.password.get_secret_value(), _ip(request)
    )
    return _reply(response, tokens, client)


@router.post("/auth/login", tags=["auth"])
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    service: Service,
    client: Client = "web",
) -> TokenResponse:
    tokens = await service.login(
        body.username, body.password.get_secret_value(), body.code, _ip(request)
    )
    return _reply(response, tokens, client)


@router.post("/auth/refresh", tags=["auth"])
async def refresh(
    response: Response,
    service: Service,
    body: RefreshRequest | None = None,
    cookie: RefreshCookie = None,
    client: Client = "web",
) -> TokenResponse:
    tokens = await service.refresh(_refresh_token(body, cookie))
    return _reply(response, tokens, client)


@router.post("/auth/logout", status_code=204, tags=["auth"])
async def logout(
    response: Response,
    service: Service,
    body: RefreshRequest | None = None,
    cookie: RefreshCookie = None,
) -> None:
    await service.logout(_refresh_token(body, cookie))
    _clear_cookie(response)


@router.post("/auth/logout-all", status_code=204, tags=["auth"])
async def logout_all(response: Response, service: Service, user: CurrentUser) -> None:
    """Sign out on every device."""
    await service.logout_everywhere(user)
    _clear_cookie(response)


@router.get("/users/me", tags=["users"])
async def me(user: CurrentUser) -> UserResponse:
    return UserResponse.model_validate(user, from_attributes=True)


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _refresh_token(body: RefreshRequest | None, cookie: str | None) -> str | None:
    if body and body.refresh_token:
        return body.refresh_token.get_secret_value()
    return cookie


def _reply(response: Response, tokens: Tokens, client: str) -> TokenResponse:
    response.headers["Cache-Control"] = "no-store"
    if client == "web":
        # JavaScript cannot read this cookie. Browsers accept Secure on http://localhost.
        response.set_cookie(
            COOKIE_NAME,
            tokens.refresh,
            max_age=settings.refresh_token_days * 24 * 60 * 60,
            path=COOKIE_PATH,
            secure=True,
            httponly=True,
            samesite="lax",
        )
    return TokenResponse(
        access_token=tokens.access,
        expires_in=settings.access_token_minutes * 60,
        refresh_token=tokens.refresh if client == "mobile" else None,
    )


def _clear_cookie(response: Response) -> None:
    response.delete_cookie(
        COOKIE_NAME, path=COOKIE_PATH, secure=True, httponly=True, samesite="lax"
    )
