from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, StringConstraints
from pydantic.json_schema import SkipJsonSchema

Role = Literal["customer", "staff", "admin"]


@dataclass(frozen=True)
class User:
    """A user as stored in the database."""

    id: str
    email: str
    name: str
    password_hash: str
    role: Role
    token_version: int
    active: bool
    email_verified: bool
    created_at: datetime
    totp_secret: str | None = None
    username: str | None = None


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterRequest(RequestModel):
    email: EmailStr
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    password: SecretStr = Field(min_length=8, max_length=128)


class LoginRequest(RequestModel):
    username: Annotated[
        str,
        StringConstraints(strip_whitespace=True, to_lower=True, min_length=1, max_length=254),
        Field(description="Email address. Staff and admins can also use their username"),
    ]
    password: SecretStr = Field(min_length=1, max_length=128)
    # Authenticator code, for when REQUIRE_STAFF_MFA is on. Hidden from the API page.
    code: SkipJsonSchema[str | None] = Field(default=None, pattern=r"^[0-9]{6}$")


class RefreshRequest(RequestModel):
    """Mobile apps send the refresh token here. Browsers send it as a cookie."""

    refresh_token: SecretStr | None = Field(default=None, max_length=200)


class UserResponse(BaseModel):
    id: str
    email: str
    username: str | None
    name: str
    role: Role
    email_verified: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 (not a password)
    expires_in: int
    # Only filled in for mobile apps.
    refresh_token: str | None = None
