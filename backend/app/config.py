from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ENV_FILE, extra="ignore")

    # Empty until the Atlas connection string is added to .env.
    mongodb_uri: SecretStr = SecretStr("")
    mongodb_database: str = "wearix"

    # Signs access tokens. Changing it makes every current access token invalid.
    jwt_secret: SecretStr = Field(min_length=32)
    access_token_minutes: int = 15
    refresh_token_days: int = 30

    # Staff and admins must also enter an authenticator code. Turn this on before launch.
    require_staff_mfa: bool = False


# jwt_secret comes from .env, which mypy cannot see.
settings = Settings()  # type: ignore[call-arg]
