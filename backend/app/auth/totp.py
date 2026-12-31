"""Six-digit codes from an authenticator app (TOTP, RFC 6238)."""

import base64
import hashlib
import hmac
import secrets
import time

STEP_SECONDS = 30


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_code(secret: str, step: int) -> str:
    # The standard, and every authenticator app, uses SHA-1 here.
    digest = hmac.digest(base64.b32decode(secret), step.to_bytes(8, "big"), hashlib.sha1)
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def matching_step(secret: str, code: str) -> int | None:
    """Return the time step the code belongs to, allowing 30 seconds of clock difference."""
    now = int(time.time() // STEP_SECONDS)
    for step in (now, now - 1, now + 1):
        if hmac.compare_digest(totp_code(secret, step).encode(), code.encode()):
            return step
    return None
