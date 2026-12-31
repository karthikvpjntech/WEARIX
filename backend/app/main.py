import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError

from app.auth.router import router as auth_router
from app.config import settings
from app.errors import add_error_handlers

logger = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.mongo = None
    app.state.auth_store = None
    uri = settings.mongodb_uri.get_secret_value()
    if uri:
        app.state.mongo = AsyncMongoClient(uri, serverSelectionTimeoutMS=5000, tz_aware=True)
    else:
        logger.warning("MONGODB_URI is not set in .env; running without a database.")
    yield
    if app.state.mongo is not None:
        await app.state.mongo.close()


app = FastAPI(title="WEARIX API", version="0.1.0", lifespan=lifespan)
add_error_handlers(app)
app.include_router(auth_router)


@app.get("/health", tags=["health"])
async def health() -> dict[str, str]:
    """Report that the API is running."""
    return {"status": "ok"}


@app.get("/health/db", tags=["health"])
async def health_db(request: Request) -> dict[str, str]:
    """Report whether MongoDB can be reached."""
    client: AsyncMongoClient[dict[str, Any]] | None = request.app.state.mongo
    if client is None:
        raise HTTPException(503, "MONGODB_URI is not set in .env")
    try:
        await client.admin.command("ping")
    except PyMongoError as exc:
        logger.error("MongoDB ping failed: %s", type(exc).__name__)
        raise HTTPException(503, "Could not connect to MongoDB") from exc
    return {"status": "ok"}
