"""FastAPI application entrypoint."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import api
from .config import get_settings
from .database import init_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger(__name__)
_settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize the DB on startup."""
    await init_db()
    log.info("VAI.AI backend ready (db=%s)", _settings.database_url)
    yield
    # Task cancellation on shutdown.
    from .core.task_queue import task_runner

    task_runner.cancel("__all__")


def create_app() -> FastAPI:
    """Build the FastAPI app with all routers and middleware."""
    app = FastAPI(
        title=_settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Routers.
    app.include_router(api.scans.router)
    app.include_router(api.results.router)
    app.include_router(api.ai.router)
    app.include_router(api.reports.router)
    app.include_router(api.websocket.router)

    @app.get("/", tags=["health"])
    async def root() -> dict:
        return {
            "name": _settings.app_name,
            "version": "0.1.0",
            "status": "ok",
        }

    @app.get("/health", tags=["health"])
    async def health() -> dict:
        return {"status": "healthy", "llm_enabled": _settings.llm_api_key != ""}

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("backend.main:app", host=_settings.host, port=_settings.port, reload=True)
