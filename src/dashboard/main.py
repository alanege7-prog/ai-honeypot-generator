"""FastAPI dashboard app: read-only API with API key authentication."""
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from src.logger.reader import EventReader
from .routers import health
from .routers import sessions as sessions_router
from .routers import commands as commands_router


def create_app(db_path: str, api_key: str) -> FastAPI:
    app = FastAPI(title="Honeypot Dashboard", docs_url=None, redoc_url=None)
    reader = EventReader(db_path)

    @app.middleware("http")
    async def api_key_middleware(request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)
        key = request.headers.get("X-API-Key")
        if key != api_key:
            return JSONResponse(status_code=401, content={"detail": "Invalid API key"})
        return await call_next(request)

    app.include_router(health.router)
    app.include_router(sessions_router.router(reader))
    app.include_router(commands_router.router(reader))

    return app


if __name__ == "__main__":
    from src.config import API_KEY, DB_PATH, DASHBOARD_HOST, DASHBOARD_PORT
    app = create_app(db_path=DB_PATH, api_key=API_KEY)
    uvicorn.run(app, host=DASHBOARD_HOST, port=DASHBOARD_PORT)
