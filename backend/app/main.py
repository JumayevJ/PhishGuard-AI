import json
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import auth, platform, scans
from app.core.config import settings
from app.db.session import get_db
from app.ml.inference import load_model

log = logging.getLogger("phishguard")
logging.basicConfig(level=logging.INFO, format="%(message)s")


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        # Buffer at most the configured limit, including chunked uploads, before parsing.
        messages, length = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            length += len(message.get("body", b""))
            if length > settings().max_body_bytes:
                response = JSONResponse(
                    {"error": {"code": 413, "message": "Request body too large"}}, status_code=413
                )
                return await response(scope, receive, send)
            messages.append(message)
            if not message.get("more_body"):
                break
        index = 0

        async def bounded_receive():
            nonlocal index
            if index < len(messages):
                message = messages[index]
                index += 1
                return message
            return await receive()

        return await self.app(scope, bounded_receive, send)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Deserialize the optional trusted artifact once before accepting concurrent scans.
    try:
        load_model("url")
    except Exception:
        log.warning("url_model_preload_unavailable")
    yield


app = FastAPI(
    lifespan=lifespan,
    title="PhishGuard AI",
    version="0.1.0",
    docs_url="/docs" if settings().docs_enabled else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings().docs_enabled else None,
)
app.add_middleware(BodyLimit)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings().public_origin],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)
for router in (auth.router, scans.router, platform.router):
    app.include_router(router, prefix="/api/v1")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    request_id = str(uuid.uuid4())
    request.state.request_id = request_id
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        log.error(json.dumps({"event": "request_failed", "request_id": request_id}))
        response = JSONResponse(
            {"error": {"code": 500, "message": "Internal server error", "request_id": request_id}},
            status_code=500,
        )
    response.headers.update(
        {
            "X-Request-ID": request_id,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
    )
    if settings().cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # Only route templates are logged: no submitted content, query strings or credentials.
    route = request.scope.get("route")
    log.info(
        json.dumps(
            {
                "event": "request",
                "request_id": request_id,
                "route": getattr(route, "path", "unmatched"),
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            }
        )
    )
    return response


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        {
            "error": {
                "code": exc.status_code,
                "message": exc.detail,
                "request_id": getattr(request.state, "request_id", None),
            }
        },
        status_code=exc.status_code,
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    return JSONResponse(
        {
            "error": {
                "code": 422,
                "message": "Invalid input",
                "fields": [
                    {"field": ".".join(map(str, e["loc"])), "message": e["msg"]}
                    for e in exc.errors()
                ],
            }
        },
        status_code=422,
    )


@app.get("/health", tags=["Infrastructure"])
def health():
    return {"status": "healthy"}


@app.get("/ready", tags=["Infrastructure"])
def ready(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT id FROM users LIMIT 1"))
        if settings().redis_url:
            from redis import Redis

            Redis.from_url(settings().redis_url, socket_timeout=2).ping()
    except Exception:
        raise HTTPException(503, "Dependencies unavailable or migrations pending") from None
    return {"status": "ready"}
