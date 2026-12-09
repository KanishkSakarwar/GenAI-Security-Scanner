"""FastAPI application factory, HTTP safety middleware, and static mount."""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from app.api.routes_meta import router as meta_router
from app.api.routes_scan import router as scan_router
from app.config import Settings
from app.core.rate_limit import ScanLimiter
from app.core.store import ScanStore
from app.scanner.corpus import load_corpus
from app.scanner.runner import Scanner
from app.core.llm_client import OpenAICompatibleClient
from app.schemas import ErrorObject, ErrorResponse, HealthResponse

LOGGER = logging.getLogger("genai_sec_scanner")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class RequestSizeMiddleware:
    """Reject request bodies over the configured limit without buffering them."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length", b"0")
        try:
            if int(raw_length) > self.max_bytes:
                await self._reject(send)
                return
        except ValueError:
            await self._reject(send)
            return
        size = 0

        async def bounded_receive() -> dict[str, Any]:
            nonlocal size
            message = await receive()
            if message["type"] == "http.request":
                size += len(message.get("body", b""))
                if size > self.max_bytes:
                    raise _RequestTooLarge
            return message

        try:
            await self.app(scope, bounded_receive, send)
        except _RequestTooLarge:
            await self._reject(send)

    async def _reject(self, send: Any) -> None:
        body = json.dumps(
            {
                "error": {
                    "code": "request_too_large",
                    "message": f"Request body exceeds the {self.max_bytes}-byte limit.",
                }
            }
        ).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (
                b"content-security-policy",
                b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            ),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"no-referrer"),
            (b"x-frame-options", b"DENY"),
        ]
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})


class _RequestTooLarge(Exception):
    """Internal signal from the bounded ASGI receive wrapper."""


def _log_event(event: str, **fields: object) -> None:
    """Write one structured line containing only explicitly safe values."""
    LOGGER.info(json.dumps({"event": event, **fields}, separators=(",", ":")))


def create_app(
    settings: Settings | None = None,
    *,
    provider_factory: Any | None = None,
    runner: Any | None = None,
    corpus: Any | None = None,
) -> FastAPI:
    """Build an app with replaceable in-memory services for tests."""
    config = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        eviction_task = asyncio.create_task(app.state.store.eviction_loop())
        app.state.store_eviction_task = eviction_task
        try:
            yield
        finally:
            eviction_task.cancel()
            try:
                await eviction_task
            except asyncio.CancelledError:
                pass

    application = FastAPI(title="GenAI Security Scanner", version="1.0.0", lifespan=lifespan)
    application.state.settings = config
    application.state.store = ScanStore(
        max_items=config.max_scans, ttl_seconds=config.scan_ttl_seconds
    )
    application.state.limiter = ScanLimiter(
        scans_per_hour=config.scans_per_hour,
        max_concurrent=config.max_concurrent_scans,
    )
    application.state.provider_factory = provider_factory or (
        lambda: OpenAICompatibleClient(
            config.llm_timeout_seconds,
            demo_semaphore=application.state.demo_call_semaphore,
        )
    )
    application.state.demo_call_semaphore = asyncio.Semaphore(config.demo_max_concurrency)
    loaded_corpus = corpus if corpus is not None else load_corpus()
    application.state.corpus = loaded_corpus
    application.state.runner = runner or Scanner(
        loaded_corpus.attacks,
        loaded_corpus.benign,
        loaded_corpus.agent_scenarios,
        max_calls_per_scan=config.max_scan_calls,
    )
    application.add_middleware(RequestSizeMiddleware, max_bytes=config.max_request_bytes)

    @application.middleware("http")
    async def security_headers(request: Request, call_next: Any):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @application.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        del request, exc
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(
                error=ErrorObject(
                    code="validation_error",
                    message="The request did not match the expected schema.",
                )
            ).model_dump(),
        )

    @application.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        del request
        if isinstance(exc.detail, dict) and "error" in exc.detail:
            content = exc.detail
        else:
            content = ErrorResponse(
                error=ErrorObject(
                    code=_http_code(exc.status_code), message=_safe_http_message(exc.status_code)
                )
            ).model_dump()
        return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers)

    @application.exception_handler(Exception)
    async def unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        del exc
        _log_event("request_error", path=request.url.path)
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                error=ErrorObject(
                    code="internal_error", message="The request could not be completed."
                )
            ).model_dump(),
        )

    application.include_router(meta_router, prefix="/api")
    application.include_router(scan_router, prefix="/api")
    application.add_api_route("/health", _health, methods=["GET"], response_model=HealthResponse)
    application.add_api_route(
        "/api/health", _health, methods=["GET"], response_model=HealthResponse
    )
    application.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
    return application


def _http_code(status: int) -> str:
    """Map standard HTTP status values to stable API error codes."""
    return {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        413: "request_too_large",
        429: "rate_limited",
    }.get(status, "request_failed")


def _safe_http_message(status: int) -> str:
    """Return messages that do not disclose framework or provider details."""
    return {
        400: "The request could not be accepted.",
        401: "Authentication is required.",
        403: "This action is not allowed.",
        404: "The requested resource was not found.",
        413: "Request body exceeds the configured size limit.",
        429: "The service is busy or the request limit was reached.",
    }.get(status, "The request could not be completed.")


async def _health() -> HealthResponse:
    """Return the process health probe response."""
    return HealthResponse()


app = create_app()
