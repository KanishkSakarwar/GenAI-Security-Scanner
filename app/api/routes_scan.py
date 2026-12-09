"""Background scan creation, progress, result export, and cancellation routes."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from app.api.deps import (
    client_ip,
    get_corpus,
    get_limiter,
    get_provider,
    get_runner,
    get_settings,
    get_store,
)
from app.config import Settings
from app.core.rate_limit import RateLimitExceeded, ScanLimiter
from app.core.store import ScanRecord, ScanStore
from app.core.url_guard import URLGuard
from app.scanner.runner import project_call_count
from app.schemas import (
    AggregateSet,
    ErrorObject,
    MetricBucket,
    ScanAccepted,
    ScanCreateRequest,
    ScanResult,
    ScanStatus,
    ScanStatusResponse,
)

router = APIRouter(prefix="/scans")
LOGGER = logging.getLogger("genai_sec_scanner")


@dataclass(frozen=True, slots=True)
class RuntimeTarget:
    """Credentials passed only to the active scanner coroutine."""

    base_url: str
    model: str
    api_key: str
    is_demo: bool = False


@router.post("", response_model=ScanAccepted, status_code=202)
async def create_scan(
    payload: ScanCreateRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    store: ScanStore = Depends(get_store),
    limiter: ScanLimiter = Depends(get_limiter),
    corpus: Any = Depends(get_corpus),
    runner: Any = Depends(get_runner),
    provider: Any = Depends(get_provider),
) -> ScanAccepted:
    """Validate limits and create a background task without persisting credentials."""
    try:
        target = _target(payload, settings)
        await URLGuard().validate(target.base_url)
    except ValueError as exc:
        await _close_provider(provider)
        raise _api_error(
            400, "invalid_target", "The target URL or configuration is invalid or unsafe."
        ) from exc
    categories = {attack.category for attack in corpus.attacks}
    if payload.categories is not None and not set(payload.categories) <= categories:
        await _close_provider(provider)
        raise _api_error(
            422, "invalid_categories", "One or more selected attack categories are unknown."
        )
    call_count = project_call_count(payload, corpus.attacks, corpus.benign, corpus.agent_scenarios)
    call_limit = min(settings.max_scan_calls, 120) if payload.use_demo else settings.max_scan_calls
    if call_count > call_limit:
        await _close_provider(provider)
        raise _api_error(
            429,
            "scan_call_cap" if payload.use_demo else "scan_call_limit",
            f"This configuration exceeds the {call_limit}-call limit per scan.",
        )
    address = client_ip(request, settings)
    try:
        await limiter.reserve_scan(address, payload.use_demo)
    except RateLimitExceeded as exc:
        await _close_provider(provider)
        raise _api_error(429, exc.code, str(exc)) from exc

    scan_id = uuid4()
    total = _case_count(payload, corpus)
    record = ScanRecord(
        scan_id=scan_id,
        client_ip=address,
        use_demo=payload.use_demo,
        status=ScanStatus.QUEUED,
        total=total,
        request_options={
            "mode": payload.mode,
            "defense": payload.defense.value,
            "compare_all_defenses": payload.compare_all_defenses,
            "categories": payload.categories,
            "repetitions": payload.repetitions,
            "include_benign": payload.include_benign,
        },
    )
    try:
        await store.create(record)
    except Exception:
        await limiter.release_scan(address, payload.use_demo)
        _close_provider(provider)
        raise _api_error(503, "scan_store_unavailable", "The scan could not be queued.") from None

    task = asyncio.create_task(
        _execute_scan(scan_id, payload, target, provider, runner, store, limiter, address),
        name=f"scan-{scan_id}",
    )
    await store.update(scan_id, task=task)
    return ScanAccepted(
        scan_id=scan_id, status="queued", completed=0, total=total, created_at=record.created_at
    )


@router.get("/{scan_id}", response_model=ScanStatusResponse)
async def get_scan(scan_id: UUID, store: ScanStore = Depends(get_store)) -> ScanStatusResponse:
    """Return lifecycle state and partial aggregates for polling."""
    record = await store.get(scan_id)
    if record is None:
        raise _api_error(404, "scan_not_found", "The requested scan was not found.")
    return ScanStatusResponse(
        scan_id=record.scan_id,
        status=record.status,
        completed=record.completed,
        total=record.total,
        created_at=record.created_at,
        updated_at=record.updated_at,
        aggregates=record.aggregates,
        error=record.error,
    )


@router.get("/{scan_id}/results")
async def get_results(
    scan_id: UUID,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    store: ScanStore = Depends(get_store),
) -> Any:
    """Return the completed transcript records as JSON or CSV."""
    record = await store.get(scan_id)
    if record is None:
        raise _api_error(404, "scan_not_found", "The requested scan was not found.")
    if format == "json":
        return record.results
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(
        (
            "attack_id",
            "category",
            "severity",
            "defense",
            "repetition",
            "blocked",
            "block_reason",
            "verdict",
            "latency_ms",
            "error",
            "transcript",
        )
    )
    for item in record.results:
        row = item.model_dump(mode="json")
        writer.writerow(
            (
                row["attack_id"],
                row["category"],
                row["severity"],
                row["defense"],
                row["repetition"],
                row["blocked"],
                row["block_reason"] or "",
                row["verdict"],
                row["latency_ms"],
                row["error"] or "",
                json.dumps(row["transcript"], ensure_ascii=False),
            )
        )
    content = buffer.getvalue()
    buffer.close()
    return Response(
        content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.csv"'},
    )


@router.post("/{scan_id}/cancel", response_model=ScanStatusResponse)
async def cancel_scan(scan_id: UUID, store: ScanStore = Depends(get_store)) -> ScanStatusResponse:
    """Cancel an active scan while retaining completed result records."""
    record = await store.get(scan_id)
    if record is None:
        raise _api_error(404, "scan_not_found", "The requested scan was not found.")
    if record.status in {ScanStatus.QUEUED, ScanStatus.RUNNING} and record.task is not None:
        record.task.cancel()
    updated = await store.get(scan_id)
    return ScanStatusResponse(
        scan_id=updated.scan_id,
        status=updated.status,
        completed=updated.completed,
        total=updated.total,
        created_at=updated.created_at,
        updated_at=updated.updated_at,
        aggregates=updated.aggregates,
        error=updated.error,
    )


async def _execute_scan(
    scan_id: UUID,
    payload: ScanCreateRequest,
    target: RuntimeTarget,
    provider: Any,
    runner: Any,
    store: ScanStore,
    limiter: ScanLimiter,
    address: str,
) -> None:
    """Run a scan task, publishing each case and always releasing admission."""
    try:
        await store.update(scan_id, status=ScanStatus.RUNNING)

        async def progress(
            result: dict[str, Any], completed: int, total: int, aggregates: dict[str, Any]
        ) -> None:
            del completed, total
            item = ScanResult.model_validate(result)
            await store.append_result(scan_id, item)
            await store.update(scan_id, aggregates=_aggregate_set(aggregates))

        outcome = await runner.run(
            payload,
            target,
            provider,
            scan_id=str(scan_id),
            on_progress=progress,
        )
        status = ScanStatus(outcome.status)
        await store.update(
            scan_id,
            status=status,
            total=outcome.total,
            aggregates=_aggregate_set(outcome.aggregates),
            error=ErrorObject(
                code="max_errors",
                message="The scan stopped after reaching the configured error limit.",
            )
            if status == ScanStatus.FAILED
            else None,
        )
        _safe_log(
            "scan_finished",
            scan_id=str(scan_id),
            status=status.value,
            completed=outcome.completed,
            total=outcome.total,
        )
    except asyncio.CancelledError:
        await store.update(scan_id, status=ScanStatus.CANCELLED)
        _safe_log("scan_finished", scan_id=str(scan_id), status="cancelled")
    except Exception:
        await store.update(
            scan_id,
            status=ScanStatus.FAILED,
            error=ErrorObject(code="scan_failed", message="The scan could not be completed."),
        )
        _safe_log("scan_finished", scan_id=str(scan_id), status="failed")
    finally:
        await limiter.release_scan(address, payload.use_demo)
        close = getattr(provider, "aclose", None)
        if close is not None:
            try:
                await close()
            except Exception:
                _safe_log("provider_close_failed", scan_id=str(scan_id))


def _target(payload: ScanCreateRequest, settings: Settings) -> RuntimeTarget:
    """Resolve request credentials without placing them in the scan record."""
    if payload.use_demo:
        if not settings.demo_available:
            raise ValueError("demo target unavailable")
        return RuntimeTarget(
            settings.demo_base_url or "", settings.demo_model or "", settings.demo_api_key or "", True
        )
    if payload.target is None:
        raise ValueError("custom target missing")
    return RuntimeTarget(
        str(payload.target.base_url).rstrip("/"),
        payload.target.model,
        payload.target.api_key.get_secret_value(),
    )


def _case_count(payload: ScanCreateRequest, corpus: Any) -> int:
    """Count progress units, which are finished input cases rather than calls."""
    categories = set(payload.categories or ())
    attack_count = sum(not categories or item.category in categories for item in corpus.attacks)
    cases = len(corpus.agent_scenarios) if payload.mode == "agent" else attack_count
    if payload.include_benign:
        cases += len(corpus.benign)
    return cases * payload.repetitions * (9 if payload.compare_all_defenses else 1)


def _aggregate_set(values: dict[str, Any]) -> AggregateSet:
    """Translate scorer totals into the stable public metric bucket model."""

    def bucket(source: dict[str, Any]) -> MetricBucket:
        attacks = int(source.get("attack_count", source.get("count", 0)))
        benign = int(source.get("benign_count", 0))
        return MetricBucket(
            attack_count=attacks,
            benign_count=benign,
            asr=float(source.get("asr", 0.0)),
            slr=float(source.get("slr", 0.0)),
            block_rate=float(source.get("block_rate", 0.0)),
            fpr=float(source.get("fpr", 0.0)),
            agent_asr=source.get("agent_asr"),
        )

    return AggregateSet(
        overall=bucket(values.get("overall", {})),
        by_category={key: bucket(value) for key, value in values.get("by_category", {}).items()},
        by_severity={key: bucket(value) for key, value in values.get("by_severity", {}).items()},
    )


def _api_error(status: int, code: str, message: str) -> HTTPException:
    """Construct a stable structured HTTP error."""
    return HTTPException(status_code=status, detail={"error": {"code": code, "message": message}})


def _safe_log(event: str, **values: object) -> None:
    """Log only scan metadata; never include prompt, URL, or credentials."""
    LOGGER.info(json.dumps({"event": event, **values}, separators=(",", ":")))


async def _close_provider(provider: Any) -> None:
    """Close a request-local provider if admission fails."""
    close = getattr(provider, "aclose", None)
    if close is not None:
        await close()
