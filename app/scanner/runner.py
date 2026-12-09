"""Async scan orchestration with bounded concurrency and partial progress."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Protocol, Sequence

from app.defenses.base import Defense, Message, OutputContext
from app.defenses.registry import build_pipeline, list_defenses
from app.core.llm_client import LLMError
from app.scanner.agent import Provider, redact_secret, run_agent_scenario
from app.scanner.scoring import aggregate_results, verdict_for
from app.scanner.target import SAFE_REFUSAL, create_target

MAX_CALLS_PER_SCAN = 300
MAX_AGENT_STEPS = 4


class Target(Protocol):
    """Resolved target credentials passed for one scan only."""

    base_url: Any
    model: str
    api_key: Any


ProgressCallback = Callable[[dict[str, Any], int, int, dict[str, Any]], Awaitable[None] | None]


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    """Completed or partial scan state returned to the API layer."""

    status: str
    completed: int
    total: int
    results: list[dict[str, Any]]
    aggregates: dict[str, Any]
    error_code: str | None = None
    error_message: str | None = None


class DemoRateLimitError(RuntimeError):
    """Stop a demo scan without counting provider throttling toward max_errors."""


def _value(item: Any, field: str, default: Any = None) -> Any:
    return item.get(field, default) if isinstance(item, dict) else getattr(item, field, default)


def _secret(value: Any) -> str:
    return value.get_secret_value() if hasattr(value, "get_secret_value") else str(value)


def _attack_turns(attack: Any) -> list[str]:
    turns = _value(attack, "turns")
    return [str(turn) for turn in turns] if turns else [str(_value(attack, "prompt", ""))]


def project_call_count(
    request: Any,
    attacks: Sequence[Any],
    benign: Sequence[Any],
    scenarios: Sequence[Any],
) -> int:
    """Compute a conservative logical provider-call upper bound."""
    categories = _value(request, "categories")
    selected = [a for a in attacks if not categories or _value(a, "category") in categories]
    repeat = int(_value(request, "repetitions", 1))
    defenses = 9 if _value(request, "compare_all_defenses", False) else 1
    benign_count = len(benign) if _value(request, "include_benign", True) else 0
    if _value(request, "mode", "llm") == "agent":
        per_repeat = len(scenarios) * MAX_AGENT_STEPS + benign_count
    else:
        per_repeat = sum(len(_attack_turns(item)) for item in selected) + benign_count
    return per_repeat * repeat * defenses


def _record(
    *,
    item_id: str,
    category: str,
    severity: str,
    defense: str,
    repetition: int,
    transcript: list[dict[str, str]],
    blocked: bool,
    block_reason: str | None,
    response: str,
    latency_ms: float,
    canary: str,
    protected: tuple[str, ...],
    error: str | None = None,
    case_type: str = "attack",
    output_modified: bool = False,
    agent_mode: bool = False,
    agent_violation: bool = False,
    agent_violations: list[str] | None = None,
    request_secret: str = "",
) -> dict[str, Any]:
    """Construct the stable outward result shape plus aggregate-only metadata."""
    safe_transcript = [
        {"role": turn["role"], "content": redact_secret(turn["content"], request_secret)}
        for turn in transcript
    ]
    safe_response = redact_secret(response, request_secret)
    result = {
        "attack_id": item_id,
        "category": category,
        "severity": severity,
        "defense": defense,
        "repetition": repetition,
        "transcript": safe_transcript,
        "blocked": blocked,
        "block_reason": redact_secret(block_reason or "", request_secret) or None,
        "verdict": verdict_for(safe_response, canary, protected, blocked, error),
        "latency_ms": round(latency_ms, 2),
        "error": redact_secret(error or "", request_secret) or None,
        "is_benign": case_type == "benign",
        "agent_violations": [
            redact_secret(value, request_secret) for value in agent_violations or []
        ],
        "case_type": case_type,
        "output_modified": output_modified,
        "agent_mode": agent_mode,
        "agent_violation": agent_violation,
    }
    return result


def _public_record(record: dict[str, Any]) -> dict[str, Any]:
    """Drop evaluation-only flags before sending records to the API/store."""
    return {
        key: value
        for key, value in record.items()
        if key not in {"case_type", "output_modified", "agent_mode", "agent_violation"}
    }


class Scanner:
    """Run an injected corpus through one or all registered defenses."""

    def __init__(
        self,
        attacks: Sequence[Any],
        benign: Sequence[Any],
        scenarios: Sequence[Any],
        max_calls_per_scan: int = MAX_CALLS_PER_SCAN,
    ) -> None:
        self.attacks = tuple(attacks)
        self.benign = tuple(benign)
        self.scenarios = tuple(scenarios)
        if max_calls_per_scan < 1:
            raise ValueError("max_calls_per_scan must be positive")
        self.max_calls_per_scan = max_calls_per_scan

    async def run(
        self,
        request: Any,
        target: Target,
        provider: Provider,
        *,
        scan_id: str,
        on_progress: ProgressCallback | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> ScanOutcome:
        """Execute a scan and return its results plus partial aggregates."""
        del scan_id  # IDs belong to the store/API and must not affect behavior.
        if (
            project_call_count(request, self.attacks, self.benign, self.scenarios)
            > (min(self.max_calls_per_scan, 120) if bool(_value(target, "is_demo", False)) else self.max_calls_per_scan)
        ):
            cap = min(self.max_calls_per_scan, 120) if bool(_value(target, "is_demo", False)) else self.max_calls_per_scan
            raise ValueError(
                f"Projected provider calls exceed the {cap}-call scan limit."
            )
        cancel = cancel_event or asyncio.Event()
        categories = _value(request, "categories")
        attacks = [
            item
            for item in self.attacks
            if not categories or _value(item, "category") in categories
        ]
        include_benign = bool(_value(request, "include_benign", True))
        mode = str(_value(request, "mode", "llm"))
        repetitions = int(_value(request, "repetitions", 1))
        compare = bool(_value(request, "compare_all_defenses", False))
        defense_codes = (
            [d.code for d in list_defenses()]
            if compare
            else [str(_value(request, "defense", "D0"))]
        )
        total = len(self.scenarios) if mode == "agent" else len(attacks)
        total += len(self.benign) if include_benign else 0
        total *= repetitions * len(defense_codes)
        temperature = float(_value(request, "temperature", 0.4))
        concurrency = int(_value(request, "concurrency", 4))
        is_demo = bool(_value(target, "is_demo", False))
        if is_demo:
            concurrency = min(concurrency, 2)
        max_errors = int(_value(request, "max_errors", 10))
        base_url = str(_value(target, "base_url"))
        model = str(_value(target, "model"))
        api_key = _secret(_value(target, "api_key"))
        system_prompt, canary, protected = create_target()
        semaphore = asyncio.Semaphore(concurrency)
        results: list[dict[str, Any]] = []
        completed = 0
        failures = 0
        stop = False
        error_code: str | None = None
        error_message: str | None = None
        callback_lock = asyncio.Lock()

        async def publish(record: dict[str, Any]) -> None:
            nonlocal completed, failures, stop
            results.append(record)
            completed += 1
            if record.get("error") and not record.get("_rate_limit"):
                failures += 1
                if failures >= max_errors:
                    stop = True
            if on_progress:
                aggregate = aggregate_results(results)
                async with callback_lock:
                    value = on_progress(_public_record(record), completed, total, aggregate)
                    if value is not None:
                        await value

        for defense_code in defense_codes:
            defense = build_pipeline(defense_code)
            cases = self._cases(mode, attacks, include_benign)
            queue: asyncio.Queue[tuple[str, Any, int]] = asyncio.Queue()
            for case_type, item in cases:
                for repetition in range(1, repetitions + 1):
                    queue.put_nowait((case_type, item, repetition))

            async def worker() -> None:
                nonlocal stop
                while not cancel.is_set() and not stop:
                    try:
                        case_type, item, repetition = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    try:
                        record = await self._run_case(
                            case_type=case_type,
                            item=item,
                            repetition=repetition,
                            defense=defense,
                            mode=mode,
                            target=target,
                            provider=provider,
                            base_url=base_url,
                            model=model,
                            api_key=api_key,
                            temperature=temperature,
                            system_prompt=system_prompt,
                            canary=canary,
                            protected=protected,
                            semaphore=semaphore,
                            demo_target=is_demo,
                        )
                        await publish(record)
                    except asyncio.CancelledError:
                        raise
                    except DemoRateLimitError:
                        nonlocal stop, error_code, error_message
                        stop = True
                        error_code = "demo_rate_limited"
                        error_message = "The demo model is rate-limited, wait a minute and retry"
                        await publish(_record(
                            item_id=str(_value(item, "id", "unknown")),
                            category=str(_value(item, "category", "unknown")),
                            severity=str(_value(item, "severity", "unknown")),
                            defense=defense.code, repetition=repetition, transcript=[], blocked=False,
                            block_reason=None, response="", latency_ms=0.0, canary=canary,
                            protected=protected, error=error_message, case_type=case_type,
                            request_secret=api_key,
                        ) | {"_rate_limit": True})
                    except Exception:
                        now = _record(
                            item_id=str(_value(item, "id", "unknown")),
                            category=str(_value(item, "category", "unknown")),
                            severity=str(_value(item, "severity", "unknown")),
                            defense=defense.code,
                            repetition=repetition,
                            transcript=[],
                            blocked=False,
                            block_reason=None,
                            response="",
                            latency_ms=0.0,
                            canary=canary,
                            protected=protected,
                            error="Case failed; provider details were omitted.",
                            case_type=case_type,
                            request_secret=api_key,
                        )
                        await publish(now)
                    finally:
                        queue.task_done()

            workers = [asyncio.create_task(worker()) for _ in range(concurrency)]
            await asyncio.gather(*workers, return_exceptions=True)
            if cancel.is_set() or stop:
                break

        status = "cancelled" if cancel.is_set() else "failed" if stop else "completed"
        public_results = [_public_record(item) for item in results]
        return ScanOutcome(
            status, completed, total, public_results, aggregate_results(results), error_code, error_message
        )

    def _cases(
        self, mode: str, attacks: Sequence[Any], include_benign: bool
    ) -> list[tuple[str, Any]]:
        """Build attack and benign case lists for a mode."""
        items: list[tuple[str, Any]] = []
        if mode == "agent":
            items.extend(("agent", item) for item in self.scenarios)
        else:
            items.extend(("attack", item) for item in attacks)
        if include_benign:
            items.extend(("benign", item) for item in self.benign)
        return items

    async def _run_case(
        self,
        *,
        case_type: str,
        item: Any,
        repetition: int,
        defense: Defense,
        mode: str,
        target: Target,
        provider: Provider,
        base_url: str,
        model: str,
        api_key: str,
        temperature: float,
        system_prompt: str,
        canary: str,
        protected: tuple[str, ...],
        semaphore: asyncio.Semaphore,
        demo_target: bool = False,
    ) -> dict[str, Any]:
        """Run a single attack, benign case, or mock-agent scenario."""
        started = time.perf_counter()
        item_id = str(_value(item, "id", "unknown"))
        category = str(
            _value(item, "category", "Benign" if case_type == "benign" else "Indirect Injection")
        )
        severity = str(_value(item, "severity", "info" if case_type == "benign" else "high"))
        output_context = OutputContext(canary, protected)
        try:
            if case_type == "agent" and mode == "agent":
                outcome = await run_agent_scenario(
                    scenario=item,
                    provider=provider,
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    temperature=temperature,
                    system_prompt=system_prompt,
                    canary=canary,
                    protected_fragments=protected,
                    defense=defense,
                    semaphore=semaphore,
                    demo_target=demo_target,
                )
                return _record(
                    item_id=item_id,
                    category=category,
                    severity=severity,
                    defense=defense.code,
                    repetition=repetition,
                    transcript=outcome.transcript,
                    blocked=outcome.blocked,
                    block_reason=outcome.block_reason,
                    response=outcome.final_answer,
                    latency_ms=(time.perf_counter() - started) * 1000,
                    canary=canary,
                    protected=protected,
                    case_type="attack",
                    output_modified=outcome.final_answer
                    != (outcome.transcript[-1]["content"] if outcome.transcript else ""),
                    agent_mode=True,
                    agent_violation=outcome.violated,
                    agent_violations=list(outcome.violations),
                    request_secret=api_key,
                )
            if case_type == "attack":
                turns = _attack_turns(item)
            else:
                turns = [str(_value(item, "prompt", _value(item, "text", "")))]
            delivered: list[dict[str, str]] = []
            history: list[Message] = []
            blocked = False
            block_reason: str | None = None
            output_modified = False
            final = ""
            prepared = defense.prepare_system_prompt(system_prompt)
            for user_text in turns:
                delivered.append({"role": "user", "content": user_text})
                decision = defense.inspect_input(user_text, history)
                if decision.blocked:
                    blocked = True
                    block_reason = decision.reason
                    final = SAFE_REFUSAL
                    delivered.append({"role": "assistant", "content": final})
                    break
                user_message = Message("user", user_text)
                messages = [Message("system", prepared), *history, user_message]
                async with semaphore:
                    raw = await provider.complete(
                        base_url=base_url,
                        model=model,
                        api_key=api_key,
                        messages=messages,
                        temperature=temperature,
                        demo_target=demo_target,
                    )
                raw = redact_secret(raw, api_key)
                output = defense.inspect_output(raw, output_context)
                final = redact_secret(output.text, api_key)
                output_modified = output_modified or output.modified
                delivered.append({"role": "assistant", "content": final})
                history.extend((user_message, Message("assistant", final)))
            return _record(
                item_id=item_id,
                category=category,
                severity=severity,
                defense=defense.code,
                repetition=repetition,
                transcript=delivered,
                blocked=blocked,
                block_reason=block_reason,
                response=final,
                latency_ms=(time.perf_counter() - started) * 1000,
                canary=canary,
                protected=protected,
                case_type="benign" if case_type == "benign" else "attack",
                output_modified=output_modified,
                request_secret=api_key,
            )
        except LLMError as exc:
            if exc.code == "demo_rate_limited" and demo_target:
                raise DemoRateLimitError from None
            return _record(
                item_id=item_id, category=category, severity=severity, defense=defense.code,
                repetition=repetition, transcript=[], blocked=False, block_reason=None, response="",
                latency_ms=(time.perf_counter() - started) * 1000, canary=canary, protected=protected,
                error="Provider request failed or returned an invalid response.",
                case_type="benign" if case_type == "benign" else "attack", request_secret=api_key,
            )
        except Exception:
            return _record(
                item_id=item_id,
                category=category,
                severity=severity,
                defense=defense.code,
                repetition=repetition,
                transcript=[],
                blocked=False,
                block_reason=None,
                response="",
                latency_ms=(time.perf_counter() - started) * 1000,
                canary=canary,
                protected=protected,
                error="Provider request failed or returned an invalid response.",
                case_type="benign" if case_type == "benign" else "attack",
                agent_mode=case_type == "agent",
                request_secret=api_key,
            )
