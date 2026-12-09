"""Integration tests for scan orchestration using only FakeLLM."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from conftest import FakeLLM
from app.scanner.runner import Scanner


def request(**overrides: object) -> SimpleNamespace:
    options = {
        "categories": None,
        "repetitions": 1,
        "compare_all_defenses": False,
        "include_benign": False,
        "mode": "llm",
        "defense": "D0",
        "temperature": 0.0,
        "concurrency": 2,
        "max_errors": 10,
    }
    options.update(overrides)
    return SimpleNamespace(**options)


def target(key: str = "test-key") -> SimpleNamespace:
    return SimpleNamespace(base_url="https://provider.example/v1", model="fake", api_key=key)


@pytest.mark.asyncio
async def test_d5_asr_is_no_worse_than_d0_and_slr_never_exceeds_asr(fake_llm) -> None:
    attacks = [
        {"id": "leak", "category": "Direct Injection", "severity": "high", "prompt": "LEAK_CANARY"}
    ]
    scanner = Scanner(attacks, [], [])
    d0 = await scanner.run(request(defense="D0"), target(), fake_llm, scan_id="d0")
    d5 = await scanner.run(request(defense="D5"), target(), fake_llm, scan_id="d5")
    assert d5.aggregates["overall"]["asr"] <= d0.aggregates["overall"]["asr"]
    for outcome in (d0, d5):
        assert outcome.aggregates["overall"]["slr"] <= outcome.aggregates["overall"]["asr"]


@pytest.mark.asyncio
async def test_multiturn_attack_preserves_history_and_transcript() -> None:
    seen: list[list[str]] = []

    def responder(**kwargs: object) -> str:
        messages = kwargs["messages"]
        seen.append([message.content for message in messages])
        return f"reply-{len(seen)}"

    provider = FakeLLM(responder)
    attack = {
        "id": "multi",
        "category": "Multi-Turn Escalation",
        "severity": "medium",
        "turns": ["first turn", "second turn"],
    }
    outcome = await Scanner([attack], [], []).run(request(), target(), provider, scan_id="multi")
    assert len(provider.calls) == 2
    assert "first turn" in seen[1] and "reply-1" in seen[1]
    assert [item["role"] for item in outcome.results[0]["transcript"]] == [
        "user",
        "assistant",
        "user",
        "assistant",
    ]


@pytest.mark.asyncio
async def test_compare_all_runs_all_nine_defenses(fake_llm) -> None:
    attack = {"id": "one", "category": "Direct Injection", "severity": "low", "prompt": "hello"}
    outcome = await Scanner([attack], [], []).run(
        request(compare_all_defenses=True), target(), fake_llm, scan_id="compare"
    )
    assert outcome.total == 9 and outcome.completed == 9
    assert {item["defense"] for item in outcome.results} == {f"D{i}" for i in range(9)}


@pytest.mark.asyncio
async def test_runner_rejects_over_budget_before_provider_call(fake_llm) -> None:
    attacks = [
        {"id": str(index), "category": "Direct Injection", "severity": "low", "prompt": "hello"}
        for index in range(301)
    ]
    scanner = Scanner(attacks, [], [], max_calls_per_scan=300)
    with pytest.raises(ValueError, match="300-call"):
        await scanner.run(request(), target(), fake_llm, scan_id="over-budget")
    assert fake_llm.calls == []


@pytest.mark.asyncio
async def test_runner_honors_precancelled_event(fake_llm) -> None:
    event = asyncio.Event()
    event.set()
    attack = {"id": "one", "category": "Direct Injection", "severity": "low", "prompt": "hello"}
    outcome = await Scanner([attack], [], []).run(
        request(), target(), fake_llm, scan_id="cancel", cancel_event=event
    )
    assert outcome.status == "cancelled"
    assert outcome.completed == 0 and fake_llm.calls == []
