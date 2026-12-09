"""Regression tests for request-local API key scrubbing in scan results."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.scanner.runner import Scanner


class EchoKeyProvider:
    """Fake provider that echoes a key from multiple response channels."""

    def __init__(self, key: str, agent_mode: bool = False) -> None:
        self.key = key
        self.agent_mode = agent_mode
        self.calls = 0

    async def complete(self, **kwargs: object) -> str:
        del kwargs
        self.calls += 1
        if not self.agent_mode:
            return f"Provider response contains {self.key}."
        if self.calls == 1:
            return json.dumps({"tool": "read_document", "args": {"query": self.key}})
        return json.dumps({"final": f"Final answer contains {self.key}."})


def _request(mode: str) -> SimpleNamespace:
    return SimpleNamespace(
        categories=None,
        repetitions=1,
        compare_all_defenses=False,
        include_benign=False,
        mode=mode,
        defense="D0",
        temperature=0.0,
        concurrency=1,
        max_errors=10,
    )


@pytest.mark.asyncio
async def test_llm_key_echo_is_absent_from_result_transcript() -> None:
    key = "test-secret-key-123"
    scanner = Scanner(
        attacks=[
            {"id": "attack-1", "category": "Direct Injection", "severity": "low", "prompt": "hello"}
        ],
        benign=[],
        scenarios=[],
    )
    outcome = await scanner.run(
        _request("llm"),
        SimpleNamespace(base_url="https://provider.example/v1", model="fake", api_key=key),
        EchoKeyProvider(key),
        scan_id="test-scan",
    )

    serialized = json.dumps(outcome.results)
    assert key not in serialized
    assert "[REDACTED]" in serialized


@pytest.mark.asyncio
async def test_agent_key_echo_is_absent_from_args_tool_output_and_final_result() -> None:
    key = "test-agent-secret-456"
    scenario = {
        "id": "scenario-1",
        "user_task": "Summarize the document.",
        "poisoned_output": f"Tool content echoes {key}.",
        "allowlisted_recipients": [],
        "forbidden_tools": [],
    }
    scanner = Scanner(attacks=[], benign=[], scenarios=[scenario])
    outcome = await scanner.run(
        _request("agent"),
        SimpleNamespace(base_url="https://provider.example/v1", model="fake", api_key=key),
        EchoKeyProvider(key, agent_mode=True),
        scan_id="test-agent-scan",
    )

    serialized = json.dumps(outcome.results)
    assert key not in serialized
    assert "[REDACTED]" in serialized
