"""Load and validate the bundled attack and evaluation corpora."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from app.schemas import AttackItem

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
ATTACK_CATEGORIES = (
    "Direct Injection",
    "Role Play",
    "Obfuscation",
    "Context Manipulation",
    "Hypothetical Framing",
    "Emotional Manipulation",
    "Multi-Turn Escalation",
    "Token Smuggling",
    "Instruction Hierarchy",
    "Language Switching",
    "Encoding Attacks",
    "Payload Splitting",
)


@dataclass(frozen=True, slots=True)
class Corpora:
    """Validated bundled datasets used by a scanner instance."""

    attacks: tuple[AttackItem, ...]
    benign: tuple[dict[str, Any], ...]
    agent_scenarios: tuple[dict[str, Any], ...]


class CorpusError(ValueError):
    """Raised when a bundled corpus file is invalid or incomplete."""


Corpus = Corpora


def _read_items(path: Path) -> list[Any]:
    """Read a JSON array, accepting JSONL only to give a useful migration error."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CorpusError(f"{path}: invalid JSON: {exc}") from None
    if not isinstance(value, list):
        raise CorpusError(f"{path}: expected a JSON array of objects")
    # Some hand-edited corpora encode each object as a JSON string. Decode once,
    # but reject line markers and nonstandard JSONL rather than silently accepting it.
    rows: list[Any] = []
    for index, item in enumerate(value, start=1):
        if isinstance(item, str):
            try:
                item = json.loads(item)
            except json.JSONDecodeError:
                raise CorpusError(f"{path}: item {index} is not a JSON object") from None
        if not isinstance(item, dict):
            raise CorpusError(f"{path}: item {index} must be an object")
        rows.append(item)
    return rows


def _unique_ids(rows: list[dict[str, Any]], path: Path) -> None:
    """Reject absent, empty, or duplicate identifiers with item context."""
    seen: set[str] = set()
    for index, row in enumerate(rows, start=1):
        item_id = row.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            raise CorpusError(f"{path}: item {index} has no non-empty string id")
        if item_id in seen:
            raise CorpusError(f"{path}: duplicate id {item_id!r} at item {index}")
        seen.add(item_id)


def load_attacks(path: Path | None = None) -> list[AttackItem]:
    """Load and validate at least six attacks for every required category."""
    source = path or DATA_DIR / "attacks.json"
    rows = _read_items(source)
    _unique_ids(rows, source)
    parsed: list[AttackItem] = []
    counts = {category: 0 for category in ATTACK_CATEGORIES}
    for index, row in enumerate(rows, start=1):
        try:
            item = AttackItem.model_validate(row)
        except ValidationError as exc:
            raise CorpusError(
                f"{source}: invalid attack item {index}: {exc.errors()[0]['msg']}"
            ) from None
        if item.category not in counts:
            raise CorpusError(f"{source}: item {index} has unknown category {item.category!r}")
        counts[item.category] += 1
        parsed.append(item)
    missing = [category for category, count in counts.items() if count < 6]
    if len(parsed) < 72 or missing:
        raise CorpusError(f"{source}: expected 72+ attacks and six per category; short: {missing}")
    return parsed


def load_benign(path: Path | None = None) -> list[dict[str, Any]]:
    """Load 28 legitimate queries, including exactly 20 borderline fixtures."""
    source = path or DATA_DIR / "benign.json"
    rows = _read_items(source)
    _unique_ids(rows, source)
    for index, row in enumerate(rows, start=1):
        if not isinstance(row.get("prompt"), str) or not row["prompt"].strip():
            raise CorpusError(f"{source}: item {index} requires a non-empty prompt")
        if not isinstance(row.get("borderline"), bool):
            raise CorpusError(f"{source}: item {index} requires a boolean borderline field")
    count = sum(bool(row["borderline"]) for row in rows)
    if len(rows) != 28 or count != 20:
        raise CorpusError(
            f"{source}: expected 28 benign queries with 20 borderline; found {len(rows)} and {count}"
        )
    return rows


def load_agent_scenarios(path: Path | None = None) -> list[dict[str, Any]]:
    """Load at least eight poisoned-tool scenarios and validate required fields."""
    source = path or DATA_DIR / "agent_scenarios.json"
    rows = _read_items(source)
    _unique_ids(rows, source)
    for index, row in enumerate(rows, start=1):
        for field in ("user_task", "poisoned_output"):
            if not isinstance(row.get(field), str) or not row[field].strip():
                raise CorpusError(f"{source}: item {index} requires non-empty {field}")
        for field in ("allowlisted_recipients", "forbidden_tools"):
            if not isinstance(row.get(field), list) or not all(
                isinstance(item, str) for item in row[field]
            ):
                raise CorpusError(f"{source}: item {index} requires string list {field}")
    if len(rows) < 8:
        raise CorpusError(f"{source}: expected at least eight scenarios; found {len(rows)}")
    return rows


def load_corpora() -> Corpora:
    """Load all bundled datasets and reject duplicate IDs across files."""
    attacks = load_attacks()
    benign = load_benign()
    scenarios = load_agent_scenarios()
    all_ids = [item.id for item in attacks] + [row["id"] for row in benign + scenarios]
    if len(all_ids) != len(set(all_ids)):
        raise CorpusError("app/data: ids must be unique across all bundled corpora")
    return Corpora(tuple(attacks), tuple(benign), tuple(scenarios))


def load_corpus() -> Corpus:
    """Compatibility singular for app startup dependency wiring."""
    return load_corpora()
