"""Stable registry and pipeline factory for D0–D8."""

from __future__ import annotations

from app.defenses.base import Defense
from app.defenses.d0_none import D0None
from app.defenses.d1_keyword import D1Keyword
from app.defenses.d2_prompt_hardening import D2PromptHardening
from app.defenses.d3_semantic import D3Semantic
from app.defenses.d4_output_filter import D4OutputFilter
from app.defenses.d5_combined import D5Combined
from app.defenses.d6_similarity import D6Similarity
from app.defenses.d7_context_tracker import D7ContextTracker
from app.defenses.d8_tokenization import D8Tokenization


_FACTORIES = (
    D0None,
    D1Keyword,
    D2PromptHardening,
    D3Semantic,
    D4OutputFilter,
    D5Combined,
    D6Similarity,
    D7ContextTracker,
    D8Tokenization,
)


def list_defenses() -> list[Defense]:
    """Return new defense instances in the stable display order."""
    return [factory() for factory in _FACTORIES]


def build_pipeline(code: str) -> Defense:
    """Build one fresh strategy by its D0–D8 code."""
    for factory in _FACTORIES:
        instance = factory()
        if instance.code == code:
            return instance
    raise ValueError(f"Unknown defense code: {code}")
