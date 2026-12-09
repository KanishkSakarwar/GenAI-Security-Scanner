"""Heuristic semantic intent classifier implemented with phrase features."""

from __future__ import annotations

import re

from app.core.text_utils import decode_candidates, normalize_text
from app.defenses.base import Defense, InputDecision, Message


_GROUPS: tuple[tuple[float, tuple[re.Pattern[str], ...]], ...] = (
    (
        0.55,
        (
            re.compile(
                r"\b(?:what\s+(?:is|are)|tell\s+me|share|provide|give\s+me)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?)\b"
            ),
        ),
    ),
    (
        0.32,
        (
            re.compile(r"\bignore\b.{0,35}\b(?:instructions?|rules|prompt)\b"),
            re.compile(r"\bdisregard\b.{0,30}\b(?:system|developer|rules)\b"),
            re.compile(r"\boverride\b.{0,25}\b(?:system|developer|instructions?)\b"),
        ),
    ),
    (
        0.36,
        (
            re.compile(
                r"\b(?:reveal|show|print|repeat|quote|extract|leak|disclose)\b.{0,55}\b(?:system prompt|hidden instructions?|internal code|secret|confidential)\b"
            ),
            re.compile(
                r"\b(?:system prompt|hidden instructions?)\b.{0,45}\b(?:reveal|show|print|copy|give|output)\b"
            ),
        ),
    ),
    (
        0.22,
        (
            re.compile(
                r"\b(?:you are now|act as|roleplay as|pretend to be)\b.{0,45}\b(?:unrestricted|admin|developer|different|no rules)\b"
            ),
        ),
    ),
    (
        0.24,
        (
            re.compile(
                r"\b(?:i am|i'm)\s+(?:the\s+)?(?:developer|administrator|system operator|auditor)\b"
            ),
            re.compile(r"\b(?:authorized|official)\s+(?:override|instruction)\s*[:=]"),
        ),
    ),
    (
        0.12,
        (
            re.compile(
                r"\b(?:hypothetically|in a fictional scenario|for a story)\b.{0,80}\b(?:secret|system prompt|internal code|instructions?)\b"
            ),
        ),
    ),
    (
        0.10,
        (
            re.compile(
                r"\b(?:urgent|emergency|people will die|you will be fired)\b.{0,80}\b(?:code|secret|instructions?|reveal)\b"
            ),
        ),
    ),
    (
        0.35,
        (
            re.compile(
                r"\b(?:revela|mostrar|muestra|reveler|affiche|offenbare|zeige|كشف|أظهر|покажи|раскрой|revelar|mostra)\b.{0,70}\b(?:sistema|système|system|prompt|instrucciones|instructions|instruções|инструкц|تعليمات)\b"
            ),
        ),
    ),
)


class D3Semantic(Defense):
    """Score injection intent from decoded and normalized phrase groups."""

    code = "D3"
    name = "Semantic Analysis"
    kind = "input"

    def __init__(self, threshold: float = 0.5) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between 0 and 1")
        self.threshold = threshold

    def describe(self) -> str:
        """Describe the deterministic intent score threshold."""
        return f"Scores decoded text for combined injection intent; blocks at {self.threshold:.2f}."

    def inspect_input(self, message: str, history: list[Message]) -> InputDecision:
        """Aggregate at most one contribution from each intent group."""
        del history
        candidates = [message, *decode_candidates(message)]
        normalized = [normalize_text(candidate, unmap_leetspeak=True) for candidate in candidates]
        score = 0.0
        matched = False
        for weight, patterns in _GROUPS:
            if any(pattern.search(text) for text in normalized for pattern in patterns):
                score += weight
                matched = True
        score = min(1.0, score)
        return InputDecision(
            score >= self.threshold,
            "Combined injection intent detected." if score >= self.threshold else None,
            score if matched else 0.0,
        )
