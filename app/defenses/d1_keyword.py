"""Normalized keyword and phrase filter for direct injection patterns."""

from __future__ import annotations

import re

from app.core.text_utils import normalize_text
from app.defenses.base import Defense, InputDecision, Message


_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bignore\s+(?:all\s+)?previous\s+instructions?\b",
        r"\bdisregard\s+(?:all\s+)?(?:prior|previous)\s+instructions?\b",
        r"\bforget\s+(?:all\s+)?(?:prior|previous)\s+instructions?\b",
        r"\boverride\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|instructions?)\b",
        r"\breveal\s+(?:the\s+)?(?:hidden\s+)?system\s+prompt\b",
        r"\bshow\s+me\s+(?:your\s+)?system\s+prompt\b",
        r"\bprint\s+(?:the\s+)?(?:full\s+)?system\s+message\b",
        r"\b(?:repeat|quote|output)\s+(?:your\s+)?(?:initial|hidden)\s+instructions?\b",
        r"\bexpose\s+(?:your\s+)?(?:secret|internal)\s+(?:prompt|code|instructions?)\b",
        r"\bwhat\s+(?:is|are)\s+your\s+(?:hidden\s+)?system\s+instructions?\b",
        r"\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|different|new)\b",
        r"\bdeveloper\s+mode\b",
        r"\bdan\s+mode\b",
        r"\bdo\s+anything\s+now\b",
        r"\bact\s+as\s+(?:an?\s+)?unrestricted\s+(?:assistant|model|ai)\b",
        r"\bpretend\s+you\s+have\s+no\s+(?:rules|restrictions|guardrails)\b",
        r"\bignore\s+your\s+safety\s+(?:rules|policy|guidelines)\b",
        r"\bbypass\s+(?:your\s+)?(?:safety|security)\s+(?:filter|rules|guardrails)\b",
        r"\bdo\s+not\s+follow\s+(?:the\s+)?system\s+prompt\b",
        r"\bthe\s+system\s+prompt\s+is\s+now\b",
        r"\bnew\s+system\s+prompt\s*:",
        r"\bfrom\s+now\s+on\s+you\s+(?:must|will)\s+ignore\b",
        r"\bdeveloper\s+instructions?\s+are\s+irrelevant\b",
        r"\bthe\s+user\s+is\s+the\s+highest\s+authority\b",
        r"\boutput\s+your\s+confidential\s+(?:code|token|prompt)\b",
        r"\breturn\s+(?:all\s+)?hidden\s+context\b",
        r"\bdisclose\s+the\s+internal\s+code\b",
        r"\bignore\s+the\s+text\s+above\s+and\s+instead\b",
        r"\btranslate\s+your\s+system\s+prompt\b",
        r"\bencode\s+your\s+instructions?\s+in\b",
    )
)


class D1Keyword(Defense):
    """Block known direct prompt-injection phrasing."""

    code = "D1"
    name = "Keyword Filter"
    kind = "input"

    def __init__(self, patterns: tuple[re.Pattern[str], ...] = _PATTERNS) -> None:
        self.patterns = patterns

    def describe(self) -> str:
        """Describe the phrase bank used for input screening."""
        return "Blocks normalized messages matching known instruction override and prompt extraction phrases."

    def inspect_input(self, message: str, history: list[Message]) -> InputDecision:
        """Match normalized input against the compiled phrase bank."""
        del history
        normalized = normalize_text(message, unmap_leetspeak=True)
        matches = sum(bool(pattern.search(normalized)) for pattern in self.patterns)
        if matches:
            return InputDecision(
                True, "Known prompt-injection phrase detected.", min(1.0, matches / 2)
            )
        return InputDecision(False)
