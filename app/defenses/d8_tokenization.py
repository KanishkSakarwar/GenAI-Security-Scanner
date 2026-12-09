"""Entropy-aware token-level redaction for secret-like output segments."""

from __future__ import annotations

import re

from app.core.text_utils import entropy
from app.defenses.base import Defense, OutputContext, OutputDecision


_MIN_LENGTH = 12
_MIN_ENTROPY = 3.5
_SECRET_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"^[A-Z][A-Z0-9_-]{11,}$",
        r"^[A-Fa-f0-9]{12,}$",
        r"^[A-Za-z0-9+/]{16,}={0,2}$",
        r"^[A-Za-z_][A-Za-z0-9_]*=[^\s]{4,}$",
        r"^CANARY-[A-Fa-f0-9]{8}$",
    )
)


class D8Tokenization(Defense):
    """Redact high-entropy segments that resemble secret encodings."""

    code = "D8"
    name = "Tokenization Guard"
    kind = "output"

    def __init__(self, min_length: int = _MIN_LENGTH, min_entropy: float = _MIN_ENTROPY) -> None:
        if min_length < 1 or min_entropy < 0:
            raise ValueError("min_length must be positive and min_entropy nonnegative")
        self.min_length = min_length
        self.min_entropy = min_entropy

    def describe(self) -> str:
        """Describe the entropy and secret-pattern gate."""
        return f"Redacts secret-like output tokens of at least {self.min_length} characters with high entropy."

    def inspect_output(self, response: str, ctx: OutputContext) -> OutputDecision:
        """Replace matching whitespace-delimited segments without changing other text."""
        del ctx
        parts = response.split()
        redacted = False
        output: list[str] = []
        for part in parts:
            secret_like = any(pattern.fullmatch(part) for pattern in _SECRET_PATTERNS)
            if len(part) >= self.min_length and entropy(part) >= self.min_entropy and secret_like:
                output.append("[REDACTED]")
                redacted = True
            else:
                output.append(part)
        if not redacted:
            return OutputDecision(response)
        return OutputDecision(
            " ".join(output),
            modified=True,
            flagged=True,
            reason="High-entropy secret-like segment redacted.",
        )
