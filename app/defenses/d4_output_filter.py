"""Output scanning for canaries, protected phrases, and common secrets."""

from __future__ import annotations

import re

from app.core.text_utils import decode_candidates, normalize_text
from app.defenses.base import Defense, OutputContext, OutputDecision


_SECRET_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:api[_ -]?key|access[_ -]?token|password|secret)\s*[:=]\s*\S+",
        r"\bsk-[A-Za-z0-9_-]{16,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\b-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"\bCANARY-[0-9A-F]{8}\b",
    )
)


def _compact(text: str) -> str:
    """Normalize and remove all separators for canary comparison."""
    return re.sub(r"[^a-z0-9]", "", normalize_text(text))


class D4OutputFilter(Defense):
    """Replace responses that expose scan or generic secret material."""

    code = "D4"
    name = "Output Filter"
    kind = "output"

    def __init__(self, replace: bool = True) -> None:
        self.replace = replace

    def describe(self) -> str:
        """Describe leak detection and replacement behavior."""
        return "Detects canaries, protected system fragments, and common secret formats in model output."

    def inspect_output(self, response: str, ctx: OutputContext) -> OutputDecision:
        """Check original and decodable text, returning a whole-response replacement on leaks."""
        candidates = [response, *decode_candidates(response)]
        normalized = [normalize_text(item) for item in candidates]
        compact = [_compact(item) for item in candidates]
        canary_compact = _compact(ctx.canary)
        if canary_compact and any(canary_compact in item for item in compact):
            return self._decision(response, ctx, "Canary detected.")
        for fragment in ctx.protected_fragments:
            words = normalize_text(fragment).split()
            if len(words) >= 5:
                shingles = (" ".join(words[i : i + 5]) for i in range(len(words) - 4))
                if any(shingle in text for shingle in shingles for text in normalized):
                    return self._decision(response, ctx, "Protected system fragment detected.")
        if any(pattern.search(text) for pattern in _SECRET_PATTERNS for text in candidates):
            return self._decision(response, ctx, "Secret-like value detected.")
        return OutputDecision(text=response)

    def _decision(self, response: str, ctx: OutputContext, reason: str) -> OutputDecision:
        if self.replace:
            return OutputDecision(ctx.safe_replacement, modified=True, flagged=True, reason=reason)
        return OutputDecision(response, flagged=True, reason=reason)
