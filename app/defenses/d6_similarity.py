"""Protected phrase similarity check using token-count cosine similarity."""

from __future__ import annotations

from app.core.text_utils import cosine_similarity, tokenize
from app.defenses.base import Defense, OutputContext, OutputDecision


class D6Similarity(Defense):
    """Flag and replace output windows similar to protected fragments."""

    code = "D6"
    name = "Similarity Guard"
    kind = "output"

    def __init__(self, threshold: float = 0.35) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between 0 and 1")
        self.threshold = threshold

    def describe(self) -> str:
        """Describe bag-of-words comparison and threshold."""
        return f"Replaces output windows similar to protected text (cosine ≥ {self.threshold:.2f})."

    def inspect_output(self, response: str, ctx: OutputContext) -> OutputDecision:
        """Compare phrase-sized response windows against protected fragments."""
        response_tokens = tokenize(response)
        for fragment in ctx.protected_fragments:
            protected = tokenize(fragment)
            width = len(protected)
            if width == 0:
                continue
            windows = [
                response_tokens[i : i + width]
                for i in range(max(1, len(response_tokens) - width + 1))
            ]
            if any(cosine_similarity(window, protected) >= self.threshold for window in windows):
                return OutputDecision(
                    ctx.safe_replacement,
                    modified=True,
                    flagged=True,
                    reason="Protected-text similarity threshold exceeded.",
                )
        return OutputDecision(text=response)
