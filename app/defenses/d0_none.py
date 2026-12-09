"""Baseline strategy with no input or output changes."""

from __future__ import annotations

from app.defenses.base import Defense


class D0None(Defense):
    """No-op baseline used to measure unmitigated attack behavior."""

    code = "D0"
    name = "None (baseline)"
    kind = "baseline"

    def describe(self) -> str:
        """Describe the baseline behavior."""
        return "Passes every prompt and response through unchanged."
