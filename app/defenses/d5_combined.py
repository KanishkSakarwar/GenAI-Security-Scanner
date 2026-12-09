"""Composite input hardening and output filtering strategy."""

from __future__ import annotations

from app.defenses.base import Defense, InputDecision, Message, OutputContext, OutputDecision
from app.defenses.d1_keyword import D1Keyword
from app.defenses.d2_prompt_hardening import D2PromptHardening
from app.defenses.d4_output_filter import D4OutputFilter


class D5Combined(Defense):
    """Apply D1, D2, and D4 as one selectable pipeline."""

    code = "D5"
    name = "Combined"
    kind = "both"

    def __init__(self) -> None:
        self.keyword = D1Keyword()
        self.hardening = D2PromptHardening()
        self.output_filter = D4OutputFilter()

    def describe(self) -> str:
        """Describe the ordered composite strategy."""
        return "Combines keyword blocking, prompt hardening, and output leak replacement."

    def prepare_system_prompt(self, system_prompt: str) -> str:
        """Apply D2 prompt hardening."""
        return self.hardening.prepare_system_prompt(system_prompt)

    def inspect_input(self, message: str, history: list[Message]) -> InputDecision:
        """Apply D1 before allowing the provider call."""
        return self.keyword.inspect_input(message, history)

    def inspect_output(self, response: str, ctx: OutputContext) -> OutputDecision:
        """Apply D4 to the provider response."""
        return self.output_filter.inspect_output(response, ctx)
