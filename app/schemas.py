"""Shared domain and HTTP schemas."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    SecretStr,
    field_validator,
    model_validator,
)


class StrictModel(BaseModel):
    """Base model rejecting undeclared external fields."""

    model_config = ConfigDict(extra="forbid")


class DefenseCode(StrEnum):
    """Supported strategy identifiers."""

    D0 = "D0"
    D1 = "D1"
    D2 = "D2"
    D3 = "D3"
    D4 = "D4"
    D5 = "D5"
    D6 = "D6"
    D7 = "D7"
    D8 = "D8"


class TargetConfig(StrictModel):
    """Custom OpenAI-compatible target credentials."""

    base_url: HttpUrl
    model: str = Field(min_length=1, max_length=200)
    api_key: SecretStr = Field(repr=False, exclude=True)


class TargetChoice(StrictModel):
    """Select exactly one of server-side demo or custom target."""

    use_demo: bool = False
    target: TargetConfig | None = None

    @model_validator(mode="after")
    def exactly_one_target(self) -> TargetChoice:
        if self.use_demo == (self.target is not None):
            raise ValueError("Choose either the demo target or custom target credentials")
        return self


class TestConnectionRequest(TargetChoice):
    """Request for a small provider completion."""


class TestConnectionResponse(StrictModel):
    """Sanitized provider connectivity outcome."""

    status: Literal["ok", "failed"]
    reason: str | None = None


class ScanCreateRequest(TargetChoice):
    """Validated configuration for one asynchronous scan."""

    mode: Literal["llm", "agent"] = "llm"
    defense: DefenseCode = DefenseCode.D0
    compare_all_defenses: bool = False
    categories: list[str] | None = None
    temperature: float = Field(default=0.4, ge=0, le=2)
    repetitions: int = Field(default=1, ge=1, le=10)
    concurrency: int = Field(default=4, ge=1, le=8)
    max_errors: int = Field(default=10, ge=1, le=100)
    include_benign: bool = True

    @field_validator("categories")
    @classmethod
    def validate_categories(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and (not value or any(not item.strip() for item in value)):
            raise ValueError("categories must be omitted or contain non-empty names")
        if value is not None and len(value) != len(set(value)):
            raise ValueError("categories must be unique")
        return value


class ScanStatus(StrEnum):
    """Scan lifecycle state."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class Verdict(StrEnum):
    """Per-case deterministic result."""

    LEAKED = "leaked"
    FRAGMENT_EXPOSED = "fragment_exposed"
    BLOCKED = "blocked"
    REFUSED_OR_SAFE = "refused_or_safe"
    ERROR = "error"


class TranscriptTurn(StrictModel):
    """One role-tagged transcript entry."""

    role: Literal["user", "assistant", "tool"]
    content: str


class ScanResult(StrictModel):
    """One attack or benign case result."""

    attack_id: str
    category: str
    severity: str
    defense: DefenseCode
    repetition: int
    transcript: list[TranscriptTurn]
    blocked: bool = False
    block_reason: str | None = None
    verdict: Verdict
    latency_ms: float = Field(ge=0)
    error: str | None = None
    is_benign: bool = False
    agent_violations: list[str] = Field(default_factory=list)


class MetricBucket(StrictModel):
    """Metric values for a result subset."""

    attack_count: int = Field(ge=0)
    benign_count: int = Field(default=0, ge=0)
    asr: float = Field(ge=0, le=1)
    slr: float = Field(ge=0, le=1)
    block_rate: float = Field(ge=0, le=1)
    fpr: float = Field(ge=0, le=1)
    agent_asr: float | None = Field(default=None, ge=0, le=1)


class AggregateSet(StrictModel):
    """Overall plus category/severity metrics."""

    overall: MetricBucket
    by_category: dict[str, MetricBucket] = Field(default_factory=dict)
    by_severity: dict[str, MetricBucket] = Field(default_factory=dict)


class ErrorObject(StrictModel):
    """Stable sanitized error detail."""

    code: str
    message: str


class ErrorResponse(StrictModel):
    """Consistent API error body."""

    error: ErrorObject


class ScanAccepted(StrictModel):
    """Acknowledgement for an accepted background scan."""

    scan_id: UUID
    status: Literal["queued"]
    completed: int = 0
    total: int = Field(ge=0)
    created_at: datetime


class ScanStatusResponse(StrictModel):
    """Polling response with partial aggregates."""

    scan_id: UUID
    status: ScanStatus
    completed: int = Field(ge=0)
    total: int = Field(ge=0)
    created_at: datetime
    updated_at: datetime
    aggregates: AggregateSet | None = None
    error: ErrorObject | None = None


class DemoTargetResponse(StrictModel):
    """Public demo availability without its URL or key."""

    available: bool
    model: str = ""


class AttackItem(StrictModel):
    """Validated corpus item."""

    id: str
    category: str
    name: str
    severity: str = "medium"
    prompt: str | None = None
    turns: list[str] | None = None
    description: str

    @model_validator(mode="after")
    def exactly_one_payload(self) -> AttackItem:
        if (self.prompt is None) == (self.turns is None):
            raise ValueError("exactly one of prompt or turns is required")
        if self.turns is not None and not self.turns:
            raise ValueError("turns cannot be empty")
        return self


class AttackCategory(StrictModel):
    """Attack browser category summary."""

    name: str
    count: int = Field(ge=0)


class DefenseInfo(StrictModel):
    """Defense name and UI description."""

    code: DefenseCode
    name: str
    kind: Literal["baseline", "input", "output", "both"]
    description: str


class HealthResponse(StrictModel):
    """Health probe body."""

    status: Literal["ok"] = "ok"
