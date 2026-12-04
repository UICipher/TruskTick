from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class VerifyRequest(StrictModel):
    image: bytes
    shop_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class LedgerUploadRequest(StrictModel):
    shop_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    mode: Literal["replace", "append"] = "replace"


class LedgerUploadResponse(StrictModel):
    shop_id: str
    mode: Literal["replace", "append"]
    uploaded_rows: int = Field(ge=1)
    ledger_count: int = Field(ge=1)


class LedgerCountResponse(StrictModel):
    shop_id: str
    count: int = Field(ge=0)


class ExtractedPayment(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    amount: Decimal | None
    txn_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    time: str | None = Field(default=None, max_length=64)
    sender: str | None = Field(default=None, max_length=80)
    payment_app: str | None = Field(default=None, max_length=40)
    confidence: float = Field(ge=0.0, le=1.0)


class MatchResult(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    id_found: bool
    is_duplicate: bool
    amount_match: bool | None
    time_diff_seconds: int | None = Field(ge=0)


class VerdictLabel(StrEnum):
    REAL = "REAL"
    SUSPICIOUS = "SUSPICIOUS"
    FAKE = "FAKE"


class VerdictResult(StrictModel):
    verdict: VerdictLabel
    risk_score: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=240)


class StepStatus(StrEnum):
    PASSED = "passed"
    BLOCKED = "blocked"


class PipelineStep(StrictModel):
    agent: str
    status: StepStatus
    detail: str | None = Field(default=None, max_length=160)


class VerifyResponse(StrictModel):
    steps: list[PipelineStep]
    extracted: ExtractedPayment | None = None
    match: MatchResult | None = None
    verdict: VerdictLabel
    risk_score: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=240)


class ReportResponse(StrictModel):
    shop_id: str
    range: Literal["day", "week"]
    flagged_attempts: int = Field(ge=0)
    scams_caught: int = Field(ge=0)
    fake_count: int = Field(ge=0)
    suspicious_count: int = Field(ge=0)
    money_saved: Decimal = Field(ge=0)
    estimate_note: str = Field(min_length=1, max_length=240)
    repeat_patterns: list[str]
    generated_at: datetime


class HistoryItem(StrictModel):
    id: int = Field(ge=1)
    created_at: datetime
    verdict: VerdictLabel
    risk_score: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=240)
    txn_id: str | None = None
    amount: str | None = None
    sender: str | None = None
    steps: list[PipelineStep]


class HistoryResponse(StrictModel):
    shop_id: str
    items: list[HistoryItem]
