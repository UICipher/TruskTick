from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from difflib import SequenceMatcher
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.config import settings
from app.ledger.repository import LedgerRepository, LedgerTransaction
from app.ledger.state_store import StateStore
from app.schemas import ExtractedPayment, MatchResult


RECEIPT_TIME_FORMATS = (
    "%d %b %Y, %I:%M %p",  # 1 Nov 2026, 1:00 PM
    "%d %B %Y, %I:%M %p",  # 1 November 2026, 1:00 PM
    "%d %b %Y %I:%M %p",
    "%d %B %Y %I:%M %p",
    "%d/%m/%Y %H:%M",     # Pakistan-style day/month/year
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %I:%M %p",
    "%d-%m-%Y %H:%M",
    "%d-%m-%Y %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d %H:%M:%S",
)


def _parse_time(value: str, default_timezone: str = "Asia/Karachi") -> datetime | None:
    """Parse receipt times to UTC; naive values use the configured shop locale."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    parsed: datetime | None = None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in RECEIPT_TIME_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        try:
            parsed = parsed.replace(tzinfo=ZoneInfo(default_timezone))
        except (ZoneInfoNotFoundError, ValueError):
            return None
    try:
        return parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _normalized_name(value: str) -> str:
    return " ".join(value.casefold().split())


@dataclass(frozen=True)
class MatcherOutput:
    result: MatchResult
    transaction: LedgerTransaction | None
    sender_match: bool | None
    tool_calls: tuple[str, ...]


class MatcherTools:
    """Explicit read-only ledger tools plus a used-ID check."""

    def __init__(
        self,
        ledger: LedgerRepository,
        state: StateStore,
        default_timezone: str = settings.default_timezone,
    ):
        self.ledger = ledger
        self.state = state
        self.default_timezone = default_timezone

    def find_txn(self, shop_id: str, txn_id: str) -> LedgerTransaction | None:
        return self.ledger.find_txn(shop_id, txn_id)

    def check_duplicate(self, shop_id: str, txn_id: str) -> bool:
        return self.state.check_duplicate(shop_id, txn_id)

    @staticmethod
    def compare_amount(a: Decimal, b: Decimal) -> bool:
        return a == b

    def compare_time(self, receipt_time: str, ledger_time: str) -> int | None:
        # Naive times use configured local time; offsets are converted to UTC.
        receipt = _parse_time(receipt_time, self.default_timezone)
        ledger = _parse_time(ledger_time, self.default_timezone)
        if receipt is None or ledger is None:
            return None
        return abs(int((receipt - ledger).total_seconds()))


class MatcherAgent:
    def __init__(self, tools: MatcherTools, max_time_gap_seconds: int = 600):
        self.tools = tools
        self.max_time_gap_seconds = max_time_gap_seconds

    def run(self, shop_id: str, payment: ExtractedPayment) -> MatcherOutput:
        calls: list[str] = []
        txn_id = payment.txn_id
        txn = None
        duplicate = False
        if txn_id:
            txn = self.tools.find_txn(shop_id, txn_id)
            calls.append("find_txn")
            duplicate = self.tools.check_duplicate(shop_id, txn_id)
            calls.append("check_duplicate")

        amount_match: bool | None = None
        if txn is not None and payment.amount is not None:
            amount_match = self.tools.compare_amount(payment.amount, txn.amount)
            calls.append("compare_amount")

        time_diff: int | None = None
        if txn is not None and payment.time:
            time_diff = self.tools.compare_time(payment.time, txn.time)
            calls.append("compare_time")

        sender_match: bool | None = None
        if txn is not None and payment.sender:
            sender_match = SequenceMatcher(None, _normalized_name(payment.sender), _normalized_name(txn.sender)).ratio() >= 0.78

        result = MatchResult(
            id_found=txn is not None,
            is_duplicate=duplicate,
            amount_match=amount_match,
            time_diff_seconds=time_diff,
        )
        return MatcherOutput(result, txn, sender_match, tuple(calls))
