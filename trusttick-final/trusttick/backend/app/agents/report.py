from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from typing import Literal

from app.ledger.state_store import StateStore
from app.schemas import ReportResponse


class ReportAgent:
    def __init__(self, state: StateStore):
        self.state = state

    def build(self, period: Literal["day", "week"], shop_id: str) -> ReportResponse:
        rows = self.state.report_rows(1 if period == "day" else 7, shop_id)
        fake_rows = [row for row in rows if row[2] == "FAKE"]
        suspicious_rows = [row for row in rows if row[2] == "SUSPICIOUS"]
        flagged = fake_rows + suspicious_rows
        estimated_amount = sum((Decimal(row[3]) for row in flagged if row[3] is not None), Decimal("0"))
        ids = Counter(row[1] for row in flagged if row[1])
        repeats = [f"Transaction ID {txn_id} was flagged {count} times." for txn_id, count in ids.items() if count > 1]
        if not repeats and flagged:
            repeats = ["No repeat transaction-ID pattern detected in this period."]
        return ReportResponse(
            shop_id=shop_id,
            range=period,
            flagged_attempts=len(flagged),
            scams_caught=len(flagged),  # Deprecated compatibility alias for earlier clients.
            fake_count=len(fake_rows),
            suspicious_count=len(suspicious_rows),
            money_saved=estimated_amount,
            estimate_note="Estimate only: sum of amounts on flagged attempts; may include repeat attempts and is not verified recovered funds.",
            repeat_patterns=repeats,
            generated_at=datetime.now(timezone.utc),
        )
