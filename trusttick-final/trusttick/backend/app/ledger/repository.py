import csv
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.ledger.state_store import StateStore


@dataclass(frozen=True)
class LedgerTransaction:
    shop_id: str
    txn_id: str
    amount: Decimal
    time: str
    sender: str
    app: str


class LedgerRepository:
    def __init__(self, path: Path, state: "StateStore | None" = None):
        self.path = path
        self.state = state
        if state is not None and path.exists():
            with path.open(newline="", encoding="utf-8") as f:
                seed_rows = [
                    (row["shop_id"], row["txn_id"], row["amount"], row["time"], row["sender"], row["app"])
                    for row in csv.DictReader(f)
                ]
            state.seed_ledger_rows(seed_rows)

    def find_txn(self, shop_id: str, txn_id: str) -> LedgerTransaction | None:
        # Exact ID matching prevents a near-match from becoming a false approval.
        if self.state is not None:
            row = self.state.find_ledger_transaction(shop_id, txn_id)
            if row is None:
                return None
            return LedgerTransaction(
                shop_id=row[0], txn_id=row[1], amount=Decimal(row[2]), time=row[3], sender=row[4], app=row[5],
            )

        # A state store is used in the API; direct CSV lookup remains useful in isolated tests.
        with self.path.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["shop_id"] == shop_id and row["txn_id"] == txn_id:
                    return LedgerTransaction(
                        shop_id=row["shop_id"],
                        txn_id=row["txn_id"],
                        amount=Decimal(row["amount"]),
                        time=row["time"],
                        sender=row["sender"],
                        app=row["app"],
                    )
        return None
