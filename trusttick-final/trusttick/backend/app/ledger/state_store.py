import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Iterable, Iterator

from app.schemas import VerifyResponse


class DuplicateLedgerIdError(ValueError):
    pass


class StateStore:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as db:
            db.execute("CREATE TABLE IF NOT EXISTS used_ids (shop_id TEXT NOT NULL, txn_id TEXT NOT NULL, used_at TEXT NOT NULL, PRIMARY KEY(shop_id, txn_id))")
            db.execute("CREATE TABLE IF NOT EXISTS verification_events (id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id TEXT NOT NULL, txn_id TEXT, verdict TEXT NOT NULL, amount TEXT, created_at TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS shop_ledger_state (shop_id TEXT PRIMARY KEY, initialized_at TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS shop_ledger (shop_id TEXT NOT NULL, txn_id TEXT NOT NULL, amount TEXT NOT NULL, time TEXT NOT NULL, sender TEXT NOT NULL, app TEXT NOT NULL, PRIMARY KEY(shop_id, txn_id), FOREIGN KEY(shop_id) REFERENCES shop_ledger_state(shop_id))")
            db.execute("CREATE TABLE IF NOT EXISTS verification_history (id INTEGER PRIMARY KEY AUTOINCREMENT, shop_id TEXT NOT NULL, created_at TEXT NOT NULL, verdict TEXT NOT NULL, risk_score REAL NOT NULL, reason TEXT NOT NULL, txn_id TEXT, amount TEXT, sender TEXT, steps TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_verification_history_shop_id_id ON verification_history(shop_id, id)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level="IMMEDIATE")
        try:
            db.execute("PRAGMA journal_mode=WAL")
        except BaseException:
            db.close()
            raise
        return db

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        db = self._connect()
        try:
            yield db
        except BaseException:
            db.rollback()
            raise
        else:
            try:
                db.commit()
            except BaseException:
                db.rollback()
                raise
        finally:
            db.close()

    def check_duplicate(self, shop_id: str, txn_id: str) -> bool:
        with self._connection() as db:
            row = db.execute("SELECT 1 FROM used_ids WHERE shop_id=? AND txn_id=?", (shop_id, txn_id)).fetchone()
        return row is not None

    def mark_used_if_new(self, shop_id: str, txn_id: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        try:
            # The unique key and immediate transaction let only one request claim this ID.
            with self._connection() as db:
                db.execute("INSERT INTO used_ids(shop_id, txn_id, used_at) VALUES (?, ?, ?)", (shop_id, txn_id, now))
            return True
        except sqlite3.IntegrityError:
            return False

    def seed_ledger_rows(self, rows: Iterable[tuple[str, str, str, str, str, str]]) -> None:
        grouped: dict[str, list[tuple[str, str, str, str, str, str]]] = {}
        for row in rows:
            grouped.setdefault(row[0], []).append(row)
        with self._connection() as db:
            for shop_id, shop_rows in grouped.items():
                cursor = db.execute(
                    "INSERT OR IGNORE INTO shop_ledger_state(shop_id, initialized_at) VALUES (?, ?)",
                    (shop_id, datetime.now(timezone.utc).isoformat()),
                )
                if cursor.rowcount:
                    db.executemany(
                        "INSERT INTO shop_ledger(shop_id, txn_id, amount, time, sender, app) VALUES (?, ?, ?, ?, ?, ?)",
                        shop_rows,
                    )

    def find_ledger_transaction(self, shop_id: str, txn_id: str) -> tuple[str, str, str, str, str, str] | None:
        with self._connection() as db:
            return db.execute(
                "SELECT shop_id, txn_id, amount, time, sender, app FROM shop_ledger WHERE shop_id=? AND txn_id=?",
                (shop_id, txn_id),
            ).fetchone()

    def ledger_count(self, shop_id: str) -> int:
        with self._connection() as db:
            row = db.execute("SELECT COUNT(*) FROM shop_ledger WHERE shop_id=?", (shop_id,)).fetchone()
        return int(row[0])

    def write_shop_ledger(self, shop_id: str, rows: list[tuple[str, str, str, str, str]], mode: str) -> int:
        if mode not in {"replace", "append"}:
            raise ValueError("mode must be 'replace' or 'append'.")
        try:
            with self._connection() as db:
                db.execute(
                    "INSERT OR IGNORE INTO shop_ledger_state(shop_id, initialized_at) VALUES (?, ?)",
                    (shop_id, datetime.now(timezone.utc).isoformat()),
                )
                if mode == "replace":
                    db.execute("DELETE FROM shop_ledger WHERE shop_id=?", (shop_id,))
                db.executemany(
                    "INSERT INTO shop_ledger(shop_id, txn_id, amount, time, sender, app) VALUES (?, ?, ?, ?, ?, ?)",
                    [(shop_id, *row) for row in rows],
                )
                return int(db.execute("SELECT COUNT(*) FROM shop_ledger WHERE shop_id=?", (shop_id,)).fetchone()[0])
        except sqlite3.IntegrityError as exc:
            raise DuplicateLedgerIdError("One or more txn_ids already exist for this shop; use mode=replace or submit unique IDs.") from exc

    def record_event(self, shop_id: str, txn_id: str | None, verdict: str, amount: Decimal | None) -> None:
        with self._connection() as db:
            db.execute(
                "INSERT INTO verification_events(shop_id, txn_id, verdict, amount, created_at) VALUES (?, ?, ?, ?, ?)",
                (shop_id, txn_id, verdict, str(amount) if amount is not None else None, datetime.now(timezone.utc).isoformat()),
            )

    def record_verification(self, shop_id: str, response: VerifyResponse) -> None:
        """Persist one report event and one safe history record; the image is never stored."""
        payment = response.extracted
        txn_id = payment.txn_id if payment else None
        amount = str(payment.amount) if payment and payment.amount is not None else None
        sender = payment.sender if payment else None
        created_at = datetime.now(timezone.utc).isoformat()
        serialized_steps = json.dumps(
            [step.model_dump(mode="json") for step in response.steps],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        with self._connection() as db:
            db.execute(
                "INSERT INTO verification_events(shop_id, txn_id, verdict, amount, created_at) VALUES (?, ?, ?, ?, ?)",
                (shop_id, txn_id, response.verdict.value, amount, created_at),
            )
            db.execute(
                "INSERT INTO verification_history(shop_id, created_at, verdict, risk_score, reason, txn_id, amount, sender, steps) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (shop_id, created_at, response.verdict.value, response.risk_score, response.reason, txn_id, amount, sender, serialized_steps),
            )

    def report_rows(self, days: int, shop_id: str) -> list[tuple[str, str | None, str, str | None]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self._connection() as db:
            return db.execute(
                "SELECT shop_id, txn_id, verdict, amount FROM verification_events WHERE created_at >= ? AND shop_id=? ORDER BY id",
                (cutoff, shop_id),
            ).fetchall()

    def history_rows(self, shop_id: str, limit: int) -> list[tuple[int, str, str, float, str, str | None, str | None, str | None, str]]:
        with self._connection() as db:
            return db.execute(
                "SELECT id, created_at, verdict, risk_score, reason, txn_id, amount, sender, steps "
                "FROM verification_history WHERE shop_id=? ORDER BY id DESC LIMIT ?",
                (shop_id, limit),
            ).fetchall()
