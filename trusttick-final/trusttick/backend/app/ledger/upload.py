import csv
import io
import re
from decimal import Decimal, InvalidOperation

from app.agents.matcher import _parse_time
from app.config import validate_timezone


REQUIRED_COLUMNS = ("txn_id", "amount", "time", "sender", "app")
TXN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class LedgerCsvError(ValueError):
    pass


def parse_ledger_csv(content: bytes, max_rows: int, default_timezone: str) -> list[tuple[str, str, str, str, str]]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LedgerCsvError("CSV must be UTF-8 encoded.") from exc

    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not reader.fieldnames:
            raise LedgerCsvError("CSV is missing its header row.")
        headers = [header.strip() if header else "" for header in reader.fieldnames]
        if len(headers) != len(set(headers)):
            raise LedgerCsvError("CSV contains duplicate column names.")
        missing = [column for column in REQUIRED_COLUMNS if column not in headers]
        if missing:
            raise LedgerCsvError(f"CSV is missing required columns: {', '.join(missing)}.")
        original_names = {normalized: original for normalized, original in zip(headers, reader.fieldnames)}
        rows: list[tuple[str, str, str, str, str]] = []
        seen_ids: set[str] = set()
        for line_number, row in enumerate(reader, start=2):
            if all(value is None or not str(value).strip() for value in row.values()):
                continue
            if row.get(None):
                raise LedgerCsvError(f"Row {line_number} has more values than the header.")
            values = {key: (row.get(original_names[key]) or "").strip() for key in REQUIRED_COLUMNS}
            if any(not value for value in values.values()):
                raise LedgerCsvError(f"Row {line_number} has an empty required value.")
            txn_id = values["txn_id"]
            if not TXN_ID_PATTERN.fullmatch(txn_id):
                raise LedgerCsvError(f"Row {line_number} has an invalid txn_id; use 1-64 letters, numbers, '_' or '-'.")
            if txn_id in seen_ids:
                raise LedgerCsvError(f"CSV contains duplicate txn_id '{txn_id}'.")
            seen_ids.add(txn_id)

            amount_text = values["amount"]
            if len(amount_text) > 40:
                raise LedgerCsvError(f"Row {line_number} has an amount that is too long.")
            try:
                amount = Decimal(amount_text)
            except InvalidOperation as exc:
                raise LedgerCsvError(f"Row {line_number} has an invalid Decimal amount.") from exc
            if not amount.is_finite() or amount <= 0:
                raise LedgerCsvError(f"Row {line_number} amount must be a finite positive Decimal.")

            receipt_time = values["time"]
            parsed_time = None if len(receipt_time) > 64 else _parse_time(receipt_time, default_timezone)
            if parsed_time is None:
                # Check configuration separately so missing zoneinfo data is never blamed on this row.
                validate_timezone(default_timezone)
                raise LedgerCsvError(
                    f"Row {line_number} has an invalid time. Accepted formats include ISO 8601, "
                    "'1 Nov 2026, 1:00 PM', and '01/11/2026 13:00'."
                )
            sender, app = values["sender"], values["app"]
            if len(sender) > 80 or len(app) > 40:
                raise LedgerCsvError(f"Row {line_number} sender or app exceeds its length limit.")

            rows.append((txn_id, str(amount), receipt_time, sender, app))
            if len(rows) > max_rows:
                raise LedgerCsvError(f"CSV exceeds the maximum of {max_rows} rows.")
    except csv.Error as exc:
        raise LedgerCsvError("CSV syntax is malformed.") from exc

    if not rows:
        raise LedgerCsvError("CSV must contain at least one transaction row.")
    return rows
