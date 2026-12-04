import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "ledger.csv"


def generate() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    start = datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["shop_id", "txn_id", "amount", "time", "sender", "app"])
        writer.writeheader()
        for i in range(100):
            txn_id = f"TT{i + 1:06d}"
            amount = Decimal("250.00") + Decimal((i * 137) % 9750) / Decimal("1")
            when = start + timedelta(minutes=17 * i)
            writer.writerow({
                "shop_id": "shop_demo" if i < 80 else "shop_other",
                "txn_id": txn_id,
                "amount": f"{amount:.2f}",
                "time": when.isoformat().replace("+00:00", "Z"),
                "sender": ["Ayesha Khan", "Bilal Ahmed", "Hira Noor", "Omar Ali"][i % 4],
                "app": "TestPay",
            })


if __name__ == "__main__":
    generate()
    print(f"Wrote 100 synthetic transactions to {OUT}")
