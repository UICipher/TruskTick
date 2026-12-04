from decimal import Decimal
from typing import Protocol

from app.schemas import ExtractedPayment


class LLMProvider(Protocol):
    def read_payment(self, image_bytes: bytes) -> ExtractedPayment: ...

    def explain_verdict(self, facts: dict[str, object], fallback: str) -> str: ...


class ReaderFailure(RuntimeError):
    pass


def parse_decimal(value: object) -> Decimal | None:
    if value is None or value == "":
        return None
    try:
        # Decimal(str(...)) preserves exact monetary values; floats are not used for comparisons.
        return Decimal(str(value))
    except Exception:
        return None
