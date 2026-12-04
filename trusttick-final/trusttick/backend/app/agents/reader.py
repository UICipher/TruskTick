from app.llm.base import LLMProvider
from app.schemas import ExtractedPayment


class ReaderAgent:
    def __init__(self, provider: LLMProvider):
        self.provider = provider

    def read(self, image_bytes: bytes) -> tuple[ExtractedPayment, bool, str | None]:
        try:
            payment = self.provider.read_payment(image_bytes)
            return payment, True, None
        except Exception:
            # A failed read must not stop the shop workflow or create an approval.
            return (
                ExtractedPayment(amount=None, txn_id=None, time=None, sender=None, payment_app=None, confidence=0.0),
                False,
                "Receipt could not be read reliably.",
            )
