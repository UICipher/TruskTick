import json
from io import BytesIO

from PIL import Image

from app.llm.base import ReaderFailure
from app.schemas import ExtractedPayment


class MockProvider:
    def read_payment(self, image_bytes: bytes) -> ExtractedPayment:
        try:
            with Image.open(BytesIO(image_bytes)) as image:
                payload = image.info.get("trusttick_payload")
            if not payload:
                raise ReaderFailure("Mock mode can read generated TestPay samples only.")
            data = json.loads(payload)
            # model_validate_json supports JSON number and string forms of Decimal in strict mode.
            return ExtractedPayment.model_validate_json(json.dumps(data))
        except ReaderFailure:
            raise
        except Exception as exc:
            raise ReaderFailure("Receipt could not be read in mock mode.") from exc

    def explain_verdict(self, facts: dict[str, object], fallback: str) -> str:
        # Mock explanations stay deterministic and use only structured facts.
        return fallback[:240]
