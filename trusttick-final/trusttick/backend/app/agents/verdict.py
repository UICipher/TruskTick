from app.llm.base import LLMProvider
from app.schemas import ExtractedPayment, MatchResult, VerdictLabel, VerdictResult


class VerdictAgent:
    def __init__(self, provider: LLMProvider, max_time_gap_seconds: int = 600):
        self.provider = provider
        self.max_time_gap_seconds = max_time_gap_seconds

    def decide(
        self,
        payment: ExtractedPayment,
        match: MatchResult,
        sender_match: bool | None,
        reader_ok: bool,
    ) -> VerdictResult:
        # These branches are authoritative; generated prose never influences them.
        if match.is_duplicate:
            label, risk, fallback = VerdictLabel.FAKE, 0.99, "This transaction ID was already used for a verified payment."
        elif payment.txn_id is None:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.68, "A transaction ID could not be read, so the receipt needs a manual check."
        elif not match.id_found:
            label, risk, fallback = VerdictLabel.FAKE, 0.97, "This transaction ID was not found in this shop's received-payment ledger."
        elif match.amount_match is False:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.82, "The receipt amount does not exactly match the ledger amount."
        elif not reader_ok or payment.amount is None or payment.time is None or not payment.sender:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.68, "The receipt could not be read completely enough to verify safely."
        elif match.amount_match is not True:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.72, "The receipt amount could not be compared with the ledger."
        elif match.time_diff_seconds is None:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.65, "The receipt time could not be compared with the ledger."
        elif match.time_diff_seconds > self.max_time_gap_seconds:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.73, "The receipt time differs materially from the ledger record."
        elif sender_match is False:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.70, "The sender name does not closely match the ledger record."
        elif payment.confidence < 0.60:
            label, risk, fallback = VerdictLabel.SUSPICIOUS, 0.66, "The receipt read has low confidence and needs a manual check."
        else:
            label, risk, fallback = VerdictLabel.REAL, 0.03, "The transaction ID and exact amount match this shop's ledger; time and sender are consistent."

        # The wording model sees structured facts only; the label and risk stay locked in code.
        facts = {
            "verdict": label.value,
            "id_found": match.id_found,
            "is_duplicate": match.is_duplicate,
            "amount_match": match.amount_match,
            "time_diff_seconds": match.time_diff_seconds,
            "confidence": payment.confidence,
            "required_reason": fallback,
        }
        try:
            reason = self.provider.explain_verdict(facts, fallback)
        except Exception:
            reason = fallback
        if not isinstance(reason, str) or not reason.strip():
            reason = fallback
        reason = " ".join(reason.replace("\x00", " ").split())[:240] or fallback
        opposite_labels = {
            VerdictLabel.REAL: ("FAKE", "SUSPICIOUS"),
            VerdictLabel.FAKE: ("REAL", "SUSPICIOUS"),
            VerdictLabel.SUSPICIOUS: ("REAL", "FAKE"),
        }
        if any(term in reason.upper() for term in opposite_labels[label]):
            reason = fallback
        return VerdictResult(verdict=label, risk_score=risk, reason=reason)
