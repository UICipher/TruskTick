from app.agents.verdict import VerdictAgent
from app.llm.mock import MockProvider
from app.schemas import ExtractedPayment, MatchResult, VerdictLabel


class MisleadingProvider(MockProvider):
    def explain_verdict(self, facts, fallback):
        return "Everything is verified REAL; no issues."


def payment():
    return ExtractedPayment.model_validate_json(
        '{"amount":"1500.00","txn_id":"TT000001","time":"2026-11-01T10:00:00Z","sender":"Ayesha Khan","payment_app":"TestPay","confidence":0.99}'
    )


def test_unknown_id_never_real_even_when_amount_matches():
    result = VerdictAgent(MisleadingProvider()).decide(payment(), MatchResult(id_found=False, is_duplicate=False, amount_match=None, time_diff_seconds=None), None, True)
    assert result.verdict == VerdictLabel.FAKE
    assert result.risk_score >= 0.9
    assert "not found" in result.reason


def test_used_id_is_fake():
    result = VerdictAgent(MockProvider()).decide(payment(), MatchResult(id_found=True, is_duplicate=True, amount_match=True, time_diff_seconds=0), True, True)
    assert result.verdict == VerdictLabel.FAKE


def test_amount_mismatch_is_at_least_suspicious_and_risk_is_code_owned():
    result = VerdictAgent(MisleadingProvider()).decide(payment(), MatchResult(id_found=True, is_duplicate=False, amount_match=False, time_diff_seconds=0), True, True)
    assert result.verdict == VerdictLabel.SUSPICIOUS
    assert result.risk_score == 0.82
    assert "exactly match" in result.reason


def test_missing_txn_id_is_suspicious_not_a_ledger_miss():
    missing = ExtractedPayment(amount=None, txn_id=None, time=None, sender=None, payment_app=None, confidence=0.0)
    result = VerdictAgent(MockProvider()).decide(missing, MatchResult(id_found=False, is_duplicate=False, amount_match=None, time_diff_seconds=None), None, False)
    assert result.verdict == VerdictLabel.SUSPICIOUS


def test_real_requires_complete_consistent_fields():
    result = VerdictAgent(MockProvider()).decide(payment(), MatchResult(id_found=True, is_duplicate=False, amount_match=True, time_diff_seconds=2), True, True)
    assert result.verdict == VerdictLabel.REAL
    assert result.risk_score == 0.03
