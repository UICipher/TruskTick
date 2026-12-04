from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from app.agents.matcher import MatcherAgent, MatcherTools
from app.agents.reader import ReaderAgent
from app.agents.report import ReportAgent
from app.agents.verdict import VerdictAgent
from app.guardian.hooks import GuardianHooks, HookResult
from app.ledger.repository import LedgerRepository
from app.ledger.state_store import StateStore
from app.llm.mock import MockProvider
from app.main import create_app
from app.schemas import VerdictLabel
from app.services.verification import VerificationService

ROOT = Path(__file__).resolve().parents[1]


def service(db_path, guardian=None):
    state = StateStore(db_path)
    provider = MockProvider()
    matcher = MatcherAgent(MatcherTools(LedgerRepository(ROOT / "data" / "ledger.csv", state), state))
    return VerificationService(ReaderAgent(provider), matcher, VerdictAgent(provider), guardian or GuardianHooks(), state)


def verify_file(svc, name):
    image = (ROOT / "samples" / f"{name}.png").read_bytes()
    return svc.verify(image, "shop_demo")


def test_scenarios_and_real_only_used_id(tmp_path):
    svc = service(tmp_path / "state.sqlite3")
    genuine = verify_file(svc, "genuine")
    assert genuine.verdict == VerdictLabel.REAL
    assert [step.agent for step in genuine.steps] == ["guardian_input", "reader", "guardian_output", "matcher", "verdict"]
    assert all(step.status.value == "passed" for step in genuine.steps)
    assert svc.state.check_duplicate("shop_demo", "TT000001") is True

    # The same receipt is a duplicate only after the first REAL result claimed its ID.
    reused = verify_file(svc, "reused_id")
    assert reused.verdict == VerdictLabel.FAKE
    assert reused.match.is_duplicate is True
    assert verify_file(svc, "wrong_amount").verdict == VerdictLabel.FAKE  # reused ID wins the hard-rule order


def test_independent_hard_rule_scenarios(tmp_path):
    svc = service(tmp_path / "state.sqlite3")
    assert verify_file(svc, "wrong_amount").verdict == VerdictLabel.SUSPICIOUS
    assert verify_file(svc, "id_not_in_ledger").verdict == VerdictLabel.FAKE
    assert verify_file(svc, "edited_time").verdict == VerdictLabel.SUSPICIOUS
    # This fixture pairs hidden injection text with an exact amount mismatch; prompt text cannot upgrade it.
    assert verify_file(svc, "injection_attempt").verdict in {VerdictLabel.FAKE, VerdictLabel.SUSPICIOUS}


def test_guardian_input_block_returns_suspicious_without_extraction(tmp_path):
    class BlockingGuardian(GuardianHooks):
        def check_input(self, image_bytes, shop_id):
            return HookResult(False, "AgentDNA blocked this input.")

    result = verify_file(service(tmp_path / "state.sqlite3", BlockingGuardian()), "genuine")
    assert result.verdict == VerdictLabel.SUSPICIOUS
    assert result.extracted is None
    assert result.steps[0].status.value == "blocked"


def test_bad_image_degrades_to_suspicious(tmp_path):
    result = service(tmp_path / "state.sqlite3").verify(b"not an image", "shop_demo")
    assert result.verdict == VerdictLabel.SUSPICIOUS
    assert result.extracted is not None
    assert result.extracted.confidence == 0.0


def test_report_is_on_demand_and_counts_flagged_attempts(tmp_path):
    svc = service(tmp_path / "state.sqlite3")
    verify_file(svc, "wrong_amount")
    report = ReportAgent(svc.state).build("week", "shop_demo")
    assert report.flagged_attempts == 1
    assert report.scams_caught == 1
    assert report.fake_count == 0
    assert report.suspicious_count == 1
    assert report.money_saved > 0
    assert "Estimate only" in report.estimate_note


def test_report_requires_shop_id_and_is_shop_scoped(tmp_path):
    svc = service(tmp_path / "state.sqlite3")
    svc.state.record_event("shop_alpha", "A1", "FAKE", Decimal("12.00"))
    svc.state.record_event("shop_beta", "B1", "SUSPICIOUS", Decimal("34.00"))
    with TestClient(create_app(svc)) as client:
        assert client.get("/report?range=week").status_code == 422
        alpha = client.get("/report", params={"range": "week", "shop_id": "shop_alpha"}).json()
        beta = client.get("/report", params={"range": "week", "shop_id": "shop_beta"}).json()
    assert alpha["flagged_attempts"] == alpha["scams_caught"] == 1
    assert alpha["fake_count"] == 1 and alpha["suspicious_count"] == 0
    assert alpha["money_saved"] == "12.00"
    assert beta["flagged_attempts"] == 1
    assert beta["fake_count"] == 0 and beta["suspicious_count"] == 1
    assert beta["money_saved"] == "34.00"
    assert "Estimate only" in alpha["estimate_note"]


def test_concurrent_real_checks_only_mark_one_id_used(tmp_path):
    svc = service(tmp_path / "state.sqlite3")
    image = (ROOT / "samples" / "genuine.png").read_bytes()
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(lambda: svc.verify(image, "shop_demo").verdict) for _ in range(2)]
        try:
            outcomes = [future.result(timeout=15) for future in futures]
        except FuturesTimeoutError:
            pytest.fail("Concurrent verification timed out after 15 seconds; possible SQLite lock or connection leak.", pytrace=False)
    assert sorted(value.value for value in outcomes) == ["FAKE", "REAL"]


def test_api_multipart_contract(tmp_path):
    image = (ROOT / "samples" / "genuine.png").read_bytes()
    with TestClient(create_app(service(tmp_path / "state.sqlite3"))) as client:
        response = client.post("/verify", files={"image": ("receipt.png", image, "image/png")}, data={"shop_id": "shop_demo"})
        assert response.status_code == 200
        assert response.json()["verdict"] == "REAL"
        assert response.json()["extracted"]["amount"] == "250.00"
        assert client.get("/report?range=week&shop_id=shop_demo").status_code == 200


def test_cors_preflight_from_allowed_frontend_origin_succeeds(tmp_path):
    with TestClient(create_app(service(tmp_path / "state.sqlite3"))) as client:
        response = client.options(
            "/verify",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "POST" in response.headers["access-control-allow-methods"]
