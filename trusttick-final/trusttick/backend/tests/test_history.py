from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient

from app.agents.matcher import MatcherAgent, MatcherTools
from app.agents.reader import ReaderAgent
from app.agents.verdict import VerdictAgent
from app.guardian.hooks import GuardianHooks, HookResult
from app.ledger.repository import LedgerRepository
from app.ledger.state_store import StateStore
from app.llm.mock import MockProvider
from app.main import create_app
from app.schemas import ExtractedPayment, PipelineStep, StepStatus, VerdictLabel, VerifyResponse
from app.services.verification import VerificationService

ROOT = Path(__file__).resolve().parents[1]


def build_service(db_path, guardian=None):
    state = StateStore(db_path)
    provider = MockProvider()
    ledger = LedgerRepository(ROOT / "data" / "ledger.csv", state)
    service = VerificationService(
        ReaderAgent(provider),
        MatcherAgent(MatcherTools(ledger, state)),
        VerdictAgent(provider),
        guardian or GuardianHooks(),
        state,
    )
    return service


def response(reason, txn_id):
    return VerifyResponse(
        steps=[PipelineStep(agent="matcher", status=StepStatus.PASSED, detail="Ledger checked.")],
        extracted=ExtractedPayment(
            amount=Decimal("42.50"),
            txn_id=txn_id,
            time="2026-11-01T13:00:00+05:00",
            sender="Demo Sender",
            payment_app="TestPay",
            confidence=0.99,
        ),
        verdict=VerdictLabel.FAKE,
        risk_score=0.97,
        reason=reason,
    )


def test_history_is_shop_scoped_ordered_and_uses_string_amount(tmp_path):
    service = build_service(tmp_path / "state.sqlite3")
    service.state.record_verification("shop_alpha", response("older record", "TXN_001"))
    service.state.record_verification("shop_alpha", response("newer record", "TXN_002"))
    service.state.record_verification("shop_beta", response("private beta record", "TXN_003"))

    with TestClient(create_app(service)) as client:
        assert client.get("/history").status_code == 422
        assert client.get("/history", params={"shop_id": "invalid!"}).status_code == 422
        alpha = client.get("/history", params={"shop_id": "shop_alpha"})
        beta = client.get("/history", params={"shop_id": "shop_beta"})

    assert alpha.status_code == 200
    alpha_body = alpha.json()
    assert set(alpha_body) == {"shop_id", "items"}
    assert alpha_body["shop_id"] == "shop_alpha"
    assert [item["reason"] for item in alpha_body["items"]] == ["newer record", "older record"]
    assert alpha_body["items"][0]["id"] > alpha_body["items"][1]["id"]
    assert alpha_body["items"][0]["amount"] == "42.50"
    assert alpha_body["items"][0]["steps"] == [{"agent": "matcher", "status": "passed", "detail": "Ledger checked."}]
    assert all("image" not in item for item in alpha_body["items"])
    assert [item["reason"] for item in beta.json()["items"]] == ["private beta record"]
    assert all(item["reason"] != "private beta record" for item in alpha_body["items"])


def test_history_limit_defaults_and_caps_at_one_hundred(tmp_path):
    service = build_service(tmp_path / "state.sqlite3")
    for index in range(105):
        service.state.record_verification("shop_alpha", response(f"record {index}", f"TXN_{index:03d}"))

    with TestClient(create_app(service)) as client:
        default_page = client.get("/history", params={"shop_id": "shop_alpha"})
        capped_page = client.get("/history", params={"shop_id": "shop_alpha", "limit": 1000})

    assert len(default_page.json()["items"]) == 20
    items = capped_page.json()["items"]
    assert len(items) == 100
    assert items[0]["reason"] == "record 104"
    assert items[-1]["reason"] == "record 5"
    assert all(items[index]["id"] > items[index + 1]["id"] for index in range(len(items) - 1))


def test_verification_service_stores_history_without_image(tmp_path):
    service = build_service(tmp_path / "state.sqlite3")
    image = (ROOT / "samples" / "genuine.png").read_bytes()
    result = service.verify(image, "shop_demo")
    rows = service.state.history_rows("shop_demo", 20)
    assert len(rows) == 1
    assert rows[0][2] == result.verdict.value
    assert rows[0][4] == result.reason
    assert rows[0][8]
    with service.state._connection() as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(verification_history)")}
    assert "image" not in columns


def test_guardian_input_block_is_recorded_once(tmp_path):
    class InputBlocker(GuardianHooks):
        def check_input(self, image_bytes, shop_id):
            return HookResult(False, "Blocked by test hook.")

    service = build_service(tmp_path / "input-block.sqlite3", InputBlocker())
    result = service.verify(b"not persisted", "shop_demo")
    rows = service.state.history_rows("shop_demo", 20)
    assert result.verdict == VerdictLabel.SUSPICIOUS
    assert result.extracted is None
    assert len(rows) == 1
    assert rows[0][2] == "SUSPICIOUS"


def test_guardian_output_block_is_recorded_once(tmp_path):
    class OutputBlocker(GuardianHooks):
        def check_output(self, payment):
            return HookResult(False, "Blocked by test hook.")

    service = build_service(tmp_path / "output-block.sqlite3", OutputBlocker())
    image = (ROOT / "samples" / "genuine.png").read_bytes()
    result = service.verify(image, "shop_demo")
    rows = service.state.history_rows("shop_demo", 20)
    assert result.verdict == VerdictLabel.SUSPICIOUS
    assert result.extracted is not None
    assert len(rows) == 1
    assert rows[0][2] == "SUSPICIOUS"
