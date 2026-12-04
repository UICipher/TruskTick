from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.agents.matcher import MatcherAgent, MatcherTools
from app.agents.reader import ReaderAgent
from app.agents.verdict import VerdictAgent
from app.guardian.hooks import GuardianHooks
from app.ledger.repository import LedgerRepository
from app.ledger.state_store import StateStore
from app.ledger.upload import LedgerCsvError, parse_ledger_csv
from app.llm.mock import MockProvider
from app.main import create_app
from app.services.verification import VerificationService

ROOT = Path(__file__).resolve().parents[1]


def build_client(db_path):
    state = StateStore(db_path)
    provider = MockProvider()
    ledger = LedgerRepository(ROOT / "data" / "ledger.csv", state)
    service = VerificationService(
        ReaderAgent(provider),
        MatcherAgent(MatcherTools(ledger, state)),
        VerdictAgent(provider),
        GuardianHooks(),
        state,
    )
    return TestClient(create_app(service)), service


def upload(client, shop_id, csv_text, mode="replace"):
    return client.post(
        "/ledger/upload",
        files={"file": ("payments.csv", csv_text.encode("utf-8"), "text/csv")},
        data={"shop_id": shop_id, "mode": mode},
    )


VALID_CSV = "txn_id,amount,time,sender,app\nTXN_A1,100.50,2026-11-01T13:00:00+05:00,Ayesha Khan,TestPay\n"


def test_valid_upload_is_stored_and_counted_per_shop(tmp_path):
    client, service = build_client(tmp_path / "state.sqlite3")
    response = upload(client, "shop_alpha", VALID_CSV)
    assert response.status_code == 200, response.text
    assert response.json() == {"shop_id": "shop_alpha", "mode": "replace", "uploaded_rows": 1, "ledger_count": 1}
    count = client.get("/ledger/count", params={"shop_id": "shop_alpha"})
    assert count.status_code == 200
    assert count.json() == {"shop_id": "shop_alpha", "count": 1}
    assert service.matcher.tools.find_txn("shop_alpha", "TXN_A1") is not None


def test_malformed_csv_returns_clear_422(tmp_path):
    client, _ = build_client(tmp_path / "state.sqlite3")
    response = upload(client, "shop_alpha", "id,total\nTXN_A1,100\n")
    assert response.status_code == 422
    assert "missing required columns" in response.json()["detail"].lower()


def test_duplicate_ids_in_file_are_rejected(tmp_path):
    client, _ = build_client(tmp_path / "state.sqlite3")
    text = "txn_id,amount,time,sender,app\nTXN_A1,100,2026-11-01T13:00:00+05:00,Ayesha,TestPay\nTXN_A1,200,2026-11-01T14:00:00+05:00,Bilal,TestPay\n"
    response = upload(client, "shop_alpha", text)
    assert response.status_code == 422
    assert "duplicate txn_id" in response.json()["detail"].lower()


def test_invalid_amount_and_txn_id_are_rejected(tmp_path):
    client, _ = build_client(tmp_path / "state.sqlite3")
    bad_amount = upload(client, "shop_alpha", "txn_id,amount,time,sender,app\nTXN_A1,NaN,2026-11-01T13:00:00+05:00,Ayesha,TestPay\n")
    bad_id = upload(client, "shop_alpha", "txn_id,amount,time,sender,app\nTXN/1,100,2026-11-01T13:00:00+05:00,Ayesha,TestPay\n")
    assert bad_amount.status_code == 422
    assert "finite positive decimal" in bad_amount.json()["detail"].lower()
    assert bad_id.status_code == 422
    assert "invalid txn_id" in bad_id.json()["detail"].lower()


def test_append_and_replace_modes_have_expected_behavior(tmp_path):
    client, service = build_client(tmp_path / "state.sqlite3")
    assert upload(client, "shop_alpha", VALID_CSV).status_code == 200
    second = "txn_id,amount,time,sender,app\nTXN_B2,200,2026-11-01T14:00:00+05:00,Bilal,TestPay\n"
    appended = upload(client, "shop_alpha", second, mode="append")
    assert appended.status_code == 200
    assert appended.json()["ledger_count"] == 2
    replacement = "txn_id,amount,time,sender,app\nTXN_C3,300,2026-11-01T15:00:00+05:00,Hira,TestPay\n"
    replaced = upload(client, "shop_alpha", replacement, mode="replace")
    assert replaced.status_code == 200
    assert replaced.json()["ledger_count"] == 1
    assert service.matcher.tools.find_txn("shop_alpha", "TXN_A1") is None
    assert service.matcher.tools.find_txn("shop_alpha", "TXN_C3") is not None


def test_append_conflict_with_existing_id_is_rejected_atomically(tmp_path):
    client, _ = build_client(tmp_path / "state.sqlite3")
    assert upload(client, "shop_alpha", VALID_CSV).status_code == 200
    response = upload(client, "shop_alpha", VALID_CSV, mode="append")
    assert response.status_code == 422
    assert "already exist" in response.json()["detail"]
    assert client.get("/ledger/count", params={"shop_id": "shop_alpha"}).json()["count"] == 1


def test_one_shop_cannot_see_another_shops_uploaded_rows(tmp_path):
    client, service = build_client(tmp_path / "state.sqlite3")
    assert upload(client, "shop_alpha", VALID_CSV).status_code == 200
    assert client.get("/ledger/count", params={"shop_id": "shop_beta"}).json()["count"] == 0
    assert service.matcher.tools.find_txn("shop_beta", "TXN_A1") is None


def test_parser_enforces_max_rows_and_rejects_bad_time(monkeypatch):
    two_rows = (
        "txn_id,amount,time,sender,app\n"
        "TXN_A1,100,2026-11-01T13:00:00+05:00,Ayesha,TestPay\n"
        "TXN_B2,200,2026-11-01T14:00:00+05:00,Bilal,TestPay\n"
    ).encode("utf-8")
    with pytest.raises(LedgerCsvError, match="maximum of 1 rows"):
        parse_ledger_csv(two_rows, max_rows=1, default_timezone="Asia/Karachi")

    # This unit test isolates row-format reporting from the machine's installed timezone database.
    import app.ledger.upload as upload_module
    monkeypatch.setattr(upload_module, "validate_timezone", lambda _: None)
    bad_time = "txn_id,amount,time,sender,app\nTXN_A1,100,garbage,Ayesha,TestPay\n".encode("utf-8")
    with pytest.raises(LedgerCsvError, match=r"Row 2 has an invalid time.*Accepted formats"):
        parse_ledger_csv(bad_time, max_rows=10, default_timezone="Asia/Karachi")


def test_csv_file_size_limit_returns_clear_422(tmp_path, monkeypatch):
    import app.main as main_module

    client, _ = build_client(tmp_path / "state.sqlite3")
    monkeypatch.setattr(main_module, "settings", replace(main_module.settings, max_ledger_bytes=16))
    response = upload(client, "shop_alpha", VALID_CSV)
    assert response.status_code == 422
    assert "upload limit" in response.json()["detail"].lower()


def test_missing_timezone_database_is_server_error_not_row_validation(tmp_path, monkeypatch):
    import app.ledger.upload as upload_module

    client, _ = build_client(tmp_path / "state.sqlite3")
    monkeypatch.setattr(
        upload_module,
        "validate_timezone",
        lambda name: (_ for _ in ()).throw(RuntimeError(f"Timezone '{name}' not found. Install tzdata (pip install tzdata).")),
    )
    bad_time = "txn_id,amount,time,sender,app\nTXN_A1,100,garbage,Ayesha,TestPay\n"
    response = upload(client, "shop_alpha", bad_time)
    assert response.status_code == 500
    assert "tzdata" in response.json()["detail"].lower()
    assert "row 2 has an invalid time" not in response.json()["detail"].lower()
