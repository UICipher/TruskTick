from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pytest

from app.agents.matcher import MatcherAgent, MatcherTools, _parse_time
from app.agents.verdict import VerdictAgent
from app.ledger.repository import LedgerRepository
from app.ledger.state_store import StateStore
from app.llm.mock import MockProvider
from app.schemas import ExtractedPayment, VerdictLabel

try:
    ZoneInfo("Asia/Karachi")
    _TZDB_AVAILABLE = True
except ZoneInfoNotFoundError:
    _TZDB_AVAILABLE = False

_NEEDS_TZDB = pytest.mark.skipif(not _TZDB_AVAILABLE, reason="timezone database intentionally unavailable")


def test_matcher_calls_explicit_tools_and_normalizes_timezones(tmp_path):
    ledger = tmp_path / "ledger.csv"
    ledger.write_text(
        "shop_id,txn_id,amount,time,sender,app\nshop_demo,TT000001,1500.00,2026-11-01T10:00:00Z,Ayesha Khan,TestPay\n",
        encoding="utf-8",
    )
    state = StateStore(tmp_path / "state.sqlite3")
    agent = MatcherAgent(MatcherTools(LedgerRepository(ledger), state))
    payment = ExtractedPayment.model_validate_json(
        '{"amount":"1500.00","txn_id":"TT000001","time":"2026-11-01T15:00:02+05:00","sender":"ayesha  khan","payment_app":"TestPay","confidence":0.9}'
    )
    result = agent.run("shop_demo", payment)
    assert result.result.id_found is True
    assert result.result.is_duplicate is False
    assert result.result.amount_match is True
    assert result.result.time_diff_seconds == 2
    assert result.sender_match is True
    assert result.tool_calls == ("find_txn", "check_duplicate", "compare_amount", "compare_time")


def test_amount_comparison_is_exact(tmp_path):
    ledger = tmp_path / "ledger.csv"
    ledger.write_text("shop_id,txn_id,amount,time,sender,app\nshop_demo,TT000001,1500.00,2026-11-01T10:00:00Z,Ayesha Khan,TestPay\n", encoding="utf-8")
    agent = MatcherAgent(MatcherTools(LedgerRepository(ledger), StateStore(tmp_path / "state.sqlite3")))
    payment = ExtractedPayment.model_validate_json(
        '{"amount":"1500.01","txn_id":"TT000001","time":"2026-11-01T10:00:00Z","sender":"Ayesha Khan","payment_app":"TestPay","confidence":0.9}'
    )
    assert agent.run("shop_demo", payment).result.amount_match is False
    assert agent.run("shop_demo", payment).result.id_found is True


@_NEEDS_TZDB
def test_naive_pakistan_time_matches_utc_ledger_entry_within_tolerance(tmp_path):
    ledger = tmp_path / "ledger.csv"
    ledger.write_text("shop_id,txn_id,amount,time,sender,app\nshop_demo,TT000001,1500.00,2026-11-01T08:00:00Z,Ayesha Khan,TestPay\n", encoding="utf-8")
    tools = MatcherTools(LedgerRepository(ledger), StateStore(tmp_path / "state.sqlite3"))
    assert tools.compare_time("2026-11-01T13:00:02", "2026-11-01T08:00:00Z") == 2


@pytest.mark.parametrize("receipt_time", [
    "2026-11-01T13:00:00+05:00",
    pytest.param("2026-11-01T13:00:00", marks=_NEEDS_TZDB),
    pytest.param("1 Nov 2026, 1:00 PM", marks=_NEEDS_TZDB),
    pytest.param("1 November 2026, 1:00 PM", marks=_NEEDS_TZDB),
    pytest.param("01/11/2026 13:00", marks=_NEEDS_TZDB),
    pytest.param("01/11/2026 13:00:00", marks=_NEEDS_TZDB),
    pytest.param("01/11/2026 01:00 PM", marks=_NEEDS_TZDB),
    pytest.param("01-11-2026 13:00", marks=_NEEDS_TZDB),
    pytest.param("01-11-2026 13:00:00", marks=_NEEDS_TZDB),
    pytest.param("2026/11/01 13:00", marks=_NEEDS_TZDB),
    pytest.param("2026-11-01 13:00", marks=_NEEDS_TZDB),
    pytest.param("2026-11-01 13:00:00", marks=_NEEDS_TZDB),
])
def test_supported_receipt_time_formats_parse_as_pakistan_local(receipt_time):
    parsed = _parse_time(receipt_time)
    assert parsed == datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc)


@_NEEDS_TZDB
def test_timezone_default_is_configurable(tmp_path):
    ledger = tmp_path / "ledger.csv"
    ledger.write_text("shop_id,txn_id,amount,time,sender,app\nshop_demo,TT000001,1500.00,2026-11-01T08:00:00Z,Ayesha Khan,TestPay\n", encoding="utf-8")
    tools = MatcherTools(LedgerRepository(ledger), StateStore(tmp_path / "state.sqlite3"), default_timezone="UTC")
    assert tools.compare_time("2026-11-01T13:00:00", "2026-11-01T08:00:00Z") == 5 * 60 * 60


def test_garbage_time_returns_none_and_verdict_is_suspicious(tmp_path):
    ledger = tmp_path / "ledger.csv"
    ledger.write_text("shop_id,txn_id,amount,time,sender,app\nshop_demo,TT000001,1500.00,2026-11-01T08:00:00Z,Ayesha Khan,TestPay\n", encoding="utf-8")
    tools = MatcherTools(LedgerRepository(ledger), StateStore(tmp_path / "state.sqlite3"))
    agent = MatcherAgent(tools)
    payment = ExtractedPayment.model_validate_json(
        '{"amount":"1500.00","txn_id":"TT000001","time":"not a date","sender":"Ayesha Khan","payment_app":"TestPay","confidence":0.99}'
    )
    matched = agent.run("shop_demo", payment)
    assert matched.result.time_diff_seconds is None
    verdict = VerdictAgent(MockProvider()).decide(payment, matched.result, matched.sender_match, True)
    assert verdict.verdict == VerdictLabel.SUSPICIOUS
