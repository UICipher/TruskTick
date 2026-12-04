"""
Tests for GAP 3 — Runtime permission enforcement.

Proves that the security guards are ACTUALLY connected to the runtime,
not just tested in isolation. Covers:
- Authorised agents can perform their allowed actions.
- Unauthorised agents are blocked at the guarded runtime layer.
- Explicitly denied operations (write_ledger, write_used_ids, write_events)
  are always blocked regardless of agent.
- Unknown and inactive agents are denied by default.
- Unknown actions are denied by default.
- GuardianHooks.guard_operation enforces policy at runtime.
- GuardianHooks.check_state_modification blocks write operations.
- Guarded StateStore blocks agents from writing ledger / used_ids / events.
- Guarded MatcherTools blocks agents without MATCHER permissions.
- The LLM (verdict_agent) cannot write to any state store.
"""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from app.agentdna.guards import GuardDeniedError
from app.agentdna.integration import AgentDNAGovernor


@pytest.fixture()
def governor() -> AgentDNAGovernor:
    return AgentDNAGovernor()


@pytest.fixture()
def ledger_csv(tmp_path: Path) -> Path:
    p = tmp_path / "ledger.csv"
    p.write_text(
        "shop_id,txn_id,amount,time,sender,app\n"
        "shop_demo,TT-001,1500.00,2026-11-01T10:00:00Z,Ali,EasyPaisa\n",
        encoding="utf-8",
    )
    return p


@pytest.fixture()
def state_store(tmp_path: Path):
    try:
        from app.ledger.state_store import StateStore
        return StateStore(tmp_path / "state.sqlite3")
    except ImportError:
        import sqlite3

        class _StandaloneStateStore:
            def __init__(self, path: Path) -> None:
                self.path = path
                with sqlite3.connect(path) as db:
                    db.execute("CREATE TABLE IF NOT EXISTS used_ids (shop_id TEXT, txn_id TEXT, PRIMARY KEY(shop_id, txn_id))")
                    db.execute("CREATE TABLE IF NOT EXISTS shop_ledger (shop_id TEXT, txn_id TEXT, amount TEXT, time TEXT, sender TEXT, app TEXT, PRIMARY KEY(shop_id, txn_id))")
                    db.execute("CREATE TABLE IF NOT EXISTS verification_events (shop_id TEXT, txn_id TEXT, verdict TEXT, amount TEXT)")

            def check_duplicate(self, shop_id: str, txn_id: str) -> bool:
                with sqlite3.connect(self.path) as db:
                    return db.execute("SELECT 1 FROM used_ids WHERE shop_id=? AND txn_id=?", (shop_id, txn_id)).fetchone() is not None

            def mark_used_if_new(self, shop_id: str, txn_id: str) -> bool:
                try:
                    with sqlite3.connect(self.path) as db:
                        db.execute("INSERT INTO used_ids(shop_id, txn_id) VALUES (?, ?)", (shop_id, txn_id))
                    return True
                except sqlite3.IntegrityError:
                    return False

            def write_shop_ledger(self, shop_id: str, rows, mode: str) -> int:
                with sqlite3.connect(self.path) as db:
                    if mode == "replace":
                        db.execute("DELETE FROM shop_ledger WHERE shop_id=?", (shop_id,))
                    db.executemany("INSERT INTO shop_ledger VALUES (?, ?, ?, ?, ?, ?)", [(shop_id, *r) for r in rows])
                    return int(db.execute("SELECT COUNT(*) FROM shop_ledger WHERE shop_id=?", (shop_id,)).fetchone()[0])

            def find_ledger_transaction(self, shop_id: str, txn_id: str):
                with sqlite3.connect(self.path) as db:
                    return db.execute("SELECT shop_id, txn_id, amount, time, sender, app FROM shop_ledger WHERE shop_id=? AND txn_id=?", (shop_id, txn_id)).fetchone()

            def ledger_count(self, shop_id: str) -> int:
                with sqlite3.connect(self.path) as db:
                    return int(db.execute("SELECT COUNT(*) FROM shop_ledger WHERE shop_id=?", (shop_id,)).fetchone()[0])

            def seed_ledger_rows(self, rows) -> None:
                with sqlite3.connect(self.path) as db:
                    db.executemany("INSERT OR IGNORE INTO shop_ledger VALUES (?, ?, ?, ?, ?, ?)", list(rows))

            def record_event(self, shop_id: str, txn_id: str | None, verdict: str, amount: Decimal | None) -> None:
                with sqlite3.connect(self.path) as db:
                    db.execute("INSERT INTO verification_events VALUES (?, ?, ?, ?)", (shop_id, txn_id, verdict, str(amount) if amount is not None else None))

            def report_rows(self, days: int, shop_id: str):
                with sqlite3.connect(self.path) as db:
                    return db.execute("SELECT shop_id, txn_id, verdict, amount FROM verification_events WHERE shop_id=?", (shop_id,)).fetchall()

            def history_rows(self, shop_id: str, limit: int):
                return []

        return _StandaloneStateStore(tmp_path / "state.sqlite3")


@pytest.fixture()
def guarded_store(governor, ledger_csv, state_store):
    return governor.create_guarded_state_store(state_store)


@pytest.fixture()
def guarded_tools(governor, ledger_csv, state_store):
    try:
        from app.agents.matcher import MatcherTools
        from app.ledger.repository import LedgerRepository
        repo = LedgerRepository(ledger_csv, state_store)
        raw_tools = MatcherTools(repo, state_store)
    except ImportError:
        import csv

        class _StandaloneMatcherTools:
            def __init__(self, csv_path: Path, st) -> None:
                self._state = st
                with csv_path.open(newline="", encoding="utf-8") as f:
                    rows = [(r["shop_id"], r["txn_id"], r["amount"], r["time"], r["sender"], r["app"]) for r in csv.DictReader(f)]
                st.seed_ledger_rows(rows)

            def find_txn(self, shop_id: str, txn_id: str):
                return self._state.find_ledger_transaction(shop_id, txn_id)

            def check_duplicate(self, shop_id: str, txn_id: str) -> bool:
                return self._state.check_duplicate(shop_id, txn_id)

            @staticmethod
            def compare_amount(a: Decimal, b: Decimal) -> bool:
                return a == b

            def compare_time(self, receipt_time: str, ledger_time: str) -> int | None:
                return 0 if receipt_time == ledger_time else 60

        raw_tools = _StandaloneMatcherTools(ledger_csv, state_store)
    return governor.create_guarded_matcher_tools(raw_tools)


class TestAuthorisedAgentActions:
    """Authorised agents must be able to perform their permitted actions at runtime."""

    def test_reader_agent_can_read_payment(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("reader_agent", "read_payment").allowed is True

    def test_matcher_agent_can_find_txn(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "find_txn").allowed is True

    def test_matcher_agent_can_check_duplicate(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "check_duplicate").allowed is True

    def test_matcher_agent_can_compare_amount(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "compare_amount").allowed is True

    def test_matcher_agent_can_compare_time(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "compare_time").allowed is True

    def test_verdict_agent_can_explain_verdict(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("verdict_agent", "explain_verdict").allowed is True

    def test_report_agent_can_read_events(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("report_agent", "read_events").allowed is True

    def test_guardian_agent_can_evaluate_policy(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("guardian_agent", "evaluate_policy").allowed is True

    def test_guardian_agent_can_write_audit(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("guardian_agent", "write_audit").allowed is True


class TestUnauthorisedAgentsBlocked:
    """Agents must be blocked when attempting actions outside their permission set."""

    def test_reader_cannot_find_txn(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("reader_agent", "find_txn").allowed is False

    def test_reader_cannot_check_duplicate(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("reader_agent", "check_duplicate").allowed is False

    def test_reader_cannot_compare_amount(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("reader_agent", "compare_amount").allowed is False

    def test_matcher_cannot_read_payment(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "read_payment").allowed is False

    def test_matcher_cannot_explain_verdict(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "explain_verdict").allowed is False

    def test_verdict_cannot_find_txn(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("verdict_agent", "find_txn").allowed is False

    def test_report_cannot_read_payment(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("report_agent", "read_payment").allowed is False

    def test_report_cannot_compare_amount(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("report_agent", "compare_amount").allowed is False


class TestExplicitlyDeniedOperations:
    """LEDGER_WRITE, USED_IDS_WRITE, EVENTS_WRITE must be denied for all agents."""

    @pytest.mark.parametrize("agent_id", [
        "reader_agent",
        "matcher_agent",
        "verdict_agent",
        "report_agent",
        "guardian_agent",
    ])
    def test_ledger_write_denied_for_all_agents(
        self, governor: AgentDNAGovernor, agent_id: str
    ) -> None:
        assert governor.ledger_write_guard.check_write(agent_id).allowed is False

    @pytest.mark.parametrize("agent_id", [
        "reader_agent",
        "matcher_agent",
        "verdict_agent",
        "report_agent",
        "guardian_agent",
    ])
    def test_used_ids_write_denied_for_all_agents(
        self, governor: AgentDNAGovernor, agent_id: str
    ) -> None:
        assert governor.used_ids_write_guard.check_write(agent_id).allowed is False

    @pytest.mark.parametrize("agent_id", [
        "reader_agent",
        "matcher_agent",
        "verdict_agent",
        "report_agent",
        "guardian_agent",
    ])
    def test_events_write_denied_for_all_agents(
        self, governor: AgentDNAGovernor, agent_id: str
    ) -> None:
        assert governor.events_write_guard.check_write(agent_id).allowed is False


class TestUnknownAgentsDeniedByDefault:
    def test_unknown_agent_denied_read_payment(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("rogue_agent", "read_payment").allowed is False

    def test_unknown_agent_denied_find_txn(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("unknown_bot", "find_txn").allowed is False

    def test_unknown_agent_denied_write_audit(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("intruder", "write_audit").allowed is False

    def test_empty_agent_id_denied(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("", "read_payment").allowed is False


class TestUnknownActionsDeniedByDefault:
    def test_unknown_action_denied_for_authorised_agent(
        self, governor: AgentDNAGovernor
    ) -> None:
        assert governor.guard.check("reader_agent", "UNKNOWN_ACTION_XYZ").allowed is False

    def test_delete_database_denied(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("guardian_agent", "delete_database").allowed is False

    def test_shell_exec_denied(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("matcher_agent", "shell_exec").allowed is False


class TestGuardianHooksRuntimeEnforcement:
    """Verify GuardianHooks actually enforces policies at runtime."""

    def test_guard_operation_executes_authorised_action(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        assert hooks.guard_operation("reader_agent", "read_payment", lambda: "REAL") == "REAL"

    def test_guard_operation_blocks_unauthorised_action(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        with pytest.raises(GuardDeniedError):
            hooks.guard_operation("reader_agent", "find_txn", lambda: "should_not_run")

    def test_guard_operation_blocks_verdict_agent_writing_ledger(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        with pytest.raises(GuardDeniedError):
            hooks.guard_operation("verdict_agent", "write_ledger", lambda: "FAKE")

    def test_check_state_modification_returns_false_for_all_write_ops(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        for agent_id in [
            "reader_agent", "matcher_agent", "verdict_agent",
            "report_agent", "guardian_agent",
        ]:
            assert hooks.check_state_modification(agent_id, "write_ledger") is False
            assert hooks.check_state_modification(agent_id, "write_used_ids") is False
            assert hooks.check_state_modification(agent_id, "write_events") is False

    def test_check_agent_action_authorised(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        assert hooks.check_agent_action("reader_agent", "read_payment") is True
        assert hooks.check_agent_action("matcher_agent", "compare_amount") is True
        assert hooks.check_agent_action("verdict_agent", "explain_verdict") is True

    def test_check_agent_action_unauthorised(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        assert hooks.check_agent_action("reader_agent", "find_txn") is False
        assert hooks.check_agent_action("verdict_agent", "compare_amount") is False


class TestGuardedStateStoreRuntime:
    """GuardedStateStore must block agent writes in real operation."""

    def test_agent_cannot_write_used_ids(self, guarded_store) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_store.mark_used_if_new("shop_demo", "TT-001", agent_id="reader_agent")

    def test_system_can_write_used_ids_without_agent_id(self, guarded_store) -> None:
        assert guarded_store.mark_used_if_new("shop_demo", "TT-002") is True

    def test_agent_cannot_record_event(self, guarded_store) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_store.record_event(
                "shop_demo", "TT-001", "REAL", Decimal("1500.00"),
                agent_id="verdict_agent",
            )


class TestGuardedMatcherToolsRuntime:
    """MatcherTools must enforce permissions when called with agent_id."""

    def test_matcher_agent_can_compare_amount(self, guarded_tools) -> None:
        assert guarded_tools.compare_amount(
            Decimal("1500.00"), Decimal("1500.00"), agent_id="matcher_agent"
        ) is True

    def test_reader_agent_cannot_compare_amount(self, guarded_tools) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_tools.compare_amount(
                Decimal("1500.00"), Decimal("1500.00"), agent_id="reader_agent"
            )

    def test_verdict_agent_cannot_find_txn(self, guarded_tools) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_tools.find_txn("shop_demo", "TT-001", agent_id="verdict_agent")

    def test_report_agent_cannot_check_duplicate(self, guarded_tools) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_tools.check_duplicate("shop_demo", "TT-001", agent_id="report_agent")

    def test_unknown_agent_cannot_compare_time(self, guarded_tools) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_tools.compare_time(
                "2026-11-01T10:00:00Z", "2026-11-01T10:00:00Z",
                agent_id="unknown_agent",
            )


class TestLLMCannotOverridePolicy:
    def test_verdict_agent_cannot_write_ledger(self, governor: AgentDNAGovernor) -> None:
        assert governor.ledger_write_guard.check_write("verdict_agent").allowed is False

    def test_verdict_agent_cannot_modify_used_ids(self, governor: AgentDNAGovernor) -> None:
        assert governor.used_ids_write_guard.check_write("verdict_agent").allowed is False

    def test_verdict_agent_cannot_read_payment(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("verdict_agent", "read_payment").allowed is False

    def test_verdict_agent_cannot_find_transactions(self, governor: AgentDNAGovernor) -> None:
        assert governor.guard.check("verdict_agent", "find_txn").allowed is False


class TestHardenedGuardsAndAudit:
    def test_guarded_store_has_no_raw_store_escape_hatch(self, guarded_store) -> None:
        assert not hasattr(guarded_store, "raw_store")

    def test_omitted_agent_id_denied_by_default_on_guarded_tools_and_store(
        self, guarded_tools, guarded_store
    ) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_tools.find_txn("shop_demo", "TT-001")
        with pytest.raises(GuardDeniedError):
            guarded_tools.check_duplicate("shop_demo", "TT-001")
        with pytest.raises(GuardDeniedError):
            guarded_tools.compare_amount(Decimal("10.00"), Decimal("10.00"))
        with pytest.raises(GuardDeniedError):
            guarded_tools.compare_time("2026-11-01T10:00:00Z", "2026-11-01T10:00:00Z")
        with pytest.raises(GuardDeniedError):
            guarded_store.check_duplicate("shop_demo", "TT-001")
        with pytest.raises(GuardDeniedError):
            guarded_store.find_ledger_transaction("shop_demo", "TT-001")
        with pytest.raises(GuardDeniedError):
            guarded_store.report_rows(7, "shop_demo")
        with pytest.raises(GuardDeniedError):
            guarded_store.history_rows("shop_demo", 10)

    def test_bound_default_agent_id_still_enforces_policy_and_rejects_cross_role(
        self, governor: AgentDNAGovernor
    ) -> None:
        from app.agentdna.identity import AgentIdentity, AgentRole, AgentStatus
        from app.agentdna.permissions import MATCHER_PERMISSIONS

        class _Tools:
            def find_txn(self, shop_id, txn_id):
                return ("ok",)

            def check_duplicate(self, shop_id, txn_id):
                return False

            def compare_amount(self, a, b):
                return a == b

            def compare_time(self, a, b):
                return 0

        bound_tools = governor.create_guarded_matcher_tools(_Tools(), default_agent_id="matcher_agent")
        assert bound_tools.find_txn("shop_demo", "TT-001") == ("ok",)
        with pytest.raises(GuardDeniedError):
            bound_tools.find_txn("shop_demo", "TT-001", agent_id="reader_agent")

        governor.registry.register(
            AgentIdentity("matcher_agent", "Matcher", AgentRole.MATCHER, MATCHER_PERMISSIONS, AgentStatus.INACTIVE)
        )
        with pytest.raises(GuardDeniedError):
            bound_tools.find_txn("shop_demo", "TT-001")

    def test_seed_ledger_rows_and_ledger_count_enforce_agent_id(self, guarded_store) -> None:
        with pytest.raises(GuardDeniedError):
            guarded_store.seed_ledger_rows([], agent_id="matcher_agent")
        with pytest.raises(GuardDeniedError):
            guarded_store.ledger_count("shop_demo", agent_id="reader_agent")
        assert guarded_store.ledger_count("shop_demo", agent_id="matcher_agent") >= 0

    def test_policy_engine_denies_action_without_mapped_permissions(self) -> None:
        from app.agentdna.policies import ACTION_PERMISSION_MAP, PolicyVerdict

        gov = AgentDNAGovernor()
        orig = dict(ACTION_PERMISSION_MAP)
        try:
            ACTION_PERMISSION_MAP["check_input"] = frozenset()
            decision = gov.policy_engine.evaluate("guardian_agent", "check_input")
            assert decision.verdict == PolicyVerdict.DENY
        finally:
            ACTION_PERMISSION_MAP.update(orig)

    def test_audit_log_redacts_nested_secrets_and_is_thread_safe(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from app.agentdna.audit import AuditAction, AuditLog, AuditOutcome

        log = AuditLog()
        ev = log.record(
            "guardian_agent",
            AuditAction.SECURITY_EVENT,
            AuditOutcome.SUCCESS,
            "Nested check",
            context={"nested": {"api_key": "supersecret", "authorization": "Bearer abc", "ok": "visible"}},
        )
        assert ev.context["nested"]["api_key"] == "***REDACTED***"
        assert ev.context["nested"]["authorization"] == "***REDACTED***"
        assert ev.context["nested"]["ok"] == "visible"

        def worker(idx: int) -> None:
            for j in range(25):
                log.record("guardian_agent", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, f"t{idx}-{j}")

        with ThreadPoolExecutor(max_workers=8) as pool:
            for f in [pool.submit(worker, i) for i in range(8)]:
                f.result()

        assert len(log) == 100
        assert log.total_recorded == 201
        assert log.evicted_count == 101
        assert log.verify_chain() is True
