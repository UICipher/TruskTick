"""
Comprehensive tests for AgentDNA Governance Layer (Layer 2).

Covers:
- Agent identity registration and validation
- Unknown/inactive agent rejection
- Permission allow/deny checks
- Deny-by-default enforcement
- Policy evaluation (deterministic)
- Unauthorized tool execution prevention
- Protected state modification guards
- Audit event recording and chain integrity
- Failure-handling (fail-secure)
- GuardianHooks integration
- Regression: existing Layer 1 functionality preserved
"""

from __future__ import annotations

import pytest

from app.agentdna.audit import AuditAction, AuditLog, AuditOutcome
from app.agentdna.guards import (
    EventsWriteGuard,
    GuardDeniedError,
    LedgerWriteGuard,
    SecurityGuard,
    UsedIdsWriteGuard,
)
from app.agentdna.identity import (
    AgentIdentity,
    AgentInactiveError,
    AgentNotRegisteredError,
    AgentRole,
    AgentStatus,
    IdentityRegistry,
)
from app.agentdna.integration import AgentDNAGovernor, AgentDNAHooks
from app.agentdna.permissions import (
    DENIED_BY_DEFAULT,
    GUARDIAN_PERMISSIONS,
    MATCHER_PERMISSIONS,
    READER_PERMISSIONS,
    REPORT_PERMISSIONS,
    VERDICT_PERMISSIONS,
    Permission,
    PermissionChecker,
)
from app.agentdna.policies import (
    DENIED_ACTIONS,
    KNOWN_ACTIONS,
    PolicyDecision,
    PolicyEngine,
    PolicyVerdict,
)


# ════════════════════════════════════════════════════════════════════════
# IDENTITY TESTS
# ════════════════════════════════════════════════════════════════════════


class TestIdentityRegistry:
    """Tests for agent identity registration and lookup."""

    def test_register_and_retrieve_agent(self) -> None:
        registry = IdentityRegistry()
        agent = AgentIdentity(
            agent_id="test_agent",
            name="Test Agent",
            role=AgentRole.READER,
            permissions=READER_PERMISSIONS,
        )
        registry.register(agent)
        retrieved = registry.get("test_agent")
        assert retrieved.agent_id == "test_agent"
        assert retrieved.name == "Test Agent"
        assert retrieved.role == AgentRole.READER
        assert retrieved.permissions == READER_PERMISSIONS
        assert retrieved.status == AgentStatus.ACTIVE

    def test_unregistered_agent_raises_error(self) -> None:
        registry = IdentityRegistry()
        with pytest.raises(AgentNotRegisteredError, match="unknown_agent"):
            registry.get("unknown_agent")

    def test_validate_active_agent_succeeds(self) -> None:
        registry = IdentityRegistry()
        agent = AgentIdentity(
            agent_id="active_agent",
            name="Active Agent",
            role=AgentRole.READER,
            permissions=READER_PERMISSIONS,
        )
        registry.register(agent)
        result = registry.validate("active_agent")
        assert result.status == AgentStatus.ACTIVE

    def test_validate_inactive_agent_raises_error(self) -> None:
        registry = IdentityRegistry()
        agent = AgentIdentity(
            agent_id="inactive_agent",
            name="Inactive Agent",
            role=AgentRole.READER,
            permissions=READER_PERMISSIONS,
            status=AgentStatus.INACTIVE,
        )
        registry.register(agent)
        with pytest.raises(AgentInactiveError, match="inactive_agent"):
            registry.validate("inactive_agent")

    def test_validate_unregistered_agent_raises_error(self) -> None:
        registry = IdentityRegistry()
        with pytest.raises(AgentNotRegisteredError, match="ghost"):
            registry.validate("ghost")

    def test_is_registered_returns_boolean(self) -> None:
        registry = IdentityRegistry()
        assert registry.is_registered("missing") is False
        agent = AgentIdentity(
            agent_id="present",
            name="Present",
            role=AgentRole.READER,
            permissions=READER_PERMISSIONS,
        )
        registry.register(agent)
        assert registry.is_registered("present") is True

    def test_register_rejects_empty_agent_id(self) -> None:
        registry = IdentityRegistry()
        with pytest.raises(ValueError, match="agent_id"):
            registry.register(AgentIdentity(
                agent_id="", name="X", role=AgentRole.READER, permissions=frozenset(),
            ))

    def test_register_rejects_empty_name(self) -> None:
        registry = IdentityRegistry()
        with pytest.raises(ValueError, match="name"):
            registry.register(AgentIdentity(
                agent_id="x", name="", role=AgentRole.READER, permissions=frozenset(),
            ))

    def test_all_agents_returns_snapshot(self) -> None:
        registry = IdentityRegistry()
        agent = AgentIdentity(
            agent_id="snap", name="Snap", role=AgentRole.READER, permissions=frozenset(),
        )
        registry.register(agent)
        snapshot = registry.all_agents
        assert "snap" in snapshot
        # Mutations to the snapshot do not affect the registry.
        snapshot.pop("snap")
        assert registry.is_registered("snap")

    def test_re_registration_overwrites_identity(self) -> None:
        registry = IdentityRegistry()
        v1 = AgentIdentity(agent_id="a", name="V1", role=AgentRole.READER, permissions=frozenset())
        v2 = AgentIdentity(agent_id="a", name="V2", role=AgentRole.MATCHER, permissions=MATCHER_PERMISSIONS)
        registry.register(v1)
        registry.register(v2)
        assert registry.get("a").name == "V2"
        assert registry.get("a").role == AgentRole.MATCHER


# ════════════════════════════════════════════════════════════════════════
# PERMISSION TESTS
# ════════════════════════════════════════════════════════════════════════


class TestPermissions:
    """Tests for the permission checker and permission matrix."""

    def test_reader_has_llm_read_payment(self) -> None:
        decision = PermissionChecker.check("reader_agent", READER_PERMISSIONS, Permission.LLM_READ_PAYMENT)
        assert decision.allowed is True

    def test_reader_lacks_ledger_read(self) -> None:
        decision = PermissionChecker.check("reader_agent", READER_PERMISSIONS, Permission.LEDGER_READ)
        assert decision.allowed is False
        assert "does not hold" in decision.reason

    def test_matcher_has_all_matcher_permissions(self) -> None:
        for perm in [Permission.LEDGER_READ, Permission.USED_IDS_READ, Permission.TOOL_COMPARE_AMOUNT, Permission.TOOL_COMPARE_TIME]:
            decision = PermissionChecker.check("matcher_agent", MATCHER_PERMISSIONS, perm)
            assert decision.allowed is True, f"Matcher should hold {perm}"

    def test_verdict_has_explain_verdict(self) -> None:
        decision = PermissionChecker.check("verdict_agent", VERDICT_PERMISSIONS, Permission.LLM_EXPLAIN_VERDICT)
        assert decision.allowed is True

    def test_report_has_events_read(self) -> None:
        decision = PermissionChecker.check("report_agent", REPORT_PERMISSIONS, Permission.EVENTS_READ)
        assert decision.allowed is True

    def test_guardian_has_policy_evaluate_and_audit_write(self) -> None:
        for perm in [Permission.POLICY_EVALUATE, Permission.AUDIT_WRITE]:
            decision = PermissionChecker.check("guardian_agent", GUARDIAN_PERMISSIONS, perm)
            assert decision.allowed is True

    def test_deny_by_default_permissions_are_always_denied(self) -> None:
        # Even if granted, denied-by-default permissions are rejected.
        all_perms = frozenset(Permission)
        for denied in DENIED_BY_DEFAULT:
            decision = PermissionChecker.check("any_agent", all_perms, denied)
            assert decision.allowed is False
            assert "denied by default" in decision.reason

    def test_ledger_write_denied_for_all_roles(self) -> None:
        for perms, name in [(READER_PERMISSIONS, "reader"), (MATCHER_PERMISSIONS, "matcher"),
                            (VERDICT_PERMISSIONS, "verdict"), (GUARDIAN_PERMISSIONS, "guardian")]:
            decision = PermissionChecker.check(name, perms, Permission.LEDGER_WRITE)
            assert decision.allowed is False

    def test_used_ids_write_denied_for_all_roles(self) -> None:
        for perms, name in [(READER_PERMISSIONS, "reader"), (MATCHER_PERMISSIONS, "matcher")]:
            decision = PermissionChecker.check(name, perms, Permission.USED_IDS_WRITE)
            assert decision.allowed is False

    def test_events_write_denied_for_all_roles(self) -> None:
        for perms, name in [(READER_PERMISSIONS, "reader"), (REPORT_PERMISSIONS, "report")]:
            decision = PermissionChecker.check(name, perms, Permission.EVENTS_WRITE)
            assert decision.allowed is False

    def test_check_all_returns_multiple_decisions(self) -> None:
        required = frozenset({Permission.LEDGER_READ, Permission.TOOL_COMPARE_AMOUNT})
        decisions = PermissionChecker.check_all("matcher_agent", MATCHER_PERMISSIONS, required)
        assert len(decisions) == 2
        assert all(d.allowed for d in decisions)

    def test_check_all_reports_partial_denial(self) -> None:
        required = frozenset({Permission.LEDGER_READ, Permission.LLM_READ_PAYMENT})
        decisions = PermissionChecker.check_all("matcher_agent", MATCHER_PERMISSIONS, required)
        allowed = [d for d in decisions if d.allowed]
        denied = [d for d in decisions if not d.allowed]
        assert len(allowed) == 1
        assert len(denied) == 1
        assert denied[0].permission == Permission.LLM_READ_PAYMENT

    def test_empty_permissions_deny_everything(self) -> None:
        decision = PermissionChecker.check("empty_agent", frozenset(), Permission.LEDGER_READ)
        assert decision.allowed is False


# ════════════════════════════════════════════════════════════════════════
# AUDIT TESTS
# ════════════════════════════════════════════════════════════════════════


class TestAuditLog:
    """Tests for the audit log and tamper-evidence chain."""

    def test_record_creates_event(self) -> None:
        log = AuditLog()
        event = log.record("test_agent", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "Ran tool X.")
        assert event.agent_id == "test_agent"
        assert event.action == AuditAction.TOOL_EXECUTION
        assert event.outcome == AuditOutcome.SUCCESS
        assert event.detail == "Ran tool X."
        assert event.chain_hash != ""
        assert len(log) == 1

    def test_record_denied_convenience(self) -> None:
        log = AuditLog()
        event = log.record_denied("bad_agent", "write_ledger", "Not authorized.")
        assert event.action == AuditAction.ACTION_DENIED
        assert event.outcome == AuditOutcome.DENIED
        assert "write_ledger" in event.detail
        assert event.context["denied_action"] == "write_ledger"

    def test_chain_integrity(self) -> None:
        log = AuditLog()
        log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "One.")
        log.record("b", AuditAction.PERMISSION_CHECK, AuditOutcome.DENIED, "Two.")
        log.record("c", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, "Three.")
        assert log.verify_chain() is True

    def test_tamper_detection(self) -> None:
        log = AuditLog()
        log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "One.")
        log.record("b", AuditAction.PERMISSION_CHECK, AuditOutcome.DENIED, "Two.")
        # Tamper with the first event's chain_hash by replacing it.
        tampered = log.events[0]
        log._events[0] = type(tampered)(
            agent_id=tampered.agent_id,
            action=tampered.action,
            outcome=tampered.outcome,
            timestamp=tampered.timestamp,
            detail="TAMPERED",
            context=tampered.context,
            chain_hash=tampered.chain_hash,
        )
        assert log.verify_chain() is False

    def test_sensitive_keys_are_redacted(self) -> None:
        log = AuditLog()
        event = log.record(
            "agent", AuditAction.SECURITY_EVENT, AuditOutcome.SUCCESS, "Check.",
            context={"api_key": "secret123", "password": "hunter2", "normal": "ok"},
        )
        assert event.context["api_key"] == "***REDACTED***"
        assert event.context["password"] == "***REDACTED***"
        assert event.context["normal"] == "ok"

    def test_events_property_returns_copy(self) -> None:
        log = AuditLog()
        log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "X.")
        events = log.events
        events.clear()
        assert len(log) == 1

    def test_last_hash_updates_after_each_record(self) -> None:
        log = AuditLog()
        h0 = log.last_hash
        log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "One.")
        h1 = log.last_hash
        log.record("b", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "Two.")
        h2 = log.last_hash
        assert h0 != h1 != h2

    def test_empty_log_verifies(self) -> None:
        log = AuditLog()
        assert log.verify_chain() is True


# ════════════════════════════════════════════════════════════════════════
# POLICY TESTS
# ════════════════════════════════════════════════════════════════════════


class TestPolicyEngine:
    """Tests for the deterministic policy evaluation engine."""

    @pytest.fixture()
    def engine(self) -> PolicyEngine:
        registry = IdentityRegistry()
        for agent in [
            AgentIdentity("reader_agent", "Reader", AgentRole.READER, READER_PERMISSIONS),
            AgentIdentity("matcher_agent", "Matcher", AgentRole.MATCHER, MATCHER_PERMISSIONS),
            AgentIdentity("verdict_agent", "Verdict", AgentRole.VERDICT, VERDICT_PERMISSIONS),
            AgentIdentity("report_agent", "Report", AgentRole.REPORT, REPORT_PERMISSIONS),
            AgentIdentity("guardian_agent", "Guardian", AgentRole.GUARDIAN, GUARDIAN_PERMISSIONS),
            AgentIdentity("inactive_agent", "Inactive", AgentRole.READER, READER_PERMISSIONS, AgentStatus.INACTIVE),
        ]:
            registry.register(agent)
        return PolicyEngine(registry, AuditLog())

    def test_known_agent_allowed_action(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("reader_agent", "read_payment")
        assert decision.verdict == PolicyVerdict.ALLOW

    def test_unregistered_agent_denied(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("ghost_agent", "read_payment")
        assert decision.verdict == PolicyVerdict.DENY
        assert "not registered" in decision.reason

    def test_inactive_agent_denied(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("inactive_agent", "read_payment")
        assert decision.verdict == PolicyVerdict.DENY
        assert "inactive" in decision.reason

    def test_unknown_action_denied(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("reader_agent", "destroy_database")
        assert decision.verdict == PolicyVerdict.DENY
        assert "not a known operation" in decision.reason

    def test_explicitly_denied_action(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("reader_agent", "write_ledger")
        assert decision.verdict == PolicyVerdict.DENY
        assert "explicitly denied" in decision.reason

    def test_missing_permission_denied(self, engine: PolicyEngine) -> None:
        # Reader trying to do matcher work.
        decision = engine.evaluate("reader_agent", "find_txn")
        assert decision.verdict == PolicyVerdict.DENY
        assert "does not hold" in decision.reason

    def test_matcher_all_actions_allowed(self, engine: PolicyEngine) -> None:
        for action in ["find_txn", "check_duplicate", "compare_amount", "compare_time"]:
            decision = engine.evaluate("matcher_agent", action)
            assert decision.verdict == PolicyVerdict.ALLOW, f"Matcher should be allowed {action}"

    def test_verdict_explain_allowed(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("verdict_agent", "explain_verdict")
        assert decision.verdict == PolicyVerdict.ALLOW

    def test_report_read_events_allowed(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("report_agent", "read_events")
        assert decision.verdict == PolicyVerdict.ALLOW

    def test_guardian_evaluate_policy_allowed(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate("guardian_agent", "evaluate_policy")
        assert decision.verdict == PolicyVerdict.ALLOW

    def test_cross_role_denied(self, engine: PolicyEngine) -> None:
        # Matcher should not explain verdicts.
        decision = engine.evaluate("matcher_agent", "explain_verdict")
        assert decision.verdict == PolicyVerdict.DENY
        # Verdict should not read ledger.
        decision = engine.evaluate("verdict_agent", "find_txn")
        assert decision.verdict == PolicyVerdict.DENY

    def test_all_denied_actions_are_denied_for_every_agent(self, engine: PolicyEngine) -> None:
        agents = ["reader_agent", "matcher_agent", "verdict_agent", "report_agent", "guardian_agent"]
        for agent_id in agents:
            for action in DENIED_ACTIONS:
                decision = engine.evaluate(agent_id, action)
                assert decision.verdict == PolicyVerdict.DENY

    def test_policy_evaluation_is_logged(self, engine: PolicyEngine) -> None:
        engine.evaluate("reader_agent", "read_payment")
        engine.evaluate("ghost", "read_payment")
        events = engine.audit_log.events
        assert len(events) >= 2


# ════════════════════════════════════════════════════════════════════════
# GUARD TESTS
# ════════════════════════════════════════════════════════════════════════


class TestSecurityGuard:
    """Tests for the SecurityGuard and specialized write guards."""

    @pytest.fixture()
    def guard(self) -> SecurityGuard:
        registry = IdentityRegistry()
        audit = AuditLog()
        for agent in [
            AgentIdentity("reader_agent", "Reader", AgentRole.READER, READER_PERMISSIONS),
            AgentIdentity("matcher_agent", "Matcher", AgentRole.MATCHER, MATCHER_PERMISSIONS),
            AgentIdentity("guardian_agent", "Guardian", AgentRole.GUARDIAN, GUARDIAN_PERMISSIONS),
        ]:
            registry.register(agent)
        engine = PolicyEngine(registry, audit)
        return SecurityGuard(engine, audit)

    def test_guard_allows_authorized_action(self, guard: SecurityGuard) -> None:
        result = guard.check("reader_agent", "read_payment")
        assert result.allowed is True

    def test_guard_denies_unauthorized_action(self, guard: SecurityGuard) -> None:
        result = guard.check("reader_agent", "find_txn")
        assert result.allowed is False

    def test_guard_denies_unknown_agent(self, guard: SecurityGuard) -> None:
        result = guard.check("intruder", "read_payment")
        assert result.allowed is False

    def test_guard_denies_unknown_action(self, guard: SecurityGuard) -> None:
        result = guard.check("reader_agent", "nuke_everything")
        assert result.allowed is False

    def test_enforce_raises_on_denial(self, guard: SecurityGuard) -> None:
        with pytest.raises(GuardDeniedError, match="find_txn"):
            guard.enforce("reader_agent", "find_txn")

    def test_enforce_returns_result_on_allow(self, guard: SecurityGuard) -> None:
        result = guard.enforce("reader_agent", "read_payment")
        assert result.allowed is True

    def test_guard_logs_all_decisions(self, guard: SecurityGuard) -> None:
        guard.check("reader_agent", "read_payment")
        guard.check("reader_agent", "find_txn")
        audit = guard.audit_log
        assert len(audit) >= 2

    def test_guard_fails_closed_on_engine_error(self) -> None:
        """Guard should deny and log even if the policy engine raises."""

        class BrokenEngine(PolicyEngine):
            def evaluate(self, agent_id: str, action: str) -> PolicyDecision:
                raise RuntimeError("Engine failure.")

        registry = IdentityRegistry()
        audit = AuditLog()
        engine = BrokenEngine(registry, audit)
        guard = SecurityGuard(engine, audit)
        result = guard.check("anyone", "anything")
        assert result.allowed is False
        assert "failed closed" in result.detail
        assert len(audit) >= 1


class TestWriteGuards:
    """Tests for the specialized write-protection guards."""

    def test_ledger_write_guard_always_denies(self) -> None:
        guard = LedgerWriteGuard(AuditLog())
        result = guard.check_write("reader_agent")
        assert result.allowed is False
        assert "denied by default" in result.detail

    def test_used_ids_write_guard_always_denies(self) -> None:
        guard = UsedIdsWriteGuard(AuditLog())
        result = guard.check_write("matcher_agent")
        assert result.allowed is False

    def test_events_write_guard_always_denies(self) -> None:
        guard = EventsWriteGuard(AuditLog())
        result = guard.check_write("report_agent")
        assert result.allowed is False

    def test_write_guards_log_denials(self) -> None:
        audit = AuditLog()
        LedgerWriteGuard(audit).check_write("x")
        UsedIdsWriteGuard(audit).check_write("y")
        EventsWriteGuard(audit).check_write("z")
        assert len(audit) == 3
        assert all(e.outcome == AuditOutcome.DENIED for e in audit.events)


# ════════════════════════════════════════════════════════════════════════
# INTEGRATION TESTS
# ════════════════════════════════════════════════════════════════════════


class TestAgentDNAGovernor:
    """Tests for the pre-wired AgentDNA Governor facade."""

    def test_governor_registers_all_default_agents(self) -> None:
        gov = AgentDNAGovernor()
        for agent_id in ["reader_agent", "matcher_agent", "verdict_agent", "report_agent", "guardian_agent"]:
            assert gov.registry.is_registered(agent_id)

    def test_governor_check_agent_action_convenience(self) -> None:
        gov = AgentDNAGovernor()
        assert gov.check_agent_action("reader_agent", "read_payment") is True
        assert gov.check_agent_action("reader_agent", "find_txn") is False
        assert gov.check_agent_action("ghost", "read_payment") is False


class TestAgentDNAHooks:
    """Tests for the GuardianHooks integration bridge."""

    def test_hooks_pass_with_default_governor(self) -> None:
        hooks = AgentDNAHooks()
        result = hooks.check_input(b"image_data", "shop_demo")
        assert result.allowed is True
        assert "AgentDNA" in result.detail

    def test_hooks_check_output_passes(self) -> None:
        from app.schemas import ExtractedPayment
        hooks = AgentDNAHooks()
        payment = ExtractedPayment(
            amount=None, txn_id="TT001", time=None, sender=None,
            payment_app="TestPay", confidence=0.9,
        )
        result = hooks.check_output(payment)
        assert result.allowed is True

    def test_hooks_deny_when_reader_is_unregistered(self) -> None:
        """If the reader agent is removed from the registry, input check fails."""
        gov = AgentDNAGovernor()
        # Remove reader_agent by overwriting registry with a fresh one that lacks it.
        gov.registry = IdentityRegistry()
        # Re-register everything except reader.
        for agent in [
            AgentIdentity("matcher_agent", "Matcher", AgentRole.MATCHER, MATCHER_PERMISSIONS),
            AgentIdentity("verdict_agent", "Verdict", AgentRole.VERDICT, VERDICT_PERMISSIONS),
            AgentIdentity("report_agent", "Report", AgentRole.REPORT, REPORT_PERMISSIONS),
            AgentIdentity("guardian_agent", "Guardian", AgentRole.GUARDIAN, GUARDIAN_PERMISSIONS),
        ]:
            gov.registry.register(agent)
        gov.policy_engine = PolicyEngine(gov.registry, gov.audit_log)
        gov.guard = SecurityGuard(gov.policy_engine, gov.audit_log)
        hooks = AgentDNAHooks(gov)
        result = hooks.check_input(b"image", "shop_demo")
        assert result.allowed is False
        assert "not authorized" in result.detail.lower() or "not registered" in result.detail.lower()

    def test_hooks_deny_when_guardian_is_unregistered(self) -> None:
        """If the guardian agent is removed, checks fail."""
        gov = AgentDNAGovernor()
        gov.registry = IdentityRegistry()
        for agent in [
            AgentIdentity("reader_agent", "Reader", AgentRole.READER, READER_PERMISSIONS),
            AgentIdentity("matcher_agent", "Matcher", AgentRole.MATCHER, MATCHER_PERMISSIONS),
        ]:
            gov.registry.register(agent)
        gov.policy_engine = PolicyEngine(gov.registry, gov.audit_log)
        gov.guard = SecurityGuard(gov.policy_engine, gov.audit_log)
        hooks = AgentDNAHooks(gov)
        result = hooks.check_input(b"image", "shop_demo")
        assert result.allowed is False

    def test_hooks_are_backward_compatible_with_guardian_hooks(self) -> None:
        """AgentDNAHooks is a subclass of GuardianHooks."""
        from app.guardian.hooks import GuardianHooks
        hooks = AgentDNAHooks()
        assert isinstance(hooks, GuardianHooks)

    def test_hooks_audit_trail_records_hook_invocations(self) -> None:
        from app.schemas import ExtractedPayment
        gov = AgentDNAGovernor()
        hooks = AgentDNAHooks(gov)
        hooks.check_input(b"image", "shop_demo")
        payment = ExtractedPayment(
            amount=None, txn_id="TT001", time=None, sender=None,
            payment_app="TestPay", confidence=0.9,
        )
        hooks.check_output(payment)
        hook_events = [e for e in gov.audit_log.events if e.action == AuditAction.HOOK_INVOCATION]
        assert len(hook_events) == 2


# ════════════════════════════════════════════════════════════════════════
# FULL PIPELINE INTEGRATION WITH AGENTDNA HOOKS
# ════════════════════════════════════════════════════════════════════════


class TestFullPipelineWithAgentDNA:
    """
    End-to-end: existing Layer 1 pipeline uses AgentDNA hooks instead of
    pass-through hooks.  All Layer 1 functionality is preserved.
    """

    def test_genuine_receipt_still_real(self, tmp_path) -> None:
        pytest.importorskip("app.services.verification")
        from pathlib import Path
        from app.agents.matcher import MatcherAgent, MatcherTools
        from app.agents.reader import ReaderAgent
        from app.agents.verdict import VerdictAgent
        from app.ledger.repository import LedgerRepository
        from app.ledger.state_store import StateStore
        from app.llm.mock import MockProvider
        from app.schemas import VerdictLabel
        from app.services.verification import VerificationService

        ROOT = Path(__file__).resolve().parents[1]
        state = StateStore(tmp_path / "state.sqlite3")
        provider = MockProvider()
        ledger = LedgerRepository(ROOT / "data" / "ledger.csv", state)
        hooks = AgentDNAHooks()
        svc = VerificationService(
            ReaderAgent(provider),
            MatcherAgent(MatcherTools(ledger, state)),
            VerdictAgent(provider),
            hooks,
            state,
        )
        image = (ROOT / "samples" / "genuine.png").read_bytes()
        result = svc.verify(image, "shop_demo")
        assert result.verdict == VerdictLabel.REAL
        assert all(step.status.value == "passed" for step in result.steps)

    def test_bad_image_still_suspicious(self, tmp_path) -> None:
        pytest.importorskip("app.services.verification")
        from pathlib import Path
        from app.agents.matcher import MatcherAgent, MatcherTools
        from app.agents.reader import ReaderAgent
        from app.agents.verdict import VerdictAgent
        from app.ledger.repository import LedgerRepository
        from app.ledger.state_store import StateStore
        from app.llm.mock import MockProvider
        from app.schemas import VerdictLabel
        from app.services.verification import VerificationService

        ROOT = Path(__file__).resolve().parents[1]
        state = StateStore(tmp_path / "state.sqlite3")
        provider = MockProvider()
        ledger = LedgerRepository(ROOT / "data" / "ledger.csv", state)
        hooks = AgentDNAHooks()
        svc = VerificationService(
            ReaderAgent(provider),
            MatcherAgent(MatcherTools(ledger, state)),
            VerdictAgent(provider),
            hooks,
            state,
        )
        result = svc.verify(b"not an image", "shop_demo")
        assert result.verdict == VerdictLabel.SUSPICIOUS


# ════════════════════════════════════════════════════════════════════════
# PRIVILEGE ESCALATION PREVENTION
# ════════════════════════════════════════════════════════════════════════


class TestPrivilegeEscalation:
    """Verify that agents cannot escalate privileges."""

    def test_agent_cannot_grant_itself_write_permissions(self) -> None:
        """Even if an agent somehow obtains denied-by-default permissions,
        the PermissionChecker still denies them."""
        escalated = frozenset({Permission.LEDGER_WRITE, Permission.USED_IDS_WRITE, Permission.EVENTS_WRITE})
        for perm in escalated:
            decision = PermissionChecker.check("escalated_agent", escalated, perm)
            assert decision.allowed is False

    def test_unregistered_agent_cannot_do_anything(self) -> None:
        gov = AgentDNAGovernor()
        for action in KNOWN_ACTIONS:
            assert gov.check_agent_action("intruder", action) is False

    def test_denied_actions_cannot_be_allowed_by_any_means(self) -> None:
        # Create an agent with every possible permission.
        all_perms = frozenset(Permission)
        registry = IdentityRegistry()
        registry.register(AgentIdentity(
            agent_id="superagent", name="Super", role=AgentRole.GUARDIAN, permissions=all_perms,
        ))
        engine = PolicyEngine(registry, AuditLog())
        for action in DENIED_ACTIONS:
            decision = engine.evaluate("superagent", action)
            assert decision.verdict == PolicyVerdict.DENY



# ════════════════════════════════════════════════════════════════════════
# GUARDED STATE STORE AND MATCHER TOOLS TESTS
# ════════════════════════════════════════════════════════════════════════


def _make_state_store(db_path):
    """Use Layer 1 StateStore when present, or a real SQLite equivalent in standalone mode."""
    try:
        from app.ledger.state_store import StateStore
        return StateStore(db_path)
    except ImportError:
        import sqlite3
        from decimal import Decimal

        class _StandaloneStateStore:
            def __init__(self, path):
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

        return _StandaloneStateStore(db_path)


def _make_matcher_tools(ledger_file, state):
    """Use Layer 1 MatcherTools when present, or a real SQLite/CSV equivalent in standalone mode."""
    try:
        from app.agents.matcher import MatcherTools
        from app.ledger.repository import LedgerRepository
        return MatcherTools(LedgerRepository(ledger_file, state), state)
    except ImportError:
        import csv
        from decimal import Decimal

        class _StandaloneMatcherTools:
            def __init__(self, csv_path, st):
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

        return _StandaloneMatcherTools(ledger_file, state)


class TestGuardedStateStore:
    """Verify that state modifications by agents are strictly blocked and audited."""

    def test_agent_cannot_write_shop_ledger(self, tmp_path) -> None:
        gov = AgentDNAGovernor()
        guarded_store = gov.create_guarded_state_store(_make_state_store(tmp_path / "state.sqlite3"))
        with pytest.raises(GuardDeniedError, match="write_ledger"):
            guarded_store.write_shop_ledger("shop_demo", [("TXN1", "100.00", "2026-11-01T13:00:00Z", "Ali", "TestPay")], "replace", agent_id="matcher_agent")
        
        # Verify denial logged in audit trail
        denied_events = [e for e in gov.audit_log.events if e.action == AuditAction.ACTION_DENIED]
        assert any("write_ledger" in e.detail for e in denied_events)

    def test_agent_cannot_mark_used_ids(self, tmp_path) -> None:
        gov = AgentDNAGovernor()
        guarded_store = gov.create_guarded_state_store(_make_state_store(tmp_path / "state.sqlite3"))
        with pytest.raises(GuardDeniedError, match="write_used_ids"):
            guarded_store.mark_used_if_new("shop_demo", "TT001", agent_id="reader_agent")

    def test_agent_cannot_record_event(self, tmp_path) -> None:
        from decimal import Decimal
        gov = AgentDNAGovernor()
        guarded_store = gov.create_guarded_state_store(_make_state_store(tmp_path / "state.sqlite3"))
        with pytest.raises(GuardDeniedError, match="write_events"):
            guarded_store.record_event("shop_demo", "TT001", "FAKE", Decimal("50.00"), agent_id="report_agent")

    def test_system_calls_without_agent_id_permitted(self, tmp_path) -> None:
        from decimal import Decimal
        gov = AgentDNAGovernor()
        guarded_store = gov.create_guarded_state_store(_make_state_store(tmp_path / "state.sqlite3"))
        # System-level calls (agent_id=None) are permitted
        assert guarded_store.mark_used_if_new("shop_demo", "TT001", agent_id=None) is True
        guarded_store.record_event("shop_demo", "TT001", "REAL", Decimal("100.00"), agent_id=None)

    def test_authorized_agent_can_read_state(self, tmp_path) -> None:
        gov = AgentDNAGovernor()
        guarded_store = gov.create_guarded_state_store(_make_state_store(tmp_path / "state.sqlite3"))
        assert guarded_store.check_duplicate("shop_demo", "TT_NONEXISTENT", agent_id="matcher_agent") is False
        assert guarded_store.report_rows(7, "shop_demo", agent_id="report_agent") == []

    def test_unauthorized_agent_cannot_read_events(self, tmp_path) -> None:
        gov = AgentDNAGovernor()
        guarded_store = gov.create_guarded_state_store(_make_state_store(tmp_path / "state.sqlite3"))
        with pytest.raises(GuardDeniedError, match="read_events"):
            guarded_store.report_rows(7, "shop_demo", agent_id="reader_agent")


class TestGuardedMatcherTools:
    """Verify that tool execution is guarded and unauthorized agents are rejected."""

    def test_matcher_agent_allowed_all_tools(self, tmp_path) -> None:
        from decimal import Decimal

        gov = AgentDNAGovernor()
        state = _make_state_store(tmp_path / "state.sqlite3")
        ledger_file = tmp_path / "ledger.csv"
        ledger_file.write_text("shop_id,txn_id,amount,time,sender,app\nshop_demo,TT1,100.00,2026-11-01T10:00:00Z,Ali,TestPay\n", encoding="utf-8")
        raw_tools = _make_matcher_tools(ledger_file, state)
        guarded = gov.create_guarded_matcher_tools(raw_tools)

        assert guarded.compare_amount(Decimal("100.00"), Decimal("100.00"), agent_id="matcher_agent") is True
        assert guarded.check_duplicate("shop_demo", "TT1", agent_id="matcher_agent") is False

    def test_reader_agent_denied_matcher_tools(self, tmp_path) -> None:
        from decimal import Decimal

        gov = AgentDNAGovernor()
        state = _make_state_store(tmp_path / "state.sqlite3")
        ledger_file = tmp_path / "ledger.csv"
        ledger_file.write_text("shop_id,txn_id,amount,time,sender,app\n", encoding="utf-8")
        raw_tools = _make_matcher_tools(ledger_file, state)
        guarded = gov.create_guarded_matcher_tools(raw_tools)

        with pytest.raises(GuardDeniedError):
            guarded.compare_amount(Decimal("100.00"), Decimal("100.00"), agent_id="reader_agent")
        with pytest.raises(GuardDeniedError):
            guarded.find_txn("shop_demo", "TT1", agent_id="reader_agent")


class TestRuntimeGuardianHooksIntegration:
    """Verify GuardianHooks integration in the actual runtime execution path."""

    def test_default_guardian_hooks_instantiates_agentdna(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        assert hooks.governor is not None
        assert hooks.check_agent_action("reader_agent", "read_payment") is True
        assert hooks.check_agent_action("reader_agent", "write_ledger") is False

    def test_guardian_hooks_guard_operation(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        # Authorized operation executes
        result = hooks.guard_operation("reader_agent", "read_payment", lambda x: x * 2, 21)
        assert result == 42
        # Unauthorized operation raises GuardDeniedError
        with pytest.raises(GuardDeniedError):
            hooks.guard_operation("reader_agent", "find_txn", lambda: None)

    def test_guardian_hooks_check_state_modification(self) -> None:
        from app.guardian.hooks import GuardianHooks
        hooks = GuardianHooks()
        assert hooks.check_state_modification("reader_agent", "write_ledger") is False
        assert hooks.check_state_modification("matcher_agent", "write_used_ids") is False
        assert hooks.check_state_modification("report_agent", "write_events") is False

    def test_api_verify_populates_agentdna_audit_log(self, tmp_path) -> None:
        pytest.importorskip("app.services.verification")
        from pathlib import Path
        from fastapi.testclient import TestClient
        from app.agents.matcher import MatcherAgent, MatcherTools
        from app.agents.reader import ReaderAgent
        from app.agents.verdict import VerdictAgent
        from app.guardian.hooks import GuardianHooks
        from app.ledger.repository import LedgerRepository
        from app.ledger.state_store import StateStore
        from app.llm.mock import MockProvider
        from app.main import create_app
        from app.services.verification import VerificationService

        ROOT = Path(__file__).resolve().parents[1]
        state = StateStore(tmp_path / "state.sqlite3")
        provider = MockProvider()
        ledger = LedgerRepository(ROOT / "data" / "ledger.csv", state)
        hooks = GuardianHooks()
        service = VerificationService(
            ReaderAgent(provider),
            MatcherAgent(MatcherTools(ledger, state)),
            VerdictAgent(provider),
            hooks,
            state,
        )
        app = create_app(service)
        image = (ROOT / "samples" / "genuine.png").read_bytes()
        
        with TestClient(app) as client:
            response = client.post("/verify", files={"image": ("receipt.png", image, "image/png")}, data={"shop_id": "shop_demo"})
            assert response.status_code == 200
            assert response.json()["verdict"] == "REAL"

        # Verify that AgentDNA recorded audit events for this verification
        audit = hooks.governor.audit_log
        assert len(audit) > 0
        assert audit.verify_chain() is True
        hook_events = [e for e in audit.events if e.action == AuditAction.HOOK_INVOCATION]
        assert len(hook_events) >= 2  # input hook and output hook
