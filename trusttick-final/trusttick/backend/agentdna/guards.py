"""
AgentDNA Guards Module — security guards for protected operations.

Guards wrap protected tool invocations and state-modifying operations.
Before any guarded operation executes, the guard:

1. Validates agent identity.
2. Evaluates the policy engine.
3. Denies the operation if the policy says DENY.
4. Logs every decision to the audit trail.
5. Fails securely when evaluation itself errors.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Callable, TypeVar

from agentdna.audit import AuditAction, AuditLog, AuditOutcome
from agentdna.policies import PolicyDecision, PolicyEngine, PolicyVerdict

T = TypeVar("T")


class GuardDeniedError(Exception):
    """Raised when a guard denies an operation."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(
            f"Guard denied '{decision.action}' for agent '{decision.agent_id}': {decision.reason}"
        )


@dataclass(frozen=True)
class GuardResult:
    """Outcome of a guard check."""

    allowed: bool
    agent_id: str
    action: str
    detail: str
    policy_decision: PolicyDecision | None = None


class SecurityGuard:
    """
    Central security guard that wraps the policy engine.

    Usage::

        guard = SecurityGuard(policy_engine, audit_log)
        result = guard.check("reader_agent", "read_payment")
        if not result.allowed:
            # handle denial
    """

    def __init__(self, policy_engine: PolicyEngine, audit_log: AuditLog) -> None:
        self.policy_engine = policy_engine
        self.audit_log = audit_log

    def check(self, agent_id: str, action: str) -> GuardResult:
        """Evaluate the policy and return a ``GuardResult``.

        If the policy engine raises, the guard fails closed (denied).
        """
        try:
            decision = self.policy_engine.evaluate(agent_id, action)
        except Exception as exc:
            # Fail securely: deny and log.
            self.audit_log.record(
                agent_id=agent_id,
                action=AuditAction.GUARD_CHECK,
                outcome=AuditOutcome.ERROR,
                detail=f"Policy evaluation error for '{action}': {exc}",
                context={"action": action, "error": str(exc)},
            )
            return GuardResult(
                allowed=False,
                agent_id=agent_id,
                action=action,
                detail=f"Guard failed closed due to policy evaluation error: {exc}",
            )

        if decision.verdict == PolicyVerdict.ALLOW:
            self.audit_log.record(
                agent_id=agent_id,
                action=AuditAction.GUARD_CHECK,
                outcome=AuditOutcome.SUCCESS,
                detail=f"Guard allowed '{action}' for agent '{agent_id}'.",
                context={"action": action},
            )
            return GuardResult(
                allowed=True,
                agent_id=agent_id,
                action=action,
                detail=decision.reason,
                policy_decision=decision,
            )
        else:
            self.audit_log.record(
                agent_id=agent_id,
                action=AuditAction.GUARD_CHECK,
                outcome=AuditOutcome.DENIED,
                detail=f"Guard denied '{action}' for agent '{agent_id}': {decision.reason}",
                context={"action": action, "reason": decision.reason},
            )
            return GuardResult(
                allowed=False,
                agent_id=agent_id,
                action=action,
                detail=decision.reason,
                policy_decision=decision,
            )

    def enforce(self, agent_id: str, action: str) -> GuardResult:
        """Like ``check``, but raises ``GuardDeniedError`` on denial.

        Use this when the caller wants to abort immediately if the guard
        says no.
        """
        result = self.check(agent_id, action)
        if not result.allowed:
            raise GuardDeniedError(result.policy_decision or PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=action,
                required_permissions=frozenset(),
                reason=result.detail,
            ))
        return result


class LedgerWriteGuard:
    """Specialized guard: prevents any agent from writing to the ledger."""

    def __init__(self, audit_log: AuditLog) -> None:
        self.audit_log = audit_log

    def check_write(self, agent_id: str) -> GuardResult:
        """Always denies ledger write operations for agents."""
        self.audit_log.record_denied(
            agent_id, "write_ledger",
            "Ledger writes are denied by default for all agents.",
        )
        return GuardResult(
            allowed=False,
            agent_id=agent_id,
            action="write_ledger",
            detail="Ledger writes are denied by default for all agents.",
        )


class UsedIdsWriteGuard:
    """Specialized guard: prevents any agent from modifying used IDs."""

    def __init__(self, audit_log: AuditLog) -> None:
        self.audit_log = audit_log

    def check_write(self, agent_id: str) -> GuardResult:
        """Always denies used-ID write operations for agents."""
        self.audit_log.record_denied(
            agent_id, "write_used_ids",
            "Used-ID writes are denied by default for all agents.",
        )
        return GuardResult(
            allowed=False,
            agent_id=agent_id,
            action="write_used_ids",
            detail="Used-ID writes are denied by default for all agents.",
        )


class EventsWriteGuard:
    """Specialized guard: prevents any agent from writing verification events directly."""

    def __init__(self, audit_log: AuditLog) -> None:
        self.audit_log = audit_log

    def check_write(self, agent_id: str) -> GuardResult:
        """Always denies direct event-write operations for agents."""
        self.audit_log.record_denied(
            agent_id, "write_events",
            "Direct event writes are denied by default for all agents.",
        )
        return GuardResult(
            allowed=False,
            agent_id=agent_id,
            action="write_events",
            detail="Direct event writes are denied by default for all agents.",
        )


class GuardedStateStore:
    """
    Guarded wrapper around StateStore ensuring no agent can directly modify
    the ledger, used transaction IDs, or verification events.
    """

    def __init__(
        self,
        state_store: Any,
        security_guard: SecurityGuard,
        ledger_write_guard: LedgerWriteGuard,
        used_ids_write_guard: UsedIdsWriteGuard,
        events_write_guard: EventsWriteGuard,
        *,
        default_read_agent_id: str | None = None,
    ) -> None:
        self._store = state_store
        self._guard = security_guard
        self._ledger_guard = ledger_write_guard
        self._used_ids_guard = used_ids_write_guard
        self._events_guard = events_write_guard
        self._default_read_agent_id = default_read_agent_id

    def _resolve_read_agent(self, agent_id: str | None) -> str:
        if agent_id is not None:
            return agent_id
        if self._default_read_agent_id is not None:
            return self._default_read_agent_id
        return ""

    def write_shop_ledger(
        self,
        shop_id: str,
        rows: list[tuple[str, str, str, str, str]],
        mode: str,
        agent_id: str | None = None,
    ) -> int:
        """Guarded write to shop ledger. Blocks if an agent attempts this action."""
        if agent_id is not None:
            res = self._ledger_guard.check_write(agent_id)
            if not res.allowed:
                raise GuardDeniedError(PolicyDecision(
                    verdict=PolicyVerdict.DENY,
                    agent_id=agent_id,
                    action="write_ledger",
                    required_permissions=frozenset(),
                    reason=res.detail,
                ))
        return self._store.write_shop_ledger(shop_id, rows, mode)

    def mark_used_if_new(
        self,
        shop_id: str,
        txn_id: str,
        agent_id: str | None = None,
    ) -> bool:
        """Guarded write to used IDs. Blocks if an agent attempts this action."""
        if agent_id is not None:
            res = self._used_ids_guard.check_write(agent_id)
            if not res.allowed:
                raise GuardDeniedError(PolicyDecision(
                    verdict=PolicyVerdict.DENY,
                    agent_id=agent_id,
                    action="write_used_ids",
                    required_permissions=frozenset(),
                    reason=res.detail,
                ))
        return self._store.mark_used_if_new(shop_id, txn_id)

    def record_event(
        self,
        shop_id: str,
        txn_id: str | None,
        verdict: str,
        amount: Decimal | None,
        agent_id: str | None = None,
    ) -> None:
        """Guarded write to verification events. Blocks if an agent attempts this action."""
        if agent_id is not None:
            res = self._events_guard.check_write(agent_id)
            if not res.allowed:
                raise GuardDeniedError(PolicyDecision(
                    verdict=PolicyVerdict.DENY,
                    agent_id=agent_id,
                    action="write_events",
                    required_permissions=frozenset(),
                    reason=res.detail,
                ))
        self._store.record_event(shop_id, txn_id, verdict, amount)

    def record_verification(
        self,
        shop_id: str,
        response: Any,
        agent_id: str | None = None,
    ) -> None:
        """System pipeline recording of verification result."""
        if agent_id is not None:
            res = self._events_guard.check_write(agent_id)
            if not res.allowed:
                raise GuardDeniedError(PolicyDecision(
                    verdict=PolicyVerdict.DENY,
                    agent_id=agent_id,
                    action="write_events",
                    required_permissions=frozenset(),
                    reason=res.detail,
                ))
        self._store.record_verification(shop_id, response)

    def check_duplicate(self, shop_id: str, txn_id: str, agent_id: str | None = None) -> bool:
        """Guarded check of duplicate transaction IDs."""
        effective_agent = agent_id if agent_id is not None else ""
        self._guard.enforce(effective_agent, "check_duplicate")
        return self._store.check_duplicate(shop_id, txn_id)

    def find_ledger_transaction(
        self,
        shop_id: str,
        txn_id: str,
        agent_id: str | None = None,
    ) -> tuple[str, str, str, str, str, str] | None:
        """Guarded read of ledger transaction."""
        effective_agent = agent_id if agent_id is not None else ""
        self._guard.enforce(effective_agent, "find_txn")
        return self._store.find_ledger_transaction(shop_id, txn_id)

    def report_rows(
        self,
        days: int,
        shop_id: str,
        agent_id: str | None = None,
    ) -> list[tuple[str, str | None, str, str | None]]:
        """Guarded read of event rows for reporting."""
        effective_agent = self._resolve_read_agent(agent_id)
        self._guard.enforce(effective_agent, "read_events")
        return self._store.report_rows(days, shop_id)

    def history_rows(
        self,
        shop_id: str,
        limit: int,
        agent_id: str | None = None,
    ) -> list[Any]:
        """Guarded read of verification history."""
        effective_agent = self._resolve_read_agent(agent_id)
        self._guard.enforce(effective_agent, "read_events")
        return self._store.history_rows(shop_id, limit)

    def ledger_count(self, shop_id: str, agent_id: str | None = None) -> int:
        if agent_id is not None:
            self._guard.enforce(agent_id, "find_txn")
        return self._store.ledger_count(shop_id)

    def seed_ledger_rows(self, rows: Any, agent_id: str | None = None) -> None:
        if agent_id is not None:
            res = self._ledger_guard.check_write(agent_id)
            if not res.allowed:
                raise GuardDeniedError(PolicyDecision(
                    verdict=PolicyVerdict.DENY,
                    agent_id=agent_id,
                    action="write_ledger",
                    required_permissions=frozenset(),
                    reason=res.detail,
                ))
        self._store.seed_ledger_rows(rows)


class GuardedMatcherTools:
    """
    Guarded wrapper around MatcherTools enforcing explicit permissions for all tool executions.
    """

    def __init__(
        self,
        tools: Any,
        guard: SecurityGuard,
        *,
        default_agent_id: str | None = None,
    ) -> None:
        self._tools = tools
        self._guard = guard
        self._default_agent_id = default_agent_id

    def _resolve_agent(self, agent_id: str | None) -> str:
        if agent_id is not None:
            return agent_id
        if self._default_agent_id is not None:
            return self._default_agent_id
        return ""

    def find_txn(self, shop_id: str, txn_id: str, agent_id: str | None = None) -> Any:
        effective_agent = self._resolve_agent(agent_id)
        self._guard.enforce(effective_agent, "find_txn")
        result = self._tools.find_txn(shop_id, txn_id)
        self._guard.audit_log.record(
            agent_id=effective_agent,
            action=AuditAction.TOOL_EXECUTION,
            outcome=AuditOutcome.SUCCESS,
            detail="Executed guarded tool 'find_txn'.",
            context={"tool": "find_txn", "shop_id": shop_id},
        )
        return result

    def check_duplicate(self, shop_id: str, txn_id: str, agent_id: str | None = None) -> bool:
        effective_agent = self._resolve_agent(agent_id)
        self._guard.enforce(effective_agent, "check_duplicate")
        result = self._tools.check_duplicate(shop_id, txn_id)
        self._guard.audit_log.record(
            agent_id=effective_agent,
            action=AuditAction.TOOL_EXECUTION,
            outcome=AuditOutcome.SUCCESS,
            detail="Executed guarded tool 'check_duplicate'.",
            context={"tool": "check_duplicate", "shop_id": shop_id},
        )
        return result

    def compare_amount(self, a: Decimal, b: Decimal, agent_id: str | None = None) -> bool:
        effective_agent = self._resolve_agent(agent_id)
        self._guard.enforce(effective_agent, "compare_amount")
        result = self._tools.compare_amount(a, b)
        self._guard.audit_log.record(
            agent_id=effective_agent,
            action=AuditAction.TOOL_EXECUTION,
            outcome=AuditOutcome.SUCCESS,
            detail="Executed guarded tool 'compare_amount'.",
            context={"tool": "compare_amount"},
        )
        return result

    def compare_time(self, receipt_time: str, ledger_time: str, agent_id: str | None = None) -> int | None:
        effective_agent = self._resolve_agent(agent_id)
        self._guard.enforce(effective_agent, "compare_time")
        result = self._tools.compare_time(receipt_time, ledger_time)
        self._guard.audit_log.record(
            agent_id=effective_agent,
            action=AuditAction.TOOL_EXECUTION,
            outcome=AuditOutcome.SUCCESS,
            detail="Executed guarded tool 'compare_time'.",
            context={"tool": "compare_time"},
        )
        return result
