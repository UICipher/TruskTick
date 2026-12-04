"""
AgentDNA Policies Module — deterministic policy evaluation engine.

Policy decisions are based entirely on agent identity, permissions, and
explicit allow/deny rules.  No LLM is consulted during policy evaluation.

The engine returns structured ``PolicyDecision`` objects so that callers
can act on them and audit them consistently.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, FrozenSet

from agentdna.audit import AuditAction, AuditLog, AuditOutcome
from agentdna.identity import (
    AgentIdentity,
    AgentInactiveError,
    AgentNotRegisteredError,
    IdentityRegistry,
)
from agentdna.permissions import DENIED_BY_DEFAULT, PermissionChecker, PermissionDecision


class PolicyVerdict(StrEnum):
    """Outcome of a policy evaluation."""

    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class PolicyDecision:
    """Structured result of a deterministic policy evaluation."""

    verdict: PolicyVerdict
    agent_id: str
    action: str
    required_permissions: frozenset[str]
    reason: str
    permission_decisions: list[PermissionDecision] = field(default_factory=list)


# Actions that are known to the policy engine. Unknown actions are denied.
KNOWN_ACTIONS: frozenset[str] = frozenset({
    "read_payment",
    "find_txn",
    "check_duplicate",
    "compare_amount",
    "compare_time",
    "explain_verdict",
    "read_events",
    "evaluate_policy",
    "write_audit",
    "check_input",
    "check_output",
})

# Mapping from action name to the permissions required to execute it.
ACTION_PERMISSION_MAP: dict[str, frozenset[str]] = {
    "read_payment": frozenset({"LLM_READ_PAYMENT"}),
    "find_txn": frozenset({"LEDGER_READ"}),
    "check_duplicate": frozenset({"USED_IDS_READ"}),
    "compare_amount": frozenset({"TOOL_COMPARE_AMOUNT"}),
    "compare_time": frozenset({"TOOL_COMPARE_TIME"}),
    "explain_verdict": frozenset({"LLM_EXPLAIN_VERDICT"}),
    "read_events": frozenset({"EVENTS_READ"}),
    "evaluate_policy": frozenset({"POLICY_EVALUATE"}),
    "write_audit": frozenset({"AUDIT_WRITE"}),
    "check_input": frozenset({"POLICY_EVALUATE"}),
    "check_output": frozenset({"POLICY_EVALUATE"}),
}

# State-modifying operations that are always denied.
DENIED_ACTIONS: frozenset[str] = frozenset({
    "write_ledger",
    "write_used_ids",
    "write_events",
})


class PolicyEngine:
    """
    Deterministic policy evaluation engine.

    Uses the ``IdentityRegistry`` and ``PermissionChecker`` to decide
    whether an agent may execute a given action.  Results are logged
    to the ``AuditLog``.
    """

    def __init__(
        self,
        registry: IdentityRegistry,
        audit_log: AuditLog,
    ) -> None:
        self.registry = registry
        self.audit_log = audit_log

    def evaluate(self, agent_id: str, action: str) -> PolicyDecision:
        """Evaluate whether *agent_id* may perform *action*.

        The evaluation is fully deterministic:
        1. Unknown agents → DENY.
        2. Inactive agents → DENY.
        3. Explicitly denied actions → DENY.
        4. Unknown actions → DENY.
        5. Missing permissions → DENY.
        6. All permissions satisfied → ALLOW.
        """
        # 1. Identity resolution
        try:
            identity = self.registry.validate(agent_id)
        except AgentNotRegisteredError:
            decision = PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=action,
                required_permissions=frozenset(),
                reason=f"Agent '{agent_id}' is not registered.",
            )
            self.audit_log.record_denied(agent_id, action, decision.reason)
            return decision
        except AgentInactiveError:
            decision = PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=action,
                required_permissions=frozenset(),
                reason=f"Agent '{agent_id}' is inactive.",
            )
            self.audit_log.record_denied(agent_id, action, decision.reason)
            return decision

        # 2. Explicitly denied state-modifying actions
        if action in DENIED_ACTIONS:
            decision = PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=action,
                required_permissions=frozenset(),
                reason=f"Action '{action}' is explicitly denied for all agents.",
            )
            self.audit_log.record_denied(agent_id, action, decision.reason)
            return decision

        # 3. Unknown action
        if not isinstance(action, str) or action not in KNOWN_ACTIONS:
            decision = PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=str(action),
                required_permissions=frozenset(),
                reason=f"Action '{action}' is not a known operation.",
            )
            self.audit_log.record_denied(agent_id, str(action), decision.reason)
            return decision

        # 4. Permission checks (deny-by-default if no permissions are mapped)
        required = ACTION_PERMISSION_MAP.get(action, frozenset())
        if not required:
            decision = PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=action,
                required_permissions=frozenset(),
                reason=f"No permissions mapped for action '{action}'; denied by default.",
            )
            self.audit_log.record_denied(agent_id, action, decision.reason)
            return decision
        perm_decisions = PermissionChecker.check_all(agent_id, identity.permissions, required)
        denied = [d for d in perm_decisions if not d.allowed]

        if denied:
            reasons = "; ".join(d.reason for d in denied)
            decision = PolicyDecision(
                verdict=PolicyVerdict.DENY,
                agent_id=agent_id,
                action=action,
                required_permissions=required,
                reason=reasons,
                permission_decisions=perm_decisions,
            )
            self.audit_log.record_denied(agent_id, action, decision.reason)
            return decision

        # 5. All checks passed — ALLOW
        decision = PolicyDecision(
            verdict=PolicyVerdict.ALLOW,
            agent_id=agent_id,
            action=action,
            required_permissions=required,
            reason=f"Agent '{agent_id}' is authorized to perform '{action}'.",
            permission_decisions=perm_decisions,
        )
        self.audit_log.record(
            agent_id=agent_id,
            action=AuditAction.POLICY_EVALUATION,
            outcome=AuditOutcome.SUCCESS,
            detail=decision.reason,
            context={"action": action, "permissions": sorted(required)},
        )
        return decision
