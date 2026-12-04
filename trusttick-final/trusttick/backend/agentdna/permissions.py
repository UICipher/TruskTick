"""
AgentDNA Permission Module — centralized, deny-by-default permission management.

Each permission is an explicit string identifier.  Agents hold a frozen set
of granted permissions; any permission not in that set is implicitly denied.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import FrozenSet


class Permission(StrEnum):
    """
    All known permission identifiers in TrustTick AgentDNA.

    Permissions beginning with ``DENY_`` exist to document operations that
    are denied by default; they are never granted to any standard agent.
    """

    # Reader
    LLM_READ_PAYMENT = "LLM_READ_PAYMENT"

    # Matcher
    LEDGER_READ = "LEDGER_READ"
    USED_IDS_READ = "USED_IDS_READ"
    TOOL_COMPARE_AMOUNT = "TOOL_COMPARE_AMOUNT"
    TOOL_COMPARE_TIME = "TOOL_COMPARE_TIME"

    # Verdict
    LLM_EXPLAIN_VERDICT = "LLM_EXPLAIN_VERDICT"

    # Report
    EVENTS_READ = "EVENTS_READ"

    # Guardian
    POLICY_EVALUATE = "POLICY_EVALUATE"
    AUDIT_WRITE = "AUDIT_WRITE"

    # Operations denied by default for every agent
    LEDGER_WRITE = "LEDGER_WRITE"
    USED_IDS_WRITE = "USED_IDS_WRITE"
    EVENTS_WRITE = "EVENTS_WRITE"


# Permissions that must never be granted to any standard agent.
DENIED_BY_DEFAULT: FrozenSet[str] = frozenset({
    Permission.LEDGER_WRITE,
    Permission.USED_IDS_WRITE,
    Permission.EVENTS_WRITE,
})

# Pre-defined permission sets per role.
READER_PERMISSIONS: FrozenSet[str] = frozenset({
    Permission.LLM_READ_PAYMENT,
})

MATCHER_PERMISSIONS: FrozenSet[str] = frozenset({
    Permission.LEDGER_READ,
    Permission.USED_IDS_READ,
    Permission.TOOL_COMPARE_AMOUNT,
    Permission.TOOL_COMPARE_TIME,
})

VERDICT_PERMISSIONS: FrozenSet[str] = frozenset({
    Permission.LLM_EXPLAIN_VERDICT,
})

REPORT_PERMISSIONS: FrozenSet[str] = frozenset({
    Permission.EVENTS_READ,
})

GUARDIAN_PERMISSIONS: FrozenSet[str] = frozenset({
    Permission.POLICY_EVALUATE,
    Permission.AUDIT_WRITE,
})


@dataclass(frozen=True)
class PermissionDecision:
    """Result of a permission check."""

    allowed: bool
    permission: str
    agent_id: str
    reason: str


class PermissionChecker:
    """
    Stateless permission evaluator.

    Every check is explicit: either the agent holds the requested permission
    and the permission is not in the denied-by-default set, or the request is
    rejected with a structured decision.
    """

    @staticmethod
    def check(agent_id: str, agent_permissions: FrozenSet[str], required: str) -> PermissionDecision:
        """Check whether *agent_id* holds *required* permission.

        Returns a ``PermissionDecision`` — the caller decides how to act on it.
        """
        if required in DENIED_BY_DEFAULT:
            return PermissionDecision(
                allowed=False,
                permission=required,
                agent_id=agent_id,
                reason=f"Permission '{required}' is denied by default and cannot be granted.",
            )

        if required not in agent_permissions:
            return PermissionDecision(
                allowed=False,
                permission=required,
                agent_id=agent_id,
                reason=f"Agent '{agent_id}' does not hold permission '{required}'.",
            )

        return PermissionDecision(
            allowed=True,
            permission=required,
            agent_id=agent_id,
            reason=f"Agent '{agent_id}' holds permission '{required}'.",
        )

    @staticmethod
    def check_all(agent_id: str, agent_permissions: FrozenSet[str], required: frozenset[str]) -> list[PermissionDecision]:
        """Check multiple permissions; returns a list of decisions."""
        return [
            PermissionChecker.check(agent_id, agent_permissions, perm)
            for perm in sorted(required)
        ]
