"""
AgentDNA Identity Module — centralized agent identity management.

Every agent operating inside TrustTick must be registered with a unique ID,
name, role, permission set, and active status.  Unregistered agents are
denied access to all protected operations.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import threading
from typing import FrozenSet


class AgentRole(StrEnum):
    """Defined roles that an agent may hold."""

    READER = "reader"
    MATCHER = "matcher"
    VERDICT = "verdict"
    REPORT = "report"
    GUARDIAN = "guardian"


class AgentStatus(StrEnum):
    """Agent lifecycle status."""

    ACTIVE = "active"
    INACTIVE = "inactive"


@dataclass(frozen=True)
class AgentIdentity:
    """Immutable record of a registered agent's identity."""

    agent_id: str
    name: str
    role: AgentRole
    permissions: FrozenSet[str]
    status: AgentStatus = AgentStatus.ACTIVE

    def __post_init__(self) -> None:
        if not isinstance(self.permissions, frozenset):
            object.__setattr__(self, "permissions", frozenset(self.permissions))
        object.__setattr__(self, "role", AgentRole(self.role))
        object.__setattr__(self, "status", AgentStatus(self.status))


class AgentNotRegisteredError(Exception):
    """Raised when an operation references an unregistered agent."""

    def __init__(self, agent_id: str) -> None:
        self.agent_id = agent_id
        super().__init__(f"Agent '{agent_id}' is not registered.")


class AgentInactiveError(Exception):
    """Raised when an inactive agent attempts a protected operation."""

    def __init__(self, agent_id: str) -> None:
        self.agent_id = agent_id
        super().__init__(f"Agent '{agent_id}' is inactive and cannot perform this operation.")


class IdentityRegistry:
    """
    Thread-safe, in-memory registry of agent identities.

    Agents must be registered before they can perform any protected action.
    Registration is idempotent for the same agent_id.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._agents: dict[str, AgentIdentity] = {}

    def register(self, identity: AgentIdentity) -> None:
        """Register or re-register an agent identity."""
        if not isinstance(identity.agent_id, str) or not identity.agent_id.strip():
            raise ValueError("agent_id must be a non-empty string.")
        if not isinstance(identity.name, str) or not identity.name.strip():
            raise ValueError("Agent name must be a non-empty string.")
        with self._lock:
            self._agents[identity.agent_id] = identity

    def get(self, agent_id: str) -> AgentIdentity:
        """Return the identity for *agent_id*, or raise AgentNotRegisteredError."""
        if not isinstance(agent_id, str):
            raise AgentNotRegisteredError(str(agent_id))
        with self._lock:
            try:
                return self._agents[agent_id]
            except KeyError:
                raise AgentNotRegisteredError(agent_id) from None

    def validate(self, agent_id: str) -> AgentIdentity:
        """Return the identity if the agent is registered *and* active.

        Raises AgentNotRegisteredError or AgentInactiveError as appropriate.
        """
        identity = self.get(agent_id)
        if identity.status != AgentStatus.ACTIVE:
            raise AgentInactiveError(agent_id)
        return identity

    def is_registered(self, agent_id: str) -> bool:
        """Check if an agent_id exists (regardless of status)."""
        if not isinstance(agent_id, str):
            return False
        with self._lock:
            return agent_id in self._agents

    @property
    def all_agents(self) -> dict[str, AgentIdentity]:
        """Return a snapshot of all registered agents."""
        with self._lock:
            return dict(self._agents)
