"""
AgentDNA Integration Bridge — connects AgentDNA governance to the existing
GuardianHooks extension point.

``AgentDNAGovernor`` is a pre-wired facade that creates the full governance
stack (registry, bounded persistent-ready audit log, policy engine, guards,
key-provider-backed signing registry, and atomic replay protection) and
registers the standard TrustTick agents.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Callable

from agentdna.audit import (
    DEFAULT_MAX_EVENTS,
    AuditAction,
    AuditEvent,
    AuditFailurePolicy,
    AuditLog,
    AuditOutcome,
    AuditOverflowPolicy,
    AuditStorageBackend,
)
from agentdna.guards import (
    EventsWriteGuard,
    GuardedMatcherTools,
    GuardedStateStore,
    LedgerWriteGuard,
    SecurityGuard,
    UsedIdsWriteGuard,
)
from agentdna.identity import (
    AgentIdentity,
    AgentRole,
    IdentityRegistry,
)
from agentdna.permissions import (
    GUARDIAN_PERMISSIONS,
    MATCHER_PERMISSIONS,
    READER_PERMISSIONS,
    REPORT_PERMISSIONS,
    VERDICT_PERMISSIONS,
)
from agentdna.policies import PolicyEngine
from agentdna.signing import (
    HANDOFF_SCHEMA_VERSION,
    AgentSigningRegistry,
    KeyMetadata,
    KeyProvider,
    ReplayStore,
    SignedMessage,
    VerificationResult,
    validate_handoff_payload,
)
from app.guardian.hooks import GuardianHooks


# Default agent IDs used throughout TrustTick.
DEFAULT_AGENTS: list[AgentIdentity] = [
    AgentIdentity(
        agent_id="reader_agent",
        name="Reader Agent",
        role=AgentRole.READER,
        permissions=READER_PERMISSIONS,
    ),
    AgentIdentity(
        agent_id="matcher_agent",
        name="Matcher Agent",
        role=AgentRole.MATCHER,
        permissions=MATCHER_PERMISSIONS,
    ),
    AgentIdentity(
        agent_id="verdict_agent",
        name="Verdict Agent",
        role=AgentRole.VERDICT,
        permissions=VERDICT_PERMISSIONS,
    ),
    AgentIdentity(
        agent_id="report_agent",
        name="Report Agent",
        role=AgentRole.REPORT,
        permissions=REPORT_PERMISSIONS,
    ),
    AgentIdentity(
        agent_id="guardian_agent",
        name="Guardian Agent",
        role=AgentRole.GUARDIAN,
        permissions=GUARDIAN_PERMISSIONS,
    ),
]


class AgentDNAGovernor:
    """
    Pre-wired facade for the full AgentDNA governance stack.

    Supports pluggable ``KeyProvider``, ``ReplayStore``, and
    ``AuditStorageBackend`` implementations while preserving safe local defaults.
    """

    def __init__(
        self,
        *,
        enforce_replay: bool = True,
        max_age_seconds: int | None = 300,
        key_provider: KeyProvider | None = None,
        replay_store: ReplayStore | None = None,
        require_key_id: bool = False,
        audit_max_events: int = DEFAULT_MAX_EVENTS,
        audit_overflow_policy: AuditOverflowPolicy | str = AuditOverflowPolicy.ROLLING_CHECKPOINT,
        audit_archive_callback: Callable[[AuditEvent], None] | None = None,
        audit_storage_backend: AuditStorageBackend | None = None,
        audit_failure_policy: AuditFailurePolicy | str = AuditFailurePolicy.FAIL_CLOSED,
    ) -> None:
        self.registry = IdentityRegistry()
        self.audit_log = AuditLog(
            max_events=audit_max_events,
            overflow_policy=audit_overflow_policy,
            archive_callback=audit_archive_callback,
            storage_backend=audit_storage_backend,
            failure_policy=audit_failure_policy,
        )
        self.policy_engine = PolicyEngine(self.registry, self.audit_log)
        self.guard = SecurityGuard(self.policy_engine, self.audit_log)
        self.ledger_write_guard = LedgerWriteGuard(self.audit_log)
        self.used_ids_write_guard = UsedIdsWriteGuard(self.audit_log)
        self.events_write_guard = EventsWriteGuard(self.audit_log)
        self.signing_registry = AgentSigningRegistry(
            enforce_replay=enforce_replay,
            max_age_seconds=max_age_seconds,
            key_provider=key_provider,
            replay_store=replay_store,
            require_key_id=require_key_id,
        )

        # Register all default agents and provision active signing keys if missing.
        for agent in DEFAULT_AGENTS:
            self.registry.register(agent)
            if not self.signing_registry.has_key(agent.agent_id):
                self.signing_registry.generate_key_for(agent.agent_id)

    def check_agent_action(self, agent_id: str, action: str) -> bool:
        """Convenience: returns True if the agent may perform the action."""
        result = self.guard.check(agent_id, action)
        return result.allowed

    def rotate_agent_key(
        self,
        agent_id: str,
        *,
        revoke_previous: bool = False,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        """Rotate an active agent's signing key and record the lifecycle event."""
        self.registry.validate(agent_id)
        meta = self.signing_registry.rotate_key_for(
            agent_id,
            revoke_previous=revoke_previous,
            expires_at=expires_at,
        )
        self.audit_log.record(
            agent_id="guardian_agent",
            action=AuditAction.SECURITY_EVENT,
            outcome=AuditOutcome.SUCCESS,
            detail=f"Rotated signing key for '{agent_id}'.",
            context={
                "target_agent": agent_id,
                "new_key_id": meta.key_id,
                "rotated_from": meta.rotated_from,
                "revoke_previous": revoke_previous,
            },
        )
        return meta

    def revoke_agent_key(self, key_id: str, *, reason: str = "revoked") -> KeyMetadata:
        """Revoke a signing key immediately and record the security event."""
        meta = self.signing_registry.revoke_key(key_id, reason=reason)
        self.audit_log.record(
            agent_id="guardian_agent",
            action=AuditAction.SECURITY_EVENT,
            outcome=AuditOutcome.SUCCESS,
            detail=f"Revoked signing key '{key_id}' for '{meta.agent_id}'.",
            context={
                "target_agent": meta.agent_id,
                "revoked_key_id": key_id,
                "reason": reason,
            },
        )
        return meta

    def sign_agent_message(
        self,
        agent_id: str,
        payload: dict[str, Any],
        *,
        include_nonce: bool = True,
        recipient_id: str | None = None,
        context: dict[str, Any] | None = None,
        schema_version: str | None = None,
    ) -> SignedMessage:
        """Sign an inter-agent payload using the agent's active managed key."""
        self.registry.validate(agent_id)
        if recipient_id is not None:
            self.registry.validate(recipient_id)
        if not self.signing_registry.has_key(agent_id):
            raise KeyError(f"No active signing key registered for agent '{agent_id}'.")
        signer = self.signing_registry.get_signer(agent_id, include_nonce=include_nonce)
        return signer.sign(
            payload,
            recipient_id=recipient_id,
            context=context,
            schema_version=schema_version,
        )

    def verify_agent_message(
        self,
        message: SignedMessage,
        *,
        expected_sender: str | None = None,
        expected_recipient: str | None = None,
        expected_context: dict[str, Any] | None = None,
        expected_schema_version: str | None = None,
        handoff_type: str | None = None,
    ) -> VerificationResult:
        """Verify an inter-agent signed message and log any verification failure."""
        result = self.signing_registry.verifier.verify(
            message,
            expected_sender=expected_sender,
            expected_recipient=expected_recipient,
            expected_context=expected_context,
            expected_schema_version=expected_schema_version,
            handoff_type=handoff_type,
        )
        if not result.valid:
            self.audit_log.record(
                agent_id=result.sender_id or "unknown",
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.DENIED,
                detail=f"Signed message verification failed: {result.reason}",
                context={
                    "sender_id": result.sender_id,
                    "expected_sender": expected_sender,
                    "expected_recipient": expected_recipient,
                    "handoff_type": handoff_type,
                    "key_id": result.key_id,
                },
            )
        return result

    def sign_handoff(
        self,
        sender_id: str,
        recipient_id: str,
        payload: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
        handoff_type: str | None = None,
    ) -> SignedMessage:
        """Create a signed handoff envelope at the sending agent boundary."""
        self.registry.validate(sender_id)
        self.registry.validate(recipient_id)
        validated_payload = (
            validate_handoff_payload(handoff_type, payload)
            if handoff_type is not None
            else payload
        )
        effective_context = dict(context) if context is not None else {}
        if handoff_type is not None and "stage" not in effective_context:
            effective_context["stage"] = handoff_type
        return self.sign_agent_message(
            sender_id,
            validated_payload,
            include_nonce=True,
            recipient_id=recipient_id,
            context=effective_context or None,
            schema_version=HANDOFF_SCHEMA_VERSION if handoff_type is not None else None,
        )

    def verify_handoff(
        self,
        message: SignedMessage,
        *,
        expected_sender: str,
        expected_recipient: str,
        expected_context: dict[str, Any] | None = None,
        expected_schema_version: str | None = None,
        handoff_type: str | None = None,
    ) -> VerificationResult:
        """Independently verify a handoff envelope at the receiving consumer boundary."""
        try:
            self.registry.validate(expected_sender)
            self.registry.validate(expected_recipient)
        except Exception as exc:
            self.audit_log.record(
                agent_id=expected_sender or "unknown",
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.DENIED,
                detail=f"Handoff agent validation failed: {exc}",
                context={"sender_id": expected_sender, "recipient_id": expected_recipient},
            )
            return VerificationResult(
                valid=False,
                sender_id=expected_sender or "",
                recipient_id=expected_recipient,
                reason=f"Agent identity validation failed: {exc}",
            )

        effective_context = dict(expected_context) if expected_context is not None else None
        if effective_context is not None and handoff_type is not None and "stage" not in effective_context:
            effective_context["stage"] = handoff_type

        result = self.verify_agent_message(
            message,
            expected_sender=expected_sender,
            expected_recipient=expected_recipient,
            expected_context=effective_context,
            expected_schema_version=expected_schema_version,
            handoff_type=handoff_type,
        )
        if result.valid:
            self.audit_log.record(
                agent_id=expected_sender,
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.SUCCESS,
                detail=f"Verified signed handoff from '{expected_sender}' to '{expected_recipient}'.",
                context={
                    "sender_id": expected_sender,
                    "recipient_id": expected_recipient,
                    "handoff_type": handoff_type,
                    "key_id": result.key_id,
                },
            )
        return result

    def sign_and_verify_handoff(
        self,
        sender_id: str,
        recipient_id: str,
        payload: dict[str, Any],
        *,
        context: dict[str, Any] | None = None,
        handoff_type: str | None = None,
    ) -> VerificationResult:
        """Sign and independently verify a handoff envelope between two active agents."""
        signed = self.sign_handoff(
            sender_id,
            recipient_id,
            payload,
            context=context,
            handoff_type=handoff_type,
        )
        return self.verify_handoff(
            signed,
            expected_sender=sender_id,
            expected_recipient=recipient_id,
            expected_context=context,
            handoff_type=handoff_type,
        )

    def create_guarded_state_store(
        self,
        state_store: Any,
        *,
        default_read_agent_id: str | None = None,
    ) -> GuardedStateStore:
        """Wrap a StateStore in security guards."""
        return GuardedStateStore(
            state_store=state_store,
            security_guard=self.guard,
            ledger_write_guard=self.ledger_write_guard,
            used_ids_write_guard=self.used_ids_write_guard,
            events_write_guard=self.events_write_guard,
            default_read_agent_id=default_read_agent_id,
        )

    def create_guarded_matcher_tools(
        self,
        matcher_tools: Any,
        *,
        default_agent_id: str | None = None,
    ) -> GuardedMatcherTools:
        """Wrap MatcherTools in security guards."""
        return GuardedMatcherTools(
            matcher_tools,
            self.guard,
            default_agent_id=default_agent_id,
        )


class AgentDNAHooks(GuardianHooks):
    """
    Drop-in ``GuardianHooks`` subclass that integrates AgentDNA governance.

    Delegates directly to ``GuardianHooks`` so there is a single canonical
    enforcement path (policy + content inspection + audit logging).
    """

    def __init__(self, governor: AgentDNAGovernor | None = None) -> None:
        super().__init__(governor)
