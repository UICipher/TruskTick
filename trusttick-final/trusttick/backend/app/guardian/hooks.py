"""
GuardianHooks — AgentDNA Governance Layer integration point for TrustTick.

Connects the Layer 1 execution pipeline directly to AgentDNA governance:
Layer 1 Agent -> GuardianHooks -> AgentDNA Identity Validation ->
Permission Verification -> Policy Evaluation -> Field-Aware Content Inspection ->
Security Guards -> Audit Logging.
"""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
from typing import Any, Callable, TypeVar

from PIL import Image

from app.guardian.content_inspector import ContentInspector, InspectionVerdict
from app.schemas import ExtractedPayment

T = TypeVar("T")


@dataclass(frozen=True)
class HookResult:
    allowed: bool
    detail: str


def _extract_image_text_metadata(image_bytes: bytes) -> dict[str, str]:
    """Safely extract untrusted text metadata from an image without failing on bad bytes."""
    if not image_bytes:
        return {}
    try:
        with Image.open(BytesIO(image_bytes)) as img:
            metadata: dict[str, str] = {}
            for key, value in img.info.items():
                key_str = str(key)
                # Extracted payment JSON is inspected structurally in check_output().
                if key_str == "trusttick_payload":
                    continue
                if isinstance(value, (str, bytes, bytearray)):
                    metadata[key_str] = (
                        value.decode("utf-8", errors="replace")
                        if isinstance(value, (bytes, bytearray))
                        else value
                    )
            return metadata
    except Exception:
        # Unreadable image bytes are handled downstream by ReaderAgent with confidence=0.0.
        return {}


class GuardianHooks:
    """
    AgentDNA Governance Layer integration point for TrustTick.

    Connects Layer 1 execution pipeline directly to AgentDNA governance:
    Identity Validation -> Permission Verification -> Policy Evaluation ->
    Field-Aware Content Inspection -> Security Guards -> Audit Logging.
    """

    def __init__(self, governor: Any = None, content_inspector: ContentInspector | None = None) -> None:
        if governor is None:
            from app.agentdna.integration import AgentDNAGovernor
            self._governor = AgentDNAGovernor()
        else:
            self._governor = governor
        self.content_inspector = content_inspector or ContentInspector()

    @property
    def governor(self) -> Any:
        return self._governor

    @governor.setter
    def governor(self, value: Any) -> None:
        self._governor = value

    def check_input(self, image_bytes: bytes, shop_id: str) -> HookResult:
        """
        Validate agent identities, permissions, shop_id structural integrity,
        and untrusted image metadata before reading receipt image.
        """
        from app.agentdna.audit import AuditAction, AuditOutcome

        if not isinstance(image_bytes, (bytes, bytearray)):
            self._governor.audit_log.record(
                agent_id="guardian_agent",
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.DENIED,
                detail="AgentDNA: Malformed input image payload (expected bytes).",
                context={"hook": "check_input"},
            )
            return HookResult(False, "AgentDNA: Malformed image input.")

        shop_check = self.content_inspector.inspect_field("shop_id", shop_id)
        if shop_check.verdict != InspectionVerdict.CLEAN:
            self._governor.audit_log.record(
                agent_id="guardian_agent",
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.DENIED,
                detail="AgentDNA: Missing or structurally invalid shop_id.",
                context={
                    "hook": "check_input",
                    "inspection_verdict": shop_check.verdict.value,
                    "violation_count": len(shop_check.structural_violations),
                },
            )
            return HookResult(False, "AgentDNA: Invalid shop_id.")

        # 1. Validate Guardian agent is authorized to evaluate policies
        guardian_res = self._governor.guard.check("guardian_agent", "check_input")
        if not guardian_res.allowed:
            return HookResult(False, f"AgentDNA: Guardian not authorized — {guardian_res.detail}")

        # 2. Validate Reader agent is registered, active, and authorized to read payment
        reader_res = self._governor.guard.check("reader_agent", "read_payment")
        if not reader_res.allowed:
            return HookResult(False, f"AgentDNA: Reader not authorized — {reader_res.detail}")

        # 3. Inspect untrusted image text metadata for prompt-injection content
        metadata = _extract_image_text_metadata(bytes(image_bytes))
        if metadata:
            inspection = self.content_inspector.inspect_fields(
                metadata, apply_field_schemas=False
            )
            if inspection.verdict != InspectionVerdict.CLEAN:
                self._governor.audit_log.record(
                    agent_id="guardian_agent",
                    action=AuditAction.SECURITY_EVENT,
                    outcome=AuditOutcome.DENIED,
                    detail=f"AgentDNA: Input content inspection blocked receipt ({inspection.verdict.value}).",
                    context={
                        "hook": "check_input",
                        "shop_id": shop_id,
                        "inspection_verdict": inspection.verdict.value,
                        "matched_count": len(inspection.matched_patterns),
                    },
                )
                return HookResult(
                    False,
                    f"AgentDNA: Suspicious/injected metadata detected ({inspection.verdict.value}).",
                )

        # 4. Record successful governance checkpoint in audit log
        self._governor.audit_log.record(
            agent_id="guardian_agent",
            action=AuditAction.HOOK_INVOCATION,
            outcome=AuditOutcome.SUCCESS,
            detail="AgentDNA: Input governance check passed.",
            context={"hook": "check_input", "shop_id": shop_id},
        )
        return HookResult(True, "AgentDNA: Input governance check passed.")

    def check_output(self, payment: ExtractedPayment) -> HookResult:
        """
        Validate agent identities, permissions, and structurally inspect all
        extracted payment fields before proceeding to Matcher.
        """
        from app.agentdna.audit import AuditAction, AuditOutcome

        if not isinstance(payment, ExtractedPayment):
            self._governor.audit_log.record(
                agent_id="guardian_agent",
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.DENIED,
                detail="AgentDNA: Malformed ExtractedPayment received in check_output.",
                context={"hook": "check_output"},
            )
            return HookResult(False, "AgentDNA: Malformed extracted payment.")

        # 1. Validate Guardian authorization
        guardian_res = self._governor.guard.check("guardian_agent", "check_output")
        if not guardian_res.allowed:
            return HookResult(False, f"AgentDNA: Guardian not authorized — {guardian_res.detail}")

        # 2. Validate Matcher agent is authorized for its required tools
        for action in ("find_txn", "check_duplicate", "compare_amount", "compare_time"):
            res = self._governor.guard.check("matcher_agent", action)
            if not res.allowed:
                return HookResult(False, f"AgentDNA: Matcher not authorized for '{action}' — {res.detail}")

        # 3. Structural + content inspection across all extracted payment fields
        inspection = self.content_inspector.inspect_payment(payment)
        if inspection.verdict != InspectionVerdict.CLEAN:
            self._governor.audit_log.record(
                agent_id="guardian_agent",
                action=AuditAction.SECURITY_EVENT,
                outcome=AuditOutcome.DENIED,
                detail=f"AgentDNA: Output content inspection blocked payment ({inspection.verdict.value}).",
                context={
                    "hook": "check_output",
                    "txn_id": payment.txn_id or "N/A",
                    "inspection_verdict": inspection.verdict.value,
                    "matched_count": len(inspection.matched_patterns),
                    "violation_count": len(inspection.structural_violations),
                },
            )
            return HookResult(
                False,
                f"AgentDNA: Content inspection blocked extracted payment ({inspection.verdict.value}).",
            )

        # 4. Record successful governance checkpoint in audit log
        self._governor.audit_log.record(
            agent_id="guardian_agent",
            action=AuditAction.HOOK_INVOCATION,
            outcome=AuditOutcome.SUCCESS,
            detail="AgentDNA: Output governance check passed.",
            context={"hook": "check_output", "txn_id": payment.txn_id or "N/A"},
        )
        return HookResult(True, "AgentDNA: Output governance check passed.")

    def guard_operation(
        self,
        agent_id: str,
        action: str,
        func: Callable[..., T],
        *args: Any,
        **kwargs: Any,
    ) -> T:
        """
        Execute an arbitrary callable guarded by AgentDNA policy enforcement.
        Raises GuardDeniedError if unauthorized.
        """
        from app.agentdna.audit import AuditAction, AuditOutcome

        self._governor.guard.enforce(agent_id, action)
        try:
            result = func(*args, **kwargs)
        except Exception as exc:
            self._governor.audit_log.record(
                agent_id=agent_id,
                action=AuditAction.TOOL_EXECUTION,
                outcome=AuditOutcome.ERROR,
                detail=f"Guarded operation '{action}' raised {type(exc).__name__}.",
                context={"action": action},
            )
            raise
        self._governor.audit_log.record(
            agent_id=agent_id,
            action=AuditAction.TOOL_EXECUTION,
            outcome=AuditOutcome.SUCCESS,
            detail=f"Guarded operation '{action}' executed.",
            context={"action": action},
        )
        return result

    def check_agent_action(self, agent_id: str, action: str) -> bool:
        """Check if an agent is authorized to perform an action."""
        return self._governor.check_agent_action(agent_id, action)

    def check_state_modification(self, agent_id: str, action: str) -> bool:
        """Verify whether an agent is authorized for state modification."""
        if action == "write_ledger":
            res = self._governor.ledger_write_guard.check_write(agent_id)
            return res.allowed
        elif action == "write_used_ids":
            res = self._governor.used_ids_write_guard.check_write(agent_id)
            return res.allowed
        elif action == "write_events":
            res = self._governor.events_write_guard.check_write(agent_id)
            return res.allowed
        else:
            res = self._governor.guard.check(agent_id, action)
            return res.allowed
