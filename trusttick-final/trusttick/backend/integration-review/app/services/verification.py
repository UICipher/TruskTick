from typing import Any

from app.agentdna.guards import GuardDeniedError
from app.agentdna.signing import (
    HANDOFF_GUARDIAN_TO_MATCHER,
    HANDOFF_MATCHER_TO_VERDICT,
    HANDOFF_READER_TO_GUARDIAN,
    SignedMessage,
    VerificationResult,
    build_guardian_handoff_payload,
    build_matcher_handoff_payload,
    build_reader_handoff_payload,
    extract_match_result_from_payload,
    extract_payment_from_payload,
)
from app.agents.matcher import MatcherAgent
from app.agents.reader import ReaderAgent
from app.agents.verdict import VerdictAgent
from app.guardian.content_inspector import ContentInspector, InspectionVerdict
from app.guardian.hooks import GuardianHooks
from app.ledger.state_store import StateStore
from app.schemas import (
    ExtractedPayment,
    MatchResult,
    PipelineStep,
    StepStatus,
    VerdictLabel,
    VerdictResult,
    VerifyResponse,
)


class VerificationService:
    def __init__(
        self,
        reader: ReaderAgent,
        matcher: MatcherAgent,
        verdict: VerdictAgent,
        guardian: GuardianHooks,
        state: StateStore,
    ):
        if not ExtractedPayment.model_config.get("frozen") or not MatchResult.model_config.get("frozen"):
            raise RuntimeError("Layer 2 frozen app.schemas.ExtractedPayment and MatchResult are required.")
        self.reader = reader
        self.matcher = matcher
        self.verdict = verdict
        self.guardian = guardian
        self.state = state

    def _require_governor(self) -> Any | None:
        governor = getattr(self.guardian, "governor", None)
        if governor is None:
            return None
        if not callable(getattr(governor, "sign_handoff", None)):
            return None
        if not callable(getattr(governor, "verify_handoff", None)):
            return None
        return governor

    def _sign_handoff(
        self,
        sender_id: str,
        recipient_id: str,
        payload: dict[str, Any],
        *,
        shop_id: str,
        handoff_type: str,
    ) -> SignedMessage | None:
        governor = self._require_governor()
        if governor is None:
            return None
        try:
            signed = governor.sign_handoff(
                sender_id,
                recipient_id,
                payload,
                context={"shop_id": shop_id},
                handoff_type=handoff_type,
            )
            return signed if isinstance(signed, SignedMessage) else None
        except Exception:
            return None

    def _verify_handoff(
        self,
        message: SignedMessage | None,
        *,
        expected_sender: str,
        expected_recipient: str,
        shop_id: str,
        handoff_type: str,
    ) -> VerificationResult:
        governor = self._require_governor()
        if governor is None:
            return VerificationResult(
                valid=False,
                sender_id=expected_sender,
                recipient_id=expected_recipient,
                reason="Cryptographic handoff governor unavailable (fail-closed).",
            )
        if not isinstance(message, SignedMessage):
            return VerificationResult(
                valid=False,
                sender_id=expected_sender,
                recipient_id=expected_recipient,
                reason="Missing or invalid SignedMessage envelope (fail-closed).",
            )
        try:
            result = governor.verify_handoff(
                message,
                expected_sender=expected_sender,
                expected_recipient=expected_recipient,
                expected_context={"shop_id": shop_id},
                handoff_type=handoff_type,
            )
            if not isinstance(result, VerificationResult):
                return VerificationResult(
                    valid=False,
                    sender_id=expected_sender,
                    recipient_id=expected_recipient,
                    reason="Invalid verification result type (fail-closed).",
                )
            return result
        except Exception as exc:
            return VerificationResult(
                valid=False,
                sender_id=expected_sender,
                recipient_id=expected_recipient,
                reason=f"Handoff verification raised error (fail-closed): {exc}",
            )

    def _fail_closed_response(
        self,
        shop_id: str,
        steps: list[PipelineStep],
        *,
        extracted: ExtractedPayment | None,
        match: MatchResult | None,
        reason: str,
    ) -> VerifyResponse:
        response = VerifyResponse(
            steps=steps,
            extracted=extracted,
            match=match,
            verdict=VerdictLabel.SUSPICIOUS,
            risk_score=0.75,
            reason=reason[:240],
        )
        self.state.record_verification(shop_id, response)
        return response

    def verify(self, image_bytes: bytes, shop_id: str) -> VerifyResponse:
        steps: list[PipelineStep] = []
        try:
            input_result = self.guardian.check_input(image_bytes, shop_id)
        except Exception:
            input_result = None
        if input_result is None or not input_result.allowed:
            detail = input_result.detail if input_result else "Guardian input check failed closed."
            steps.extend([
                PipelineStep(agent="guardian_input", status=StepStatus.BLOCKED, detail=detail[:160]),
                PipelineStep(agent="reader", status=StepStatus.BLOCKED, detail="Skipped after Guardian block."),
                PipelineStep(agent="guardian_output", status=StepStatus.BLOCKED, detail="Skipped after Guardian block."),
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Skipped after Guardian block."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Guardian blocks are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=None,
                match=None,
                reason="Guardian blocked this receipt; it cannot be marked REAL.",
            )

        steps.append(PipelineStep(agent="guardian_input", status=StepStatus.PASSED, detail=input_result.detail[:160]))
        try:
            if hasattr(self.guardian, "guard_operation"):
                payment, reader_ok, reader_error = self.guardian.guard_operation(
                    "reader_agent", "read_payment", self.reader.read, image_bytes
                )
            else:
                payment, reader_ok, reader_error = self.reader.read(image_bytes)
        except GuardDeniedError as exc:
            steps.extend([
                PipelineStep(agent="reader", status=StepStatus.BLOCKED, detail=str(exc)[:160]),
                PipelineStep(agent="guardian_output", status=StepStatus.BLOCKED, detail="Skipped after Reader guard block."),
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Skipped after Reader guard block."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Guard blocks are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=None,
                match=None,
                reason="Reader agent was blocked by runtime security guard.",
            )

        steps.append(PipelineStep(
            agent="reader",
            status=StepStatus.PASSED if reader_ok else StepStatus.BLOCKED,
            detail="Structured receipt fields validated." if reader_ok else reader_error,
        ))

        # 1. Reader -> Guardian signed handoff (covers full ExtractedPayment + shop_id + reader_ok)
        try:
            reader_payload = build_reader_handoff_payload(shop_id, payment, reader_ok, reader_error)
        except Exception:
            reader_payload = None
        reader_msg = (
            self._sign_handoff(
                "reader_agent",
                "guardian_agent",
                reader_payload,
                shop_id=shop_id,
                handoff_type=HANDOFF_READER_TO_GUARDIAN,
            )
            if reader_payload is not None
            else None
        )
        reader_ver = self._verify_handoff(
            reader_msg,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            shop_id=shop_id,
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        if not reader_ver.valid or reader_ver.verified_payload is None:
            steps.extend([
                PipelineStep(agent="guardian_output", status=StepStatus.BLOCKED, detail="Reader handoff signature verification failed."),
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Skipped after signature failure."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Signature failures are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=None,
                match=None,
                reason="Inter-agent Reader-to-Guardian message signature verification failed.",
            )

        verified_payment = extract_payment_from_payload(reader_ver.verified_payload)
        verified_reader_ok = bool(reader_ver.verified_payload["reader_ok"])
        verified_reader_error = reader_ver.verified_payload["reader_error"]
        expected_reader_payment = extract_payment_from_payload(reader_ver.verified_payload)

        try:
            output_result = self.guardian.check_output(verified_payment)
        except Exception:
            output_result = None
        if verified_payment != expected_reader_payment:
            steps.extend([
                PipelineStep(agent="guardian_output", status=StepStatus.BLOCKED, detail="Payment object mutated during output inspection."),
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Skipped after payment integrity violation."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Tampered payments are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_reader_payment,
                match=None,
                reason="Extracted payment was tampered during Guardian output inspection.",
            )
        if output_result is None or not output_result.allowed:
            detail = output_result.detail if output_result else "Guardian output check failed closed."
            steps.extend([
                PipelineStep(agent="guardian_output", status=StepStatus.BLOCKED, detail=detail[:160]),
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Skipped after Guardian block."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Guardian blocks are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_reader_payment,
                match=None,
                reason="Guardian blocked the extracted fields; they cannot be marked REAL.",
            )

        steps.append(PipelineStep(agent="guardian_output", status=StepStatus.PASSED, detail=output_result.detail[:160]))

        # 2. Guardian -> Matcher signed handoff
        try:
            guardian_payload = build_guardian_handoff_payload(
                shop_id,
                expected_reader_payment,
                verified_reader_ok,
                verified_reader_error,
                "clean",
            )
        except Exception:
            guardian_payload = None
        guardian_msg = (
            self._sign_handoff(
                "guardian_agent",
                "matcher_agent",
                guardian_payload,
                shop_id=shop_id,
                handoff_type=HANDOFF_GUARDIAN_TO_MATCHER,
            )
            if guardian_payload is not None
            else None
        )
        guardian_ver = self._verify_handoff(
            guardian_msg,
            expected_sender="guardian_agent",
            expected_recipient="matcher_agent",
            shop_id=shop_id,
            handoff_type=HANDOFF_GUARDIAN_TO_MATCHER,
        )
        if not guardian_ver.valid or guardian_ver.verified_payload is None:
            steps.extend([
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Guardian handoff signature verification failed."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Signature failures are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_reader_payment,
                match=None,
                reason="Inter-agent Guardian-to-Matcher message signature verification failed.",
            )

        matcher_payment = extract_payment_from_payload(guardian_ver.verified_payload)
        expected_matcher_payment = extract_payment_from_payload(guardian_ver.verified_payload)
        matcher_reader_ok = bool(guardian_ver.verified_payload["reader_ok"])

        try:
            if hasattr(self.guardian, "guard_operation"):
                matched = self.guardian.guard_operation(
                    "matcher_agent", "find_txn", self.matcher.run, shop_id, matcher_payment
                )
            else:
                matched = self.matcher.run(shop_id, matcher_payment)
        except GuardDeniedError as exc:
            steps.extend([
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail=str(exc)[:160]),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Guard blocks are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_matcher_payment,
                match=None,
                reason="Matcher agent was blocked by runtime security guard.",
            )

        if matcher_payment != expected_matcher_payment:
            steps.extend([
                PipelineStep(agent="matcher", status=StepStatus.BLOCKED, detail="Payment object mutated during matching."),
                PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Tampered payments are at least SUSPICIOUS."),
            ])
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_matcher_payment,
                match=None,
                reason="Extracted payment was tampered during matching; rejecting fail-closed.",
            )

        steps.append(PipelineStep(agent="matcher", status=StepStatus.PASSED, detail="Ledger and duplicate checks completed."))

        # 3. Matcher -> Verdict signed handoff (covers payment, match_result, sender_match, reader_ok, shop_id)
        try:
            matcher_payload = build_matcher_handoff_payload(
                shop_id,
                expected_matcher_payment,
                matcher_reader_ok,
                matched.result,
                matched.sender_match,
            )
        except Exception:
            matcher_payload = None
        matcher_msg = (
            self._sign_handoff(
                "matcher_agent",
                "verdict_agent",
                matcher_payload,
                shop_id=shop_id,
                handoff_type=HANDOFF_MATCHER_TO_VERDICT,
            )
            if matcher_payload is not None
            else None
        )
        matcher_ver = self._verify_handoff(
            matcher_msg,
            expected_sender="matcher_agent",
            expected_recipient="verdict_agent",
            shop_id=shop_id,
            handoff_type=HANDOFF_MATCHER_TO_VERDICT,
        )
        if not matcher_ver.valid or matcher_ver.verified_payload is None:
            steps.append(PipelineStep(agent="verdict", status=StepStatus.BLOCKED, detail="Matcher handoff signature verification failed."))
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_matcher_payment,
                match=None,
                reason="Matcher-to-Verdict message signature verification failed.",
            )

        verdict_payment = extract_payment_from_payload(matcher_ver.verified_payload)
        expected_verdict_payment = extract_payment_from_payload(matcher_ver.verified_payload)
        verdict_match = extract_match_result_from_payload(matcher_ver.verified_payload)
        expected_verdict_match = extract_match_result_from_payload(matcher_ver.verified_payload)
        verdict_sender_match: bool | None = matcher_ver.verified_payload["sender_match"]
        verdict_reader_ok = bool(matcher_ver.verified_payload["reader_ok"])

        def _run_verdict(match_res: MatchResult) -> VerdictResult:
            if hasattr(self.guardian, "guard_operation"):
                return self.guardian.guard_operation(
                    "verdict_agent",
                    "explain_verdict",
                    self.verdict.decide,
                    verdict_payment,
                    match_res,
                    verdict_sender_match,
                    verdict_reader_ok,
                )
            return self.verdict.decide(verdict_payment, match_res, verdict_sender_match, verdict_reader_ok)

        try:
            result = _run_verdict(verdict_match)
        except GuardDeniedError as exc:
            # Never soften deterministic FAKE outcomes; otherwise fail closed to SUSPICIOUS without calling LLM.
            if expected_verdict_match.is_duplicate:
                fallback_verdict = VerdictLabel.FAKE
                fallback_risk = 0.99
                fallback_reason = "This transaction ID was already used for a verified payment."
            elif expected_verdict_payment.txn_id is not None and not expected_verdict_match.id_found:
                fallback_verdict = VerdictLabel.FAKE
                fallback_risk = 0.97
                fallback_reason = "This transaction ID was not found in this shop's received-payment ledger."
            else:
                fallback_verdict = VerdictLabel.SUSPICIOUS
                fallback_risk = 0.75
                fallback_reason = "Verdict agent was blocked by runtime security guard."
            steps.append(PipelineStep(agent="verdict", status=StepStatus.BLOCKED, detail=str(exc)[:160]))
            response = VerifyResponse(
                steps=steps,
                extracted=expected_verdict_payment,
                match=expected_verdict_match,
                verdict=fallback_verdict,
                risk_score=fallback_risk,
                reason=fallback_reason,
            )
            self.state.record_verification(shop_id, response)
            return response

        if verdict_payment != expected_verdict_payment or verdict_match != expected_verdict_match:
            steps.append(PipelineStep(agent="verdict", status=StepStatus.BLOCKED, detail="Payment or match result mutated during verdict."))
            return self._fail_closed_response(
                shop_id,
                steps,
                extracted=expected_verdict_payment,
                match=expected_verdict_match,
                reason="Verified handoff objects were tampered during verdict evaluation.",
            )

        final_match = expected_verdict_match

        # Only a REAL result may claim the ID, and only one concurrent request can claim it.
        if result.verdict == VerdictLabel.REAL and expected_verdict_payment.txn_id:
            if not self.state.mark_used_if_new(shop_id, expected_verdict_payment.txn_id):
                final_match = MatchResult(
                    id_found=expected_verdict_match.id_found,
                    is_duplicate=True,
                    amount_match=expected_verdict_match.amount_match,
                    time_diff_seconds=expected_verdict_match.time_diff_seconds,
                )
                try:
                    result = _run_verdict(final_match)
                except GuardDeniedError:
                    result = VerdictResult(
                        verdict=VerdictLabel.FAKE,
                        risk_score=0.99,
                        reason="This transaction ID was already used for a verified payment.",
                    )

        reason = result.reason
        inspector = getattr(self.guardian, "content_inspector", None) or ContentInspector()
        if inspector.inspect(reason).verdict != InspectionVerdict.CLEAN:
            reason = "Verification completed under deterministic policy rules."

        steps.append(PipelineStep(agent="verdict", status=StepStatus.PASSED, detail="Code-owned hard rules and risk score applied."))
        response = VerifyResponse(
            steps=steps,
            extracted=expected_verdict_payment,
            match=final_match,
            verdict=result.verdict,
            risk_score=result.risk_score,
            reason=reason,
        )
        self.state.record_verification(shop_id, response)
        return response
