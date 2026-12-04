> **Status:** this integration is already done in this repository (`backend/agentdna`, `backend/app/guardian` and the patched `backend/app/main.py` and `backend/app/services/verification.py`). This guide is kept to explain how the pieces fit together. You do not need to repeat the steps.

# Layer 1 Integration Guide (Student 1 Reference)

This guide explains how to wire the standalone **AgentDNA Layer 2** package (`agentdna/`, `app/agentdna/`, `app/guardian/`) into the Layer 1 TrustTick backend. Ready-to-review Layer 1 files are also provided separately in `integration-review/`.

## 1. Dependencies

Install Layer 2 dependencies (notably `cryptography>=42.0`, `pydantic>=2.8`, `Pillow>=10.0`):

```bash
pip install -r requirements.txt
```

## 2. Wiring `build_service()` in `app/main.py`

Replace raw `StateStore` and `MatcherTools` instantiation in `build_service()` with guarded wrappers from `GuardianHooks.governor`:

```python
guardian = GuardianHooks()
raw_state = StateStore(settings.state_db_path)
guarded_state = guardian.governor.create_guarded_state_store(
    raw_state, default_read_agent_id="report_agent"
)
ledger = LedgerRepository(settings.ledger_path, raw_state)
raw_tools = MatcherTools(ledger, raw_state, settings.default_timezone)
guarded_tools = guardian.governor.create_guarded_matcher_tools(
    raw_tools, default_agent_id="matcher_agent"
)
return VerificationService(
    reader=ReaderAgent(provider),
    matcher=MatcherAgent(guarded_tools),
    verdict=VerdictAgent(provider),
    guardian=guardian,
    state=guarded_state,
)
```

- `default_agent_id="matcher_agent"` and `default_read_agent_id="report_agent"` let unmodified Layer 1 `MatcherAgent` and `ReportAgent` continue calling tool/report methods while still enforcing `SecurityGuard.enforce(...)` and blocking any cross-role `agent_id` or inactive agent.
- Enforce `report_agent:read_events` on `/report` and `/history` (raising HTTP `403` on `GuardDeniedError`).
- Keep `agent_id=None` on system-level writes (`write_shop_ledger`, `mark_used_if_new`, `record_verification`) inside trusted pipeline/API routes; any call passing an `agent_id` is denied by `LedgerWriteGuard` / `UsedIdsWriteGuard` / `EventsWriteGuard`.
- To customize audit retention, instantiate `AgentDNAGovernor(audit_max_events=..., audit_overflow_policy=..., audit_archive_callback=...)` and pass it into `GuardianHooks(governor=...)`.

## 3. Wiring `VerificationService.verify()` in `app/services/verification.py`

1. Keep `check_input(image_bytes, shop_id)` and `check_output(payment)` fail-closed (`SUSPICIOUS`, `risk_score=0.75`). `check_input` validates `shop_id` structurally and inspects image metadata; `check_output` runs `ContentInspector.inspect_payment(payment)` across `amount`, `txn_id`, `time`, `sender`, `payment_app`, and `confidence`.
2. Wrap `reader.read`, `matcher.run`, and `verdict.decide` in `self.guardian.guard_operation(...)` for `"reader_agent":"read_payment"`, `"matcher_agent":"find_txn"`, and `"verdict_agent":"explain_verdict"`.
3. Sign full canonical handoff payloads at the sending agent via `governor.sign_handoff(...)` and independently verify at the receiving consumer via `governor.verify_handoff(...)`:
   - `reader_agent -> guardian_agent` (`HANDOFF_READER_TO_GUARDIAN` via `build_reader_handoff_payload`)
   - `guardian_agent -> matcher_agent` (`HANDOFF_GUARDIAN_TO_MATCHER` via `build_guardian_handoff_payload`)
   - `matcher_agent -> verdict_agent` (`HANDOFF_MATCHER_TO_VERDICT` via `build_matcher_handoff_payload`)
   Always reconstruct downstream objects (`extract_payment_from_payload`, `extract_match_result_from_payload`) strictly from `VerificationResult.verified_payload` so modified unsigned references cannot alter verdicts.
4. Never silently bypass verification when `governor` is missing or fail-open on verification errors; fail closed to `SUSPICIOUS`, while never downgrading deterministic `FAKE` results when a downstream guard blocks `verdict_agent`.

## 4. See `integration-review/`

Compare `Student1_Layer1_Original/trusttick/app/main.py` and `verification.py` directly against `integration-review/app/main.py` and `integration-review/app/services/verification.py` for the exact verified implementation.
