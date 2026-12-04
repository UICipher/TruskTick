# Layer 1 Integration Review Files (For Student 1)

> **Important:** The files in `integration-review/` are **Layer 1 application integration patches** derived from `Student1_Layer1_Original/trusttick/app/main.py` and `Student1_Layer1_Original/trusttick/app/services/verification.py`. They are provided separately for Student 1's review and are **not** part of the standalone `agentdna` / `app/guardian` Layer 2 package.

## Files Included

1. `integration-review/app/main.py`
   - **`build_service()`**: Instantiates `GuardianHooks()` and wraps `StateStore` with `guardian.governor.create_guarded_state_store(raw_state, default_read_agent_id="report_agent")` and `MatcherTools` with `guardian.governor.create_guarded_matcher_tools(raw_tools, default_agent_id="matcher_agent")`.
   - **`/report` & `/history`**: Enforces `report_agent:read_events` via `guard_operation` / `GuardedStateStore.history_rows(..., agent_id="report_agent")` and returns HTTP `403` on `GuardDeniedError`.
   - Note: Using `default_agent_id="matcher_agent"` and `default_read_agent_id="report_agent"` on the service-bound wrappers preserves compatibility with unmodified Layer 1 `MatcherAgent` and `ReportAgent` while still enforcing `SecurityGuard` checks and rejecting any cross-role `agent_id`.

2. `integration-review/app/services/verification.py`
   - Enforces `guard_operation` on `reader_agent:read_payment`, `matcher_agent:find_txn`, and `verdict_agent:explain_verdict`, failing closed to `SUSPICIOUS` (while never downgrading deterministic `FAKE` results).
   - Signs and independently verifies complete canonical handoff payloads across all three stage boundaries (`reader_agent -> guardian_agent`, `guardian_agent -> matcher_agent`, `matcher_agent -> verdict_agent`) via `governor.sign_handoff()` and `governor.verify_handoff()` (Ed25519 + canonical schema validation + sender/recipient/context/schema binding + freshness + nonce replay protection).
   - Reconstructs fresh `ExtractedPayment` and `MatchResult` objects strictly from `VerificationResult.verified_payload` at each consumer boundary, failing closed to `SUSPICIOUS` on missing governor, tampering, mismatch, or replay.
   - Runs `ContentInspector` defensively on the final explanation string so injected text from an LLM provider falls back cleanly without modifying `app/agents/verdict.py`.
