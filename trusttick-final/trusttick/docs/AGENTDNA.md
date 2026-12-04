# AgentDNA Governance Layer — Documentation

AgentDNA is **Layer 2** of the TrustTick payment verification system. It governs the AI agents operating inside the system by introducing controlled agent identities, deny-by-default permissions, deterministic policies, runtime security guards, field-aware structural validation and content inspection, end-to-end cryptographic inter-agent handoffs, and bounded tamper-evident audit logging.

## Architecture

```
  Layer 1 Request / VerificationService
           │
           ├──▶ GuardianHooks.check_input() ──▶ PolicyEngine + structural shop_id check + ContentInspector (metadata)
           │
           ├──▶ guard_operation("reader_agent", "read_payment") ──▶ ReaderAgent
           │         └──▶ sign_handoff(reader_agent -> guardian_agent, ReaderHandoffPayload)
           │         └──▶ verify_handoff() -> isolated verified_payment
           │
           ├──▶ GuardianHooks.check_output(verified_payment) ──▶ PolicyEngine + ContentInspector.inspect_payment()
           │         └──▶ sign_handoff(guardian_agent -> matcher_agent, GuardianHandoffPayload)
           │         └──▶ verify_handoff() -> isolated matcher_payment
           │
           ├──▶ guard_operation("matcher_agent", "find_txn") ──▶ MatcherAgent
           │         └──▶ GuardedMatcherTools (find_txn, check_duplicate, compare_amount, compare_time)
           │         └──▶ sign_handoff(matcher_agent -> verdict_agent, MatcherHandoffPayload)
           │         └──▶ verify_handoff() -> isolated verdict_payment + verdict_match + sender_match
           │
           ├──▶ guard_operation("verdict_agent", "explain_verdict") ──▶ VerdictAgent
           │         └──▶ Code-owned hard rules + ContentInspector check on reason
           │
           ├──▶ System-only state writes (agent_id=None via GuardedStateStore)
           │         └──▶ Any agent write_ledger / write_used_ids / write_events denied
           │
           └──▶ AuditLog (bounded deque, SHA-256 hash chain, HMAC rolling checkpoints, secret redaction)
```

---

## Module Reference

### `agentdna/` (Canonical Package) and `app/agentdna/` (Compatibility Shims)
- **`agentdna/identity.py`**: Thread-safe `IdentityRegistry`, immutable `AgentIdentity` (normalizes permissions to `frozenset`), `AgentRole`, `AgentStatus`.
- **`agentdna/permissions.py`**: `Permission` enum, `DENIED_BY_DEFAULT`, role permission sets, stateless `PermissionChecker`.
- **`agentdna/audit.py`**: Thread-safe bounded `AuditLog` (`max_events`, `AuditOverflowPolicy.ROLLING_CHECKPOINT` / `REJECT_NEW`, optional `archive_callback`) with SHA-256 hash chaining, HMAC-SHA256 authenticated `AuditCheckpoint` rolling anchors, deep-copied snapshot isolation, recursive sensitive-key redaction, `verify_chain()`, and `verify_snapshot()`.
- **`agentdna/policies.py`**: Deterministic `PolicyEngine`. Rejects unknown/inactive agents, explicitly denied write actions, unknown actions, and any action lacking mapped permissions.
- **`agentdna/guards.py`**: `SecurityGuard`, write guards (`LedgerWriteGuard`, `UsedIdsWriteGuard`, `EventsWriteGuard`), `GuardedStateStore`, and `GuardedMatcherTools`. Omitted `agent_id` is denied by default unless `default_agent_id` / `default_read_agent_id` is explicitly bound on wrapper creation.
- **`agentdna/signing.py`**: Ed25519 signing/verification (`generate_keypair`, `canonicalize_value`, `MessageSigner`, `MessageVerifier`, `AgentSigningRegistry`, `SignedMessage`, `VerificationResult`), canonical handoff builders (`build_reader_handoff_payload`, `build_guardian_handoff_payload`, `build_matcher_handoff_payload`), strict schema validation (`validate_handoff_payload`), and isolated extraction (`extract_payment_from_payload`, `extract_match_result_from_payload`).
- **`agentdna/integration.py`**: `DEFAULT_AGENTS`, `AgentDNAGovernor` (wires registry, bounded audit log, policy engine, guards, and replay-enforced `AgentSigningRegistry` with separate `sign_handoff()` and `verify_handoff()`), and `AgentDNAHooks`.

### `app/guardian/`
- **`app/guardian/content_inspector.py`**: `ContentInspector` with per-field structural validators (`inspect_field`, `inspect_payment`, `DEFAULT_ALLOWED_PAYMENT_APPS`), invisible/zero-width stripping, `NFKC`, non-Arabic combining mark removal, Cyrillic/Greek homoglyph normalization, leetspeak & separator de-obfuscation, compositional English & Roman Urdu directive analyzers, Urdu script & SYSTEM/role rules, and false-positive protections.
- **`app/guardian/hooks.py`**: `GuardianHooks` runtime bridge connecting `AgentDNAGovernor` and `ContentInspector` into `check_input()`, `check_output()`, `guard_operation()`, `check_agent_action()`, and `check_state_modification()`.

---

## Agent Permission Matrix

| Agent | Permissions Granted | Prohibited Operations (Denied by Default) |
|---|---|---|
| **Reader** (`reader_agent`) | `LLM_READ_PAYMENT` | `LEDGER_WRITE`, `USED_IDS_WRITE`, `EVENTS_WRITE`, all ledger/tool actions |
| **Matcher** (`matcher_agent`) | `LEDGER_READ`, `USED_IDS_READ`, `TOOL_COMPARE_AMOUNT`, `TOOL_COMPARE_TIME` | `LEDGER_WRITE`, `USED_IDS_WRITE`, `EVENTS_WRITE`, `LLM_READ_PAYMENT`, `LLM_EXPLAIN_VERDICT` |
| **Verdict** (`verdict_agent`) | `LLM_EXPLAIN_VERDICT` | `LEDGER_WRITE`, `USED_IDS_WRITE`, `EVENTS_WRITE`, all tool/ledger actions |
| **Report** (`report_agent`) | `EVENTS_READ` | `LEDGER_WRITE`, `USED_IDS_WRITE`, `EVENTS_WRITE`, all reader/matcher/verdict actions |
| **Guardian** (`guardian_agent`) | `POLICY_EVALUATE`, `AUDIT_WRITE` | `LEDGER_WRITE`, `USED_IDS_WRITE`, `EVENTS_WRITE` |
