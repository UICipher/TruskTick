"""
Tests for Issue 3 — Bounded AuditLog storage, overflow policies, rolling
checkpoint verification, tampering detection, snapshot isolation, and concurrency.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from app.agentdna.audit import (
    DEFAULT_MAX_EVENTS,
    AuditAction,
    AuditCheckpoint,
    AuditEvent,
    AuditLog,
    AuditLogCapacityError,
    AuditOutcome,
    AuditOverflowPolicy,
)
from app.agentdna.integration import AgentDNAGovernor


class TestAuditLogConfiguration:
    def test_default_capacity_is_bounded(self) -> None:
        log = AuditLog()
        assert DEFAULT_MAX_EVENTS == 100
        assert log.max_events == 100
        assert log.overflow_policy == AuditOverflowPolicy.ROLLING_CHECKPOINT

    def test_default_configuration_caps_at_100_events_after_1000_records(self) -> None:
        from app.guardian.hooks import GuardianHooks

        archived: list[AuditEvent] = []
        log = AuditLog(archive_callback=archived.append)
        for i in range(1000):
            log.record("reader_agent", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, f"ev-{i}")
        assert len(log) <= 100
        assert len(log) == 100
        assert log.total_recorded == 1000
        assert log.evicted_count == 900
        assert len(archived) == 900
        assert [e.sequence for e in log.events] == list(range(900, 1000))
        assert log.verify_chain() is True
        assert log.verify_snapshot(log.events, checkpoint=log.checkpoint) is True

        gov = AgentDNAGovernor()
        assert gov.audit_log.max_events == 100
        for i in range(1000):
            gov.audit_log.record("guardian_agent", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, f"gov-{i}")
        assert len(gov.audit_log) <= 100
        assert len(gov.audit_log) == 100
        assert gov.audit_log.total_recorded == 1000
        assert gov.audit_log.evicted_count == 900
        assert gov.audit_log.verify_chain() is True

        hooks = GuardianHooks()
        assert hooks.governor.audit_log.max_events == 100
        for i in range(1000):
            hooks.governor.audit_log.record("guardian_agent", AuditAction.HOOK_INVOCATION, AuditOutcome.SUCCESS, f"hk-{i}")
        assert len(hooks.governor.audit_log) <= 100
        assert len(hooks.governor.audit_log) == 100
        assert hooks.governor.audit_log.total_recorded == 1000
        assert hooks.governor.audit_log.evicted_count == 900
        assert hooks.governor.audit_log.verify_chain() is True

    @pytest.mark.parametrize("bad_max", [0, -1, -100, True, False, "10", None])
    def test_invalid_max_events_rejected(self, bad_max) -> None:
        with pytest.raises(ValueError):
            AuditLog(max_events=bad_max)

    def test_invalid_overflow_policy_rejected(self) -> None:
        with pytest.raises(ValueError):
            AuditLog(max_events=10, overflow_policy="silent_drop_untracked")

    def test_governor_configures_bounded_audit_log(self) -> None:
        archived: list[AuditEvent] = []
        gov = AgentDNAGovernor(
            audit_max_events=8,
            audit_overflow_policy=AuditOverflowPolicy.ROLLING_CHECKPOINT,
            audit_archive_callback=archived.append,
        )
        assert gov.audit_log.max_events == 8
        for i in range(15):
            gov.check_agent_action("reader_agent", "read_payment")
        assert len(gov.audit_log) == 8
        assert gov.audit_log.evicted_count > 0
        assert len(archived) == gov.audit_log.evicted_count
        assert gov.audit_log.verify_chain() is True


class TestRollingCheckpointRetention:
    def test_capacity_cap_evicts_oldest_and_preserves_chain(self) -> None:
        archived: list[AuditEvent] = []
        log = AuditLog(
            max_events=5,
            overflow_policy=AuditOverflowPolicy.ROLLING_CHECKPOINT,
            archive_callback=archived.append,
        )
        for i in range(12):
            log.record("reader_agent", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, f"ev-{i}")

        assert len(log) == 5
        assert log.total_recorded == 12
        assert log.evicted_count == 7
        assert len(archived) == 7
        assert [e.detail for e in archived] == [f"ev-{i}" for i in range(7)]
        assert [e.detail for e in log.events] == [f"ev-{i}" for i in range(7, 12)]
        assert [e.sequence for e in log.events] == [7, 8, 9, 10, 11]
        assert log.checkpoint is not None
        assert log.checkpoint.evicted_count == 7
        assert log.checkpoint.anchor_sequence == 6
        assert log.checkpoint.anchor_hash == archived[-1].chain_hash
        assert log.verify_chain() is True

    def test_minimum_capacity_one_maintains_valid_chain(self) -> None:
        log = AuditLog(max_events=1)
        for i in range(5):
            log.record("guardian_agent", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, f"step-{i}")

        assert len(log) == 1
        assert log.evicted_count == 4
        assert log.events[0].detail == "step-4"
        assert log.events[0].sequence == 4
        assert log.verify_chain() is True


class TestRejectNewPolicy:
    def test_reject_new_raises_when_full_and_keeps_chain_valid(self) -> None:
        log = AuditLog(max_events=3, overflow_policy=AuditOverflowPolicy.REJECT_NEW)
        log.record("a", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, "0")
        log.record("a", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, "1")
        log.record("a", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, "2")

        with pytest.raises(AuditLogCapacityError):
            log.record("a", AuditAction.GUARD_CHECK, AuditOutcome.SUCCESS, "3")

        assert len(log) == 3
        assert log.evicted_count == 0
        assert log.total_recorded == 3
        assert [e.detail for e in log.events] == ["0", "1", "2"]
        assert log.verify_chain() is True


class TestTamperingAndSnapshotIsolation:
    def test_tampering_retained_event_after_eviction_detected(self) -> None:
        log = AuditLog(max_events=4)
        for i in range(10):
            log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, f"e-{i}")
        assert log.verify_chain() is True

        tampered = log._events[1]
        log._events[1] = AuditEvent(
            agent_id=tampered.agent_id,
            action=tampered.action,
            outcome=tampered.outcome,
            timestamp=tampered.timestamp,
            detail="TAMPERED",
            context=tampered.context,
            chain_hash=tampered.chain_hash,
            sequence=tampered.sequence,
        )
        assert log.verify_chain() is False

    def test_tampering_event_before_eviction_cannot_be_washed_out(self) -> None:
        log = AuditLog(max_events=3)
        for i in range(3):
            log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, f"e-{i}")

        # Tamper oldest event before it gets evicted
        first = log._events[0]
        log._events[0] = AuditEvent(
            agent_id=first.agent_id,
            action=first.action,
            outcome=first.outcome,
            timestamp=first.timestamp,
            detail="PRE-EVICTION-TAMPER",
            context=first.context,
            chain_hash=first.chain_hash,
            sequence=first.sequence,
        )
        # Trigger eviction of the tampered event
        log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, "e-3")
        assert log.verify_chain() is False

    def test_forged_checkpoint_or_deleted_retained_entry_detected(self) -> None:
        log = AuditLog(max_events=4)
        for i in range(8):
            log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, f"e-{i}")
        assert log.verify_chain() is True

        # Forging checkpoint anchor_hash fails HMAC check
        cp = log.checkpoint
        assert cp is not None
        log._latest_checkpoint = AuditCheckpoint(
            checkpoint_index=cp.checkpoint_index,
            evicted_count=cp.evicted_count,
            anchor_sequence=cp.anchor_sequence,
            anchor_hash="0" * 64,
            previous_checkpoint_hash=cp.previous_checkpoint_hash,
            timestamp=cp.timestamp,
            checkpoint_mac=cp.checkpoint_mac,
        )
        assert log.verify_chain() is False

        # Restore checkpoint and verify deleting a retained event fails
        log._latest_checkpoint = cp
        assert log.verify_chain() is True
        log._events.popleft()
        assert log.verify_chain() is False

    def test_snapshot_and_context_mutation_isolation(self) -> None:
        log = AuditLog(max_events=4)
        caller_ctx = {"nested": {"flag": "original"}}
        recorded = log.record("a", AuditAction.SECURITY_EVENT, AuditOutcome.SUCCESS, "check", context=caller_ctx)

        # Mutating caller_ctx, returned event, or snapshot list cannot affect AuditLog
        caller_ctx["nested"]["flag"] = "mutated_caller"
        recorded.context["nested"]["flag"] = "mutated_recorded"

        for i in range(6):
            log.record("a", AuditAction.TOOL_EXECUTION, AuditOutcome.SUCCESS, f"more-{i}")

        snap = log.events
        cp = log.checkpoint
        assert log.verify_snapshot(snap, checkpoint=cp) is True

        # Mutating snapshot copy cannot mutate internal log, and tampered snapshot is detected
        snap[0].context["injected"] = True
        assert "injected" not in log.events[0].context
        snap[0] = AuditEvent(
            agent_id=snap[0].agent_id,
            action=snap[0].action,
            outcome=snap[0].outcome,
            timestamp=snap[0].timestamp,
            detail="TAMPERED_SNAPSHOT",
            context=snap[0].context,
            chain_hash=snap[0].chain_hash,
            sequence=snap[0].sequence,
        )
        assert log.verify_snapshot(snap, checkpoint=cp) is False
        assert log.verify_chain() is True


class TestBoundedAuditConcurrency:
    def test_concurrent_writes_respect_capacity_and_chain_integrity(self) -> None:
        log = AuditLog(max_events=25)

        def worker(tid: int) -> None:
            for j in range(50):
                log.record(
                    f"agent_{tid}",
                    AuditAction.GUARD_CHECK,
                    AuditOutcome.SUCCESS,
                    f"w-{tid}-{j}",
                    context={"tid": tid, "j": j},
                )

        with ThreadPoolExecutor(max_workers=10) as pool:
            for fut in [pool.submit(worker, i) for i in range(10)]:
                fut.result()

        assert len(log) == 25
        assert log.total_recorded == 500
        assert log.evicted_count == 475
        assert log.verify_chain() is True
        assert log.verify_snapshot(log.events, checkpoint=log.checkpoint) is True
