"""
AgentDNA Audit Module — structured, bounded, persistent-ready, tamper-evident audit logging.

Records agent activities and security-relevant events in a separate,
memory-bounded audit trail with pluggable persistent storage.

Tamper-evidence & bounded retention
-----------------------------------
- Each event carries a monotonic ``sequence`` and a SHA-256 ``chain_hash``
  linking it to the previous event (seeded from ``SHA256("GENESIS")``).
- Capacity is strictly bounded by ``max_events`` (default ``100``).
- Under ``AuditOverflowPolicy.ROLLING_CHECKPOINT`` (default), when capacity is
  reached, the oldest event is verified against the current anchor before
  eviction, optionally passed to ``archive_callback``, and condensed into an
  HMAC-SHA256 authenticated rolling ``AuditCheckpoint`` anchor.
- Under ``AuditOverflowPolicy.REJECT_NEW``, once capacity is reached, new
  appends fail closed by raising ``AuditLogCapacityError``.
- Optional ``AuditStorageBackend`` (such as local ``SQLiteAuditBackend`` or a
  production append-only WORM/database backend) persists events and checkpoints
  under ``AuditFailurePolicy`` (``FAIL_CLOSED`` by default).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from typing import Any, Callable

DEFAULT_MAX_EVENTS = 100


class AuditAction(StrEnum):
    """Categorization of auditable actions."""

    IDENTITY_CHECK = "identity_check"
    PERMISSION_CHECK = "permission_check"
    POLICY_EVALUATION = "policy_evaluation"
    GUARD_CHECK = "guard_check"
    TOOL_EXECUTION = "tool_execution"
    ACTION_DENIED = "action_denied"
    ACTION_ALLOWED = "action_allowed"
    HOOK_INVOCATION = "hook_invocation"
    SECURITY_EVENT = "security_event"


class AuditOutcome(StrEnum):
    """Whether the audited action succeeded or was denied."""

    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"


class AuditOverflowPolicy(StrEnum):
    """Retention behavior when AuditLog reaches ``max_events``."""

    ROLLING_CHECKPOINT = "rolling_checkpoint"
    REJECT_NEW = "reject_new"


class AuditFailurePolicy(StrEnum):
    """Failure behavior when persistent storage or archive callback fails."""

    FAIL_CLOSED = "fail_closed"
    FALLBACK_IN_MEMORY = "fallback_in_memory"


class AuditLogCapacityError(RuntimeError):
    """Raised when AuditLog reaches capacity under REJECT_NEW overflow policy."""


class AuditStorageError(RuntimeError):
    """Raised when persistent audit storage or archive callback fails."""


@dataclass(frozen=True)
class AuditEvent:
    """An immutable, structured audit record."""

    agent_id: str
    action: AuditAction
    outcome: AuditOutcome
    timestamp: str
    detail: str
    context: dict[str, Any] = field(default_factory=dict)
    chain_hash: str = ""
    sequence: int = 0


@dataclass(frozen=True)
class AuditCheckpoint:
    """Authenticated rolling anchor summarizing evicted audit history."""

    checkpoint_index: int
    evicted_count: int
    anchor_sequence: int
    anchor_hash: str
    previous_checkpoint_hash: str
    timestamp: str
    checkpoint_mac: str


def _compute_hash(event_data: str, previous_hash: str) -> str:
    """Compute a SHA-256 chain hash from the event payload and the previous hash."""
    combined = f"{previous_hash}|{event_data}"
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


def _serialize_event_payload(
    agent_id: str,
    action: AuditAction,
    outcome: AuditOutcome,
    timestamp: str,
    detail: str,
    context: dict[str, Any],
    sequence: int,
) -> str:
    return json.dumps(
        {
            "sequence": sequence,
            "agent_id": agent_id,
            "action": action.value,
            "outcome": outcome.value,
            "timestamp": timestamp,
            "detail": detail,
            "context": context,
        },
        sort_keys=True,
        default=str,
    )


def _compute_checkpoint_mac(
    key: bytes,
    checkpoint_index: int,
    evicted_count: int,
    anchor_sequence: int,
    anchor_hash: str,
    previous_checkpoint_hash: str,
    timestamp: str,
) -> str:
    body = json.dumps(
        {
            "checkpoint_index": checkpoint_index,
            "evicted_count": evicted_count,
            "anchor_sequence": anchor_sequence,
            "anchor_hash": anchor_hash,
            "previous_checkpoint_hash": previous_checkpoint_hash,
            "timestamp": timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def _clone_event(event: AuditEvent) -> AuditEvent:
    return AuditEvent(
        agent_id=event.agent_id,
        action=event.action,
        outcome=event.outcome,
        timestamp=event.timestamp,
        detail=event.detail,
        context=copy.deepcopy(event.context),
        chain_hash=event.chain_hash,
        sequence=event.sequence,
    )


_SENSITIVE_KEY_TERMS = (
    "password",
    "passphrase",
    "secret",
    "key",
    "credential",
    "token",
    "authorization",
    "auth_header",
    "bearer",
    "cookie",
    "hmac",
    "cvv",
    "pin",
    "ssn",
    "pan",
    "card_number",
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_VALUE_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{6,}", re.IGNORECASE)


def _redact_string(text: str) -> str:
    cleaned = _PEM_PRIVATE_KEY_RE.sub("***REDACTED_PRIVATE_KEY***", text)
    cleaned = _BEARER_VALUE_RE.sub("Bearer ***REDACTED***", cleaned)
    return cleaned


def _redact_value(value: Any) -> Any:
    """Recursively redact sensitive keys and inline private keys/tokens."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lower = key_str.lower()
            if any(term in lower for term in _SENSITIVE_KEY_TERMS) and lower != "key_id":
                sanitized[key_str] = "***REDACTED***"
            else:
                sanitized[key_str] = _redact_value(v)
        return sanitized
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item) for item in value]
    if isinstance(value, str):
        return _redact_string(value)
    return copy.deepcopy(value)


# ---------------------------------------------------------------------------
# Pluggable Audit Storage Backends (Issue 6)
# ---------------------------------------------------------------------------


class AuditStorageBackend(ABC):
    """Abstract persistent storage backend for tamper-evident audit logs."""

    @abstractmethod
    def append_event(self, event: AuditEvent) -> None:
        """Persist an immutable ``AuditEvent`` durably."""

    @abstractmethod
    def append_checkpoint(self, checkpoint: AuditCheckpoint) -> None:
        """Persist an ``AuditCheckpoint`` durably."""

    @abstractmethod
    def load_events(self, *, limit: int | None = None) -> list[AuditEvent]:
        """Load persisted audit events in sequence order."""

    @abstractmethod
    def load_latest_checkpoint(self) -> AuditCheckpoint | None:
        """Load the latest persisted checkpoint, if any."""


class SQLiteAuditBackend(AuditStorageBackend):
    """
    Local persistent append-only SQLite backend for ``AuditLog``.

    Suitable for single-host local persistence and recovery testing.
    Production deployments requiring multi-node durability and immutability
    should use WORM object storage, an append-only RDBMS with external signing,
    or a dedicated SIEM sink via ``AuditStorageBackend``.
    """

    _GENESIS_HASH: str = hashlib.sha256(b"GENESIS").hexdigest()

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        try:
            with sqlite3.connect(self._db_path, timeout=10.0) as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS audit_events ("
                    "sequence INTEGER PRIMARY KEY, "
                    "agent_id TEXT NOT NULL, "
                    "action TEXT NOT NULL, "
                    "outcome TEXT NOT NULL, "
                    "timestamp TEXT NOT NULL, "
                    "detail TEXT NOT NULL, "
                    "context_json TEXT NOT NULL, "
                    "chain_hash TEXT NOT NULL"
                    ")"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS audit_checkpoints ("
                    "checkpoint_index INTEGER PRIMARY KEY, "
                    "evicted_count INTEGER NOT NULL, "
                    "anchor_sequence INTEGER NOT NULL, "
                    "anchor_hash TEXT NOT NULL, "
                    "previous_checkpoint_hash TEXT NOT NULL, "
                    "timestamp TEXT NOT NULL, "
                    "checkpoint_mac TEXT NOT NULL"
                    ")"
                )
        except sqlite3.Error as exc:
            raise AuditStorageError(f"Failed to initialize SQLiteAuditBackend: {exc}") from exc

    def append_event(self, event: AuditEvent) -> None:
        with self._lock:
            try:
                with sqlite3.connect(self._db_path, timeout=10.0) as conn:
                    conn.execute(
                        "INSERT INTO audit_events("
                        "sequence, agent_id, action, outcome, timestamp, detail, context_json, chain_hash"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            event.sequence,
                            event.agent_id,
                            event.action.value,
                            event.outcome.value,
                            event.timestamp,
                            event.detail,
                            json.dumps(event.context, sort_keys=True, default=str),
                            event.chain_hash,
                        ),
                    )
            except sqlite3.Error as exc:
                raise AuditStorageError(f"Failed to persist audit event: {exc}") from exc

    def append_checkpoint(self, checkpoint: AuditCheckpoint) -> None:
        with self._lock:
            try:
                with sqlite3.connect(self._db_path, timeout=10.0) as conn:
                    conn.execute(
                        "INSERT INTO audit_checkpoints("
                        "checkpoint_index, evicted_count, anchor_sequence, anchor_hash, "
                        "previous_checkpoint_hash, timestamp, checkpoint_mac"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            checkpoint.checkpoint_index,
                            checkpoint.evicted_count,
                            checkpoint.anchor_sequence,
                            checkpoint.anchor_hash,
                            checkpoint.previous_checkpoint_hash,
                            checkpoint.timestamp,
                            checkpoint.checkpoint_mac,
                        ),
                    )
            except sqlite3.Error as exc:
                raise AuditStorageError(f"Failed to persist audit checkpoint: {exc}") from exc

    def load_events(self, *, limit: int | None = None) -> list[AuditEvent]:
        with self._lock:
            try:
                with sqlite3.connect(self._db_path, timeout=10.0) as conn:
                    sql = (
                        "SELECT sequence, agent_id, action, outcome, timestamp, "
                        "detail, context_json, chain_hash FROM audit_events ORDER BY sequence ASC"
                    )
                    params: tuple[Any, ...] = ()
                    if limit is not None:
                        sql += " LIMIT ?"
                        params = (limit,)
                    rows = conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise AuditStorageError(f"Failed to load persisted audit events: {exc}") from exc

        return [
            AuditEvent(
                sequence=int(row[0]),
                agent_id=row[1],
                action=AuditAction(row[2]),
                outcome=AuditOutcome(row[3]),
                timestamp=row[4],
                detail=row[5],
                context=json.loads(row[6]),
                chain_hash=row[7],
            )
            for row in rows
        ]

    def load_latest_checkpoint(self) -> AuditCheckpoint | None:
        with self._lock:
            try:
                with sqlite3.connect(self._db_path, timeout=10.0) as conn:
                    row = conn.execute(
                        "SELECT checkpoint_index, evicted_count, anchor_sequence, anchor_hash, "
                        "previous_checkpoint_hash, timestamp, checkpoint_mac "
                        "FROM audit_checkpoints ORDER BY checkpoint_index DESC LIMIT 1"
                    ).fetchone()
            except sqlite3.Error as exc:
                raise AuditStorageError(f"Failed to load latest audit checkpoint: {exc}") from exc
        if row is None:
            return None
        return AuditCheckpoint(
            checkpoint_index=int(row[0]),
            evicted_count=int(row[1]),
            anchor_sequence=int(row[2]),
            anchor_hash=row[3],
            previous_checkpoint_hash=row[4],
            timestamp=row[5],
            checkpoint_mac=row[6],
        )

    def verify_persisted_chain(self) -> bool:
        """Verify the full persisted SQLite hash chain from genesis."""
        events = self.load_events()
        previous = self._GENESIS_HASH
        for expected_seq, event in enumerate(events):
            if event.sequence != expected_seq:
                return False
            payload = _serialize_event_payload(
                event.agent_id,
                event.action,
                event.outcome,
                event.timestamp,
                event.detail,
                event.context,
                event.sequence,
            )
            expected = _compute_hash(payload, previous)
            if not hmac.compare_digest(event.chain_hash, expected):
                return False
            previous = event.chain_hash
        return True


class ProductionAuditStorageBoundary(AuditStorageBackend):
    """
    Documented production integration boundary for immutable external audit
    storage (e.g., WORM S3 bucket, append-only Postgres/LedgerDB, or SIEM sink).
    """

    def append_event(self, event: AuditEvent) -> None:
        raise AuditStorageError(
            "ProductionAuditStorageBoundary requires an external persistent sink adapter."
        )

    def append_checkpoint(self, checkpoint: AuditCheckpoint) -> None:
        raise AuditStorageError(
            "ProductionAuditStorageBoundary requires an external persistent sink adapter."
        )

    def load_events(self, *, limit: int | None = None) -> list[AuditEvent]:
        raise AuditStorageError(
            "ProductionAuditStorageBoundary requires an external persistent sink adapter."
        )

    def load_latest_checkpoint(self) -> AuditCheckpoint | None:
        raise AuditStorageError(
            "ProductionAuditStorageBoundary requires an external persistent sink adapter."
        )


# ---------------------------------------------------------------------------
# Bounded AuditLog
# ---------------------------------------------------------------------------


class AuditLog:
    """
    Append-only, thread-safe, memory-bounded audit log with hash-chain,
    rolling-checkpoint tamper evidence, and optional persistent storage backend.
    """

    _GENESIS_HASH: str = hashlib.sha256(b"GENESIS").hexdigest()

    def __init__(
        self,
        *,
        max_events: int = DEFAULT_MAX_EVENTS,
        overflow_policy: AuditOverflowPolicy | str = AuditOverflowPolicy.ROLLING_CHECKPOINT,
        archive_callback: Callable[[AuditEvent], None] | None = None,
        storage_backend: AuditStorageBackend | None = None,
        failure_policy: AuditFailurePolicy | str = AuditFailurePolicy.FAIL_CLOSED,
    ) -> None:
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
            raise ValueError("max_events must be a positive integer >= 1.")
        policy = AuditOverflowPolicy(overflow_policy)
        fail_pol = AuditFailurePolicy(failure_policy)
        if archive_callback is not None and not callable(archive_callback):
            raise TypeError("archive_callback must be callable when provided.")

        self._lock = threading.RLock()
        self._max_events: int = max_events
        self._overflow_policy: AuditOverflowPolicy = policy
        self._archive_callback = archive_callback
        self._storage_backend = storage_backend
        self._failure_policy: AuditFailurePolicy = fail_pol

        self._events: deque[AuditEvent] = deque()
        self._last_hash: str = self._GENESIS_HASH
        self._anchor_hash: str = self._GENESIS_HASH
        self._evicted_count: int = 0
        self._total_recorded: int = 0
        self._storage_failures: int = 0
        self._checkpoint_key: bytes = secrets.token_bytes(32)
        self._latest_checkpoint: AuditCheckpoint | None = None
        self._integrity_compromised: bool = False

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def overflow_policy(self) -> AuditOverflowPolicy:
        return self._overflow_policy

    @property
    def failure_policy(self) -> AuditFailurePolicy:
        return self._failure_policy

    @property
    def storage_failures(self) -> int:
        with self._lock:
            return self._storage_failures

    @property
    def evicted_count(self) -> int:
        with self._lock:
            return self._evicted_count

    @property
    def total_recorded(self) -> int:
        with self._lock:
            return self._total_recorded

    @property
    def anchor_hash(self) -> str:
        with self._lock:
            return self._anchor_hash

    @property
    def checkpoint(self) -> AuditCheckpoint | None:
        with self._lock:
            return self._latest_checkpoint

    def record(
        self,
        agent_id: str,
        action: AuditAction,
        outcome: AuditOutcome,
        detail: str,
        context: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Append a new audit event (enforcing capacity, storage, and failure policy)."""
        ctx = _redact_value(dict(context)) if isinstance(context, dict) else {}
        agent_str = str(agent_id) if agent_id is not None else ""
        detail_str = _redact_string(str(detail))

        with self._lock:
            pending_eviction = False
            candidate_anchor = self._anchor_hash
            candidate_evicted_count = self._evicted_count
            candidate_checkpoint = self._latest_checkpoint
            candidate_compromised = self._integrity_compromised

            if len(self._events) >= self._max_events:
                if self._overflow_policy == AuditOverflowPolicy.REJECT_NEW:
                    raise AuditLogCapacityError(
                        f"AuditLog capacity limit ({self._max_events}) reached under "
                        f"'{self._overflow_policy.value}' policy."
                    )

                oldest = self._events[0]
                oldest_payload = _serialize_event_payload(
                    oldest.agent_id,
                    oldest.action,
                    oldest.outcome,
                    oldest.timestamp,
                    oldest.detail,
                    oldest.context,
                    oldest.sequence,
                )
                expected_oldest_hash = _compute_hash(oldest_payload, self._anchor_hash)
                if oldest.sequence != self._evicted_count or not hmac.compare_digest(
                    oldest.chain_hash, expected_oldest_hash
                ):
                    candidate_compromised = True

                # Archive before committing eviction so archive failure does not drop events.
                if self._archive_callback is not None:
                    try:
                        self._archive_callback(_clone_event(oldest))
                    except Exception as exc:
                        self._storage_failures += 1
                        if self._failure_policy == AuditFailurePolicy.FAIL_CLOSED:
                            raise AuditStorageError(
                                f"Audit archive callback failed (fail-closed): {exc}"
                            ) from exc

                pending_eviction = True
                candidate_anchor = oldest.chain_hash
                candidate_evicted_count = self._evicted_count + 1
                prev_cp_hash = (
                    self._latest_checkpoint.checkpoint_mac
                    if self._latest_checkpoint is not None
                    else self._GENESIS_HASH
                )
                cp_index = (
                    self._latest_checkpoint.checkpoint_index + 1
                    if self._latest_checkpoint is not None
                    else 1
                )
                cp_ts = datetime.now(timezone.utc).isoformat()
                cp_mac = _compute_checkpoint_mac(
                    self._checkpoint_key,
                    cp_index,
                    candidate_evicted_count,
                    oldest.sequence,
                    candidate_anchor,
                    prev_cp_hash,
                    cp_ts,
                )
                candidate_checkpoint = AuditCheckpoint(
                    checkpoint_index=cp_index,
                    evicted_count=candidate_evicted_count,
                    anchor_sequence=oldest.sequence,
                    anchor_hash=candidate_anchor,
                    previous_checkpoint_hash=prev_cp_hash,
                    timestamp=cp_ts,
                    checkpoint_mac=cp_mac,
                )

            now = datetime.now(timezone.utc).isoformat()
            seq = self._total_recorded
            payload = _serialize_event_payload(
                agent_str,
                action,
                outcome,
                now,
                detail_str,
                ctx,
                seq,
            )
            chain_hash = _compute_hash(payload, self._last_hash)

            event = AuditEvent(
                agent_id=agent_str,
                action=action,
                outcome=outcome,
                timestamp=now,
                detail=detail_str,
                context=ctx,
                chain_hash=chain_hash,
                sequence=seq,
            )

            # Persist before mutating in-memory window so FAIL_CLOSED keeps state consistent.
            if self._storage_backend is not None:
                try:
                    if pending_eviction and candidate_checkpoint is not None:
                        self._storage_backend.append_checkpoint(candidate_checkpoint)
                    self._storage_backend.append_event(_clone_event(event))
                except Exception as exc:
                    self._storage_failures += 1
                    if self._failure_policy == AuditFailurePolicy.FAIL_CLOSED:
                        raise AuditStorageError(
                            f"Audit storage backend failed (fail-closed): {exc}"
                        ) from exc

            if pending_eviction:
                self._events.popleft()
                self._anchor_hash = candidate_anchor
                self._evicted_count = candidate_evicted_count
                self._latest_checkpoint = candidate_checkpoint
                self._integrity_compromised = candidate_compromised

            self._events.append(event)
            self._last_hash = chain_hash
            self._total_recorded += 1
            return _clone_event(event)

    def record_denied(
        self,
        agent_id: str,
        action_name: str,
        reason: str,
        context: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Convenience method: record a denied action."""
        return self.record(
            agent_id=agent_id,
            action=AuditAction.ACTION_DENIED,
            outcome=AuditOutcome.DENIED,
            detail=f"Denied: {action_name} — {reason}",
            context={"denied_action": action_name, **(context or {})},
        )

    @property
    def events(self) -> list[AuditEvent]:
        """Return a deep-copied snapshot of all currently retained events."""
        with self._lock:
            return [_clone_event(event) for event in self._events]

    @property
    def last_hash(self) -> str:
        """Return the hash of the most recent event (or the genesis hash)."""
        with self._lock:
            return self._last_hash

    def verify_chain(self) -> bool:
        """Verify the authenticated rolling checkpoint and all retained chain links."""
        with self._lock:
            if self._integrity_compromised:
                return False
            if len(self._events) > self._max_events:
                return False

            if self._evicted_count == 0:
                if self._latest_checkpoint is not None:
                    return False
                if not hmac.compare_digest(self._anchor_hash, self._GENESIS_HASH):
                    return False
            else:
                cp = self._latest_checkpoint
                if cp is None:
                    return False
                if cp.evicted_count != self._evicted_count:
                    return False
                if cp.anchor_sequence != self._evicted_count - 1:
                    return False
                if not hmac.compare_digest(cp.anchor_hash, self._anchor_hash):
                    return False
                expected_mac = _compute_checkpoint_mac(
                    self._checkpoint_key,
                    cp.checkpoint_index,
                    cp.evicted_count,
                    cp.anchor_sequence,
                    cp.anchor_hash,
                    cp.previous_checkpoint_hash,
                    cp.timestamp,
                )
                if not hmac.compare_digest(cp.checkpoint_mac, expected_mac):
                    return False

            previous = self._anchor_hash
            expected_seq = self._evicted_count
            for event in self._events:
                if event.sequence != expected_seq:
                    return False
                payload = _serialize_event_payload(
                    event.agent_id,
                    event.action,
                    event.outcome,
                    event.timestamp,
                    event.detail,
                    event.context,
                    event.sequence,
                )
                expected = _compute_hash(payload, previous)
                if not hmac.compare_digest(event.chain_hash, expected):
                    return False
                previous = event.chain_hash
                expected_seq += 1

            if not hmac.compare_digest(previous, self._last_hash):
                return False
            if expected_seq != self._total_recorded:
                return False
            return True

    def verify_snapshot(
        self,
        snapshot: list[AuditEvent],
        *,
        checkpoint: AuditCheckpoint | None = None,
    ) -> bool:
        """Verify an externally held event snapshot against a checkpoint or genesis."""
        if not isinstance(snapshot, list):
            return False
        if checkpoint is not None:
            with self._lock:
                expected_mac = _compute_checkpoint_mac(
                    self._checkpoint_key,
                    checkpoint.checkpoint_index,
                    checkpoint.evicted_count,
                    checkpoint.anchor_sequence,
                    checkpoint.anchor_hash,
                    checkpoint.previous_checkpoint_hash,
                    checkpoint.timestamp,
                )
                if not hmac.compare_digest(checkpoint.checkpoint_mac, expected_mac):
                    return False
            previous = checkpoint.anchor_hash
            expected_seq = checkpoint.evicted_count
        else:
            previous = self._GENESIS_HASH
            expected_seq = 0

        for event in snapshot:
            if not isinstance(event, AuditEvent):
                return False
            if event.sequence != expected_seq:
                return False
            payload = _serialize_event_payload(
                event.agent_id,
                event.action,
                event.outcome,
                event.timestamp,
                event.detail,
                event.context,
                event.sequence,
            )
            expected = _compute_hash(payload, previous)
            if not hmac.compare_digest(event.chain_hash, expected):
                return False
            previous = event.chain_hash
            expected_seq += 1
        return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)
