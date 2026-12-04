"""
AgentDNA Cryptographic Signing Module — message signing, key lifecycle, and replay protection.

Provides Ed25519-based signing and verification for agent-to-agent messages and
canonical inter-agent handoffs with:
- Pluggable ``KeyProvider`` abstraction (``InMemoryKeyProvider`` for local dev/test,
  ``ExternalKMSKeyProvider`` boundary for AWS KMS / GCP Cloud KMS / Vault HSM)
- Key identifiers (``key_id``), rotation, expiration, and revocation enforcement
- Pluggable atomic ``ReplayStore`` abstraction (``InMemoryReplayStore``, local
  persistent ``SQLiteReplayStore``, and documented distributed store contract)
- Fail-closed verification on key revocation, sender/key mismatch, replay-store
  failure, payload tampering, or schema violation

Every protected message binds:
- ``sender_id`` and ``key_id`` (verified against trusted key metadata, never from message-supplied keys)
- ``recipient_id`` (intended consumer agent when specified / required in handoffs)
- ``context`` (stage, shop_id, and routing context)
- ``schema_version`` (envelope/handoff contract version)
- ``payload`` (complete, deterministically canonicalized decision-bearing data)
- ``timestamp`` & ``nonce`` (freshness and replay protection)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from enum import StrEnum
import json
import math
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Iterable, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALGORITHM = "Ed25519"
HANDOFF_SCHEMA_VERSION = "2.0"
HANDOFF_READER_TO_GUARDIAN = "reader_to_guardian"
HANDOFF_GUARDIAN_TO_MATCHER = "guardian_to_matcher"
HANDOFF_MATCHER_TO_VERDICT = "matcher_to_verdict"

_ED25519_SIGNATURE_HEX_LEN = 128
_MAX_FUTURE_SKEW_SECONDS = 60
_ALLOWED_ENVELOPE_KEYS = frozenset({
    "sender_id",
    "key_id",
    "payload",
    "timestamp",
    "signature_hex",
    "algorithm",
    "nonce",
    "recipient_id",
    "context",
    "schema_version",
})
_PAYMENT_KEYS = frozenset({
    "amount",
    "txn_id",
    "time",
    "sender",
    "payment_app",
    "confidence",
})
_MATCH_KEYS = frozenset({
    "id_found",
    "is_duplicate",
    "amount_match",
    "time_diff_seconds",
})
_TXN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


# ---------------------------------------------------------------------------
# Key generation & key lifecycle management (Issue 4)
# ---------------------------------------------------------------------------


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 key pair."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


class KeyStatus(StrEnum):
    """Lifecycle status of a signing key."""

    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"


class KeyManagementError(RuntimeError):
    """Raised on key-lifecycle, trust, or provider failures."""


@dataclass(frozen=True)
class KeyMetadata:
    """Public metadata for a managed signing key (never contains private key bytes)."""

    key_id: str
    agent_id: str
    algorithm: str
    status: KeyStatus
    created_at: str
    public_key_hex: str
    expires_at: str | None = None
    rotated_from: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a safe public dictionary representation (zero private material)."""
        return {
            "key_id": self.key_id,
            "agent_id": self.agent_id,
            "algorithm": self.algorithm,
            "status": self.status.value,
            "created_at": self.created_at,
            "public_key_hex": self.public_key_hex,
            "expires_at": self.expires_at,
            "rotated_from": self.rotated_from,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
        }


class KeyProvider(ABC):
    """Abstract interface separating cryptographic key storage/signing from callers."""

    @abstractmethod
    def generate_key(
        self,
        agent_id: str,
        *,
        key_id: str | None = None,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        """Provision a new active signing key for *agent_id*."""

    @abstractmethod
    def rotate_key(
        self,
        agent_id: str,
        *,
        revoke_previous: bool = False,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        """Create a new active key for *agent_id* and retire or revoke the prior key."""

    @abstractmethod
    def revoke_key(self, key_id: str, *, reason: str = "revoked") -> KeyMetadata:
        """Immediately revoke *key_id* so it can neither sign nor verify."""

    @abstractmethod
    def get_active_key_id(self, agent_id: str) -> str:
        """Return the active key_id for *agent_id*, or raise KeyError/KeyManagementError."""

    @abstractmethod
    def get_metadata(self, key_id: str) -> KeyMetadata | None:
        """Return public metadata for *key_id* if known."""

    @abstractmethod
    def list_keys(self, agent_id: str | None = None) -> list[KeyMetadata]:
        """List public metadata for managed keys (optionally filtered by *agent_id*)."""

    @abstractmethod
    def sign_bytes(self, key_id: str, agent_id: str, data: bytes) -> bytes:
        """Sign canonical bytes using the managed private key without exposing key material."""

    @abstractmethod
    def get_trusted_public_key(
        self,
        key_id: str | None,
        expected_agent_id: str,
    ) -> tuple[Ed25519PublicKey, KeyMetadata]:
        """Resolve and validate a trusted public key bound to *expected_agent_id*."""

    def has_active_key(self, agent_id: str) -> bool:
        """Return True if *agent_id* has an active non-expired signing key."""
        try:
            key_id = self.get_active_key_id(agent_id)
            meta = self.get_metadata(key_id)
            if meta is None or meta.status != KeyStatus.ACTIVE:
                return False
            if meta.expires_at is not None:
                exp = datetime.fromisoformat(meta.expires_at.replace("Z", "+00:00"))
                if datetime.now(timezone.utc) >= exp.astimezone(timezone.utc):
                    return False
            return True
        except (KeyError, KeyManagementError):
            return False


class InMemoryKeyProvider(KeyProvider):
    """
    Thread-safe in-memory ``KeyProvider`` for development and testing.

    Private keys are stored only inside private provider state, never included in
    ``KeyMetadata``, ``__repr__``, logs, or serialized messages.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._private_keys: dict[str, Ed25519PrivateKey] = {}
        self._public_keys: dict[str, Ed25519PublicKey] = {}
        self._metadata: dict[str, KeyMetadata] = {}
        self._active_by_agent: dict[str, str] = {}
        self._agent_counters: dict[str, int] = {}

    def __repr__(self) -> str:
        with self._lock:
            return f"InMemoryKeyProvider(keys={len(self._metadata)}, agents={len(self._active_by_agent)})"

    @staticmethod
    def _format_expires(expires_at: datetime | None) -> str | None:
        if expires_at is None:
            return None
        if expires_at.tzinfo is None:
            raise ValueError("expires_at must be timezone-aware.")
        return expires_at.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _is_expired(meta: KeyMetadata) -> bool:
        if meta.expires_at is None:
            return False
        exp = datetime.fromisoformat(meta.expires_at.replace("Z", "+00:00"))
        return datetime.now(timezone.utc) >= exp.astimezone(timezone.utc)

    def generate_key(
        self,
        agent_id: str,
        *,
        key_id: str | None = None,
        expires_at: datetime | None = None,
        _rotated_from: str | None = None,
    ) -> KeyMetadata:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string.")
        exp_str = self._format_expires(expires_at)
        priv, pub = generate_keypair()
        pub_hex = pub.public_bytes_raw().hex()

        with self._lock:
            seq = self._agent_counters.get(agent_id, 0) + 1
            self._agent_counters[agent_id] = seq
            resolved_key_id = key_id or f"{agent_id}:k{seq}:{secrets.token_hex(4)}"
            if resolved_key_id in self._metadata:
                raise KeyManagementError(f"Key ID '{resolved_key_id}' already exists.")

            # Retire any prior active key when generating a replacement directly.
            prior_id = self._active_by_agent.get(agent_id)
            if prior_id and prior_id in self._metadata and self._metadata[prior_id].status == KeyStatus.ACTIVE:
                prior = self._metadata[prior_id]
                self._metadata[prior_id] = KeyMetadata(
                    key_id=prior.key_id,
                    agent_id=prior.agent_id,
                    algorithm=prior.algorithm,
                    status=KeyStatus.RETIRED,
                    created_at=prior.created_at,
                    public_key_hex=prior.public_key_hex,
                    expires_at=prior.expires_at,
                    rotated_from=prior.rotated_from,
                )

            meta = KeyMetadata(
                key_id=resolved_key_id,
                agent_id=agent_id,
                algorithm=ALGORITHM,
                status=KeyStatus.ACTIVE,
                created_at=datetime.now(timezone.utc).isoformat(),
                public_key_hex=pub_hex,
                expires_at=exp_str,
                rotated_from=_rotated_from or prior_id,
            )
            self._private_keys[resolved_key_id] = priv
            self._public_keys[resolved_key_id] = pub
            self._metadata[resolved_key_id] = meta
            self._active_by_agent[agent_id] = resolved_key_id
            return meta

    def rotate_key(
        self,
        agent_id: str,
        *,
        revoke_previous: bool = False,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        with self._lock:
            prior_id = self._active_by_agent.get(agent_id)
            if prior_id is None:
                raise KeyError(f"No existing key for agent '{agent_id}' to rotate.")
            new_meta = self.generate_key(
                agent_id,
                expires_at=expires_at,
                _rotated_from=prior_id,
            )
            if revoke_previous and prior_id in self._metadata:
                self.revoke_key(prior_id, reason="rotated_with_revocation")
            return new_meta

    def revoke_key(self, key_id: str, *, reason: str = "revoked") -> KeyMetadata:
        with self._lock:
            meta = self._metadata.get(key_id)
            if meta is None:
                raise KeyError(f"Unknown key_id '{key_id}'.")
            revoked = KeyMetadata(
                key_id=meta.key_id,
                agent_id=meta.agent_id,
                algorithm=meta.algorithm,
                status=KeyStatus.REVOKED,
                created_at=meta.created_at,
                public_key_hex=meta.public_key_hex,
                expires_at=meta.expires_at,
                rotated_from=meta.rotated_from,
                revoked_at=datetime.now(timezone.utc).isoformat(),
                revocation_reason=reason,
            )
            self._metadata[key_id] = revoked
            self._private_keys.pop(key_id, None)
            if self._active_by_agent.get(meta.agent_id) == key_id:
                self._active_by_agent.pop(meta.agent_id, None)
            return revoked

    def get_active_key_id(self, agent_id: str) -> str:
        with self._lock:
            key_id = self._active_by_agent.get(agent_id)
            if key_id is None:
                raise KeyError(f"No active key registered for agent '{agent_id}'.")
            return key_id

    def get_metadata(self, key_id: str) -> KeyMetadata | None:
        with self._lock:
            return self._metadata.get(key_id)

    def list_keys(self, agent_id: str | None = None) -> list[KeyMetadata]:
        with self._lock:
            metas = list(self._metadata.values())
            if agent_id is not None:
                metas = [m for m in metas if m.agent_id == agent_id]
            return metas

    def sign_bytes(self, key_id: str, agent_id: str, data: bytes) -> bytes:
        with self._lock:
            meta = self._metadata.get(key_id)
            if meta is None:
                raise KeyManagementError(f"Unknown signing key_id '{key_id}'.")
            if meta.agent_id != agent_id:
                raise KeyManagementError(
                    f"Key '{key_id}' belongs to '{meta.agent_id}', not '{agent_id}'."
                )
            if meta.status != KeyStatus.ACTIVE:
                raise KeyManagementError(
                    f"Key '{key_id}' is '{meta.status.value}' and cannot sign."
                )
            if self._is_expired(meta):
                raise KeyManagementError(f"Key '{key_id}' has expired and cannot sign.")
            priv = self._private_keys.get(key_id)
            if priv is None:
                raise KeyManagementError(f"Private key unavailable for '{key_id}'.")
            return priv.sign(data)

    def get_trusted_public_key(
        self,
        key_id: str | None,
        expected_agent_id: str,
    ) -> tuple[Ed25519PublicKey, KeyMetadata]:
        with self._lock:
            resolved_id = key_id or self._active_by_agent.get(expected_agent_id)
            if not resolved_id:
                raise KeyManagementError(
                    f"No trusted public key registered for agent '{expected_agent_id}'."
                )
            meta = self._metadata.get(resolved_id)
            pub = self._public_keys.get(resolved_id)
            if meta is None or pub is None:
                raise KeyManagementError(f"Unknown key_id '{resolved_id}'.")
            if meta.agent_id != expected_agent_id:
                raise KeyManagementError(
                    f"Key identity mismatch: key '{resolved_id}' belongs to '{meta.agent_id}', "
                    f"expected '{expected_agent_id}'."
                )
            if meta.status == KeyStatus.REVOKED:
                raise KeyManagementError(
                    f"Key '{resolved_id}' has been revoked ({meta.revocation_reason or 'revoked'})."
                )
            if self._is_expired(meta):
                raise KeyManagementError(f"Key '{resolved_id}' has expired.")
            return pub, meta


class KMSClientProtocol(Protocol):
    """Protocol representing an external KMS/HSM client adapter."""

    def generate_ed25519_key(self, agent_id: str, *, key_id: str | None = None) -> KeyMetadata: ...
    def rotate_ed25519_key(self, agent_id: str, *, revoke_previous: bool = False) -> KeyMetadata: ...
    def revoke_ed25519_key(self, key_id: str, *, reason: str = "revoked") -> KeyMetadata: ...
    def get_active_key_id(self, agent_id: str) -> str: ...
    def get_key_metadata(self, key_id: str) -> KeyMetadata | None: ...
    def list_key_metadata(self, agent_id: str | None = None) -> list[KeyMetadata]: ...
    def sign_with_key(self, key_id: str, agent_id: str, data: bytes) -> bytes: ...
    def get_public_key_raw(self, key_id: str) -> bytes: ...


class ExternalKMSKeyProvider(KeyProvider):
    """
    Production integration boundary for an external KMS / HSM provider
    (e.g., AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault).

    When instantiated without a concrete ``KMSClientProtocol`` adapter, calls fail
    explicitly with ``NotImplementedError`` rather than falling back to insecure
    storage.
    """

    def __init__(self, client: KMSClientProtocol | None = None) -> None:
        self._client = client

    def _require_client(self) -> KMSClientProtocol:
        if self._client is None:
            raise NotImplementedError(
                "ExternalKMSKeyProvider requires a configured KMS/HSM client adapter "
                "(e.g., AWS KMS, GCP Cloud KMS, or HashiCorp Vault)."
            )
        return self._client

    def generate_key(
        self,
        agent_id: str,
        *,
        key_id: str | None = None,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        return self._require_client().generate_ed25519_key(agent_id, key_id=key_id)

    def rotate_key(
        self,
        agent_id: str,
        *,
        revoke_previous: bool = False,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        return self._require_client().rotate_ed25519_key(agent_id, revoke_previous=revoke_previous)

    def revoke_key(self, key_id: str, *, reason: str = "revoked") -> KeyMetadata:
        return self._require_client().revoke_ed25519_key(key_id, reason=reason)

    def get_active_key_id(self, agent_id: str) -> str:
        return self._require_client().get_active_key_id(agent_id)

    def get_metadata(self, key_id: str) -> KeyMetadata | None:
        return self._require_client().get_key_metadata(key_id)

    def list_keys(self, agent_id: str | None = None) -> list[KeyMetadata]:
        return self._require_client().list_key_metadata(agent_id)

    def sign_bytes(self, key_id: str, agent_id: str, data: bytes) -> bytes:
        return self._require_client().sign_with_key(key_id, agent_id, data)

    def get_trusted_public_key(
        self,
        key_id: str | None,
        expected_agent_id: str,
    ) -> tuple[Ed25519PublicKey, KeyMetadata]:
        client = self._require_client()
        resolved_id = key_id or client.get_active_key_id(expected_agent_id)
        meta = client.get_key_metadata(resolved_id)
        if meta is None:
            raise KeyManagementError(f"Unknown KMS key_id '{resolved_id}'.")
        if meta.agent_id != expected_agent_id:
            raise KeyManagementError(
                f"KMS key '{resolved_id}' belongs to '{meta.agent_id}', expected '{expected_agent_id}'."
            )
        if meta.status == KeyStatus.REVOKED:
            raise KeyManagementError(f"KMS key '{resolved_id}' is revoked.")
        if meta.expires_at is not None:
            exp = datetime.fromisoformat(meta.expires_at.replace("Z", "+00:00"))
            if datetime.now(timezone.utc) >= exp.astimezone(timezone.utc):
                raise KeyManagementError(f"KMS key '{resolved_id}' has expired.")
        raw_pub = client.get_public_key_raw(resolved_id)
        return Ed25519PublicKey.from_public_bytes(raw_pub), meta


# ---------------------------------------------------------------------------
# Pluggable Replay Protection (Issue 5)
# ---------------------------------------------------------------------------


class ReplayStoreError(RuntimeError):
    """Raised when replay state cannot be safely checked or recorded."""


class ReplayStore(ABC):
    """
    Abstract atomic replay-tracking store.

    Implementations MUST guarantee atomic check-and-insert semantics across
    concurrent callers and raise ``ReplayStoreError`` on backend failure so
    verifiers fail closed.
    """

    @abstractmethod
    def check_and_record(
        self,
        sender_id: str,
        nonce: str,
        signature_hex: str,
        expires_at_epoch: float,
    ) -> bool:
        """Atomically check and record nonce/signature.

        Returns ``True`` if unseen (and now recorded), or ``False`` if either
        the ``(sender_id, nonce)`` or ``(sender_id, signature_hex)`` was
        already processed and has not expired.
        """


class InMemoryReplayStore(ReplayStore):
    """Thread-safe atomic in-memory replay store with TTL pruning and capacity bound."""

    def __init__(self, *, max_entries: int = 100_000) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        self._lock = threading.RLock()
        self._max_entries = max_entries
        self._seen_nonces: dict[tuple[str, str], float] = {}
        self._seen_signatures: dict[tuple[str, str], float] = {}

    def _prune_expired(self, now: float) -> None:
        expired_nonces = [k for k, exp in self._seen_nonces.items() if exp <= now]
        for k in expired_nonces:
            del self._seen_nonces[k]
        expired_sigs = [k for k, exp in self._seen_signatures.items() if exp <= now]
        for k in expired_sigs:
            del self._seen_signatures[k]

    def check_and_record(
        self,
        sender_id: str,
        nonce: str,
        signature_hex: str,
        expires_at_epoch: float,
    ) -> bool:
        now = time.time()
        nonce_key = (sender_id, nonce)
        sig_key = (sender_id, signature_hex)
        with self._lock:
            self._prune_expired(now)
            if nonce_key in self._seen_nonces or sig_key in self._seen_signatures:
                return False
            if len(self._seen_nonces) >= self._max_entries or len(self._seen_signatures) >= self._max_entries:
                raise ReplayStoreError(
                    "InMemoryReplayStore capacity reached with active unexpired entries (fail-closed)."
                )
            self._seen_nonces[nonce_key] = expires_at_epoch
            self._seen_signatures[sig_key] = expires_at_epoch
            return True


class SQLiteReplayStore(ReplayStore):
    """
    Local persistent atomic replay store backed by SQLite ``BEGIN IMMEDIATE``.

    Suitable for single-host multi-thread or multi-process local persistence;
    multi-node deployments should implement ``ReplayStore`` over a shared atomic
    distributed store (e.g., Redis ``SET key 1 NX EX ttl``).
    """

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        try:
            with sqlite3.connect(self._db_path, timeout=10.0) as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS replay_entries ("
                    "kind TEXT NOT NULL, "
                    "sender_id TEXT NOT NULL, "
                    "token TEXT NOT NULL, "
                    "expires_at REAL NOT NULL, "
                    "PRIMARY KEY (kind, sender_id, token)"
                    ")"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_replay_expires ON replay_entries(expires_at)"
                )
        except sqlite3.Error as exc:
            raise ReplayStoreError(f"Failed to initialize SQLiteReplayStore: {exc}") from exc

    def check_and_record(
        self,
        sender_id: str,
        nonce: str,
        signature_hex: str,
        expires_at_epoch: float,
    ) -> bool:
        now = time.time()
        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(self._db_path, timeout=10.0, isolation_level=None)
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM replay_entries WHERE expires_at <= ?", (now,))
                existing = conn.execute(
                    "SELECT 1 FROM replay_entries WHERE "
                    "(kind='nonce' AND sender_id=? AND token=?) OR "
                    "(kind='sig' AND sender_id=? AND token=?) LIMIT 1",
                    (sender_id, nonce, sender_id, signature_hex),
                ).fetchone()
                if existing is not None:
                    conn.execute("ROLLBACK")
                    return False
                conn.execute(
                    "INSERT INTO replay_entries(kind, sender_id, token, expires_at) VALUES (?, ?, ?, ?)",
                    ("nonce", sender_id, nonce, expires_at_epoch),
                )
                conn.execute(
                    "INSERT INTO replay_entries(kind, sender_id, token, expires_at) VALUES (?, ?, ?, ?)",
                    ("sig", sender_id, signature_hex, expires_at_epoch),
                )
                conn.execute("COMMIT")
                return True
            except sqlite3.Error as exc:
                if conn is not None:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise ReplayStoreError(f"SQLiteReplayStore error: {exc}") from exc
            finally:
                if conn is not None:
                    conn.close()


class DistributedReplayStoreBoundary(ReplayStore):
    """
    Documented production integration boundary for a shared atomic distributed
    replay store (e.g., Redis ``SET replay:<sender>:<nonce> 1 NX PX <ttl_ms>``).
    """

    def check_and_record(
        self,
        sender_id: str,
        nonce: str,
        signature_hex: str,
        expires_at_epoch: float,
    ) -> bool:
        raise ReplayStoreError(
            "DistributedReplayStoreBoundary is a production integration interface; "
            "connect an atomic Redis/distributed backend before enabling."
        )


# ---------------------------------------------------------------------------
# Deterministic canonicalization & strict JSON helpers
# ---------------------------------------------------------------------------


def canonicalize_value(value: Any) -> Any:
    """Recursively convert *value* into a deterministic JSON-compatible structure."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values (NaN/Inf) are not allowed in signed payloads.")
        return 0.0 if value == 0.0 else value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Non-finite Decimal values are not allowed in signed payloads.")
        return format(value, "f")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Naive datetime values are not allowed in signed payloads.")
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k in sorted(value.keys(), key=lambda key: str(key)):
            if not isinstance(k, str):
                raise TypeError("Dictionary keys must be strings for canonical serialization.")
            result[k] = canonicalize_value(value[k])
        return result
    if isinstance(value, (list, tuple)):
        return [canonicalize_value(item) for item in value]
    raise TypeError(f"Unsupported type in signed payload: {type(value).__name__}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key '{key}' is not permitted in signed messages.")
        obj[key] = val
    return obj


# ---------------------------------------------------------------------------
# Canonical handoff payload schemas
# ---------------------------------------------------------------------------


def _validate_non_empty_str(value: Any, field_name: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field '{field_name}' must be a non-empty string.")
    if len(value) > max_len:
        raise ValueError(f"Field '{field_name}' exceeds maximum length ({max_len}).")
    return value


def _validate_optional_str(value: Any, field_name: str, *, max_len: int = 256) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Field '{field_name}' must be a string or None.")
    if len(value) > max_len:
        raise ValueError(f"Field '{field_name}' exceeds maximum length ({max_len}).")
    return value


def _canonical_payment_dict(payment: Any) -> dict[str, Any]:
    """Build and strictly validate the canonical payment dictionary."""
    if hasattr(payment, "model_dump") and callable(payment.model_dump):
        raw = payment.model_dump()
    elif isinstance(payment, dict):
        raw = payment
    else:
        raise ValueError("payment must be an ExtractedPayment or dictionary.")

    keys = set(raw.keys())
    missing = _PAYMENT_KEYS - keys
    extra = keys - _PAYMENT_KEYS
    if missing:
        raise ValueError(f"Missing required payment fields: {sorted(missing)}")
    if extra:
        raise ValueError(f"Unexpected payment fields: {sorted(extra)}")

    raw_amount = raw["amount"]
    if raw_amount is None:
        amount_str: str | None = None
    elif isinstance(raw_amount, Decimal):
        if not raw_amount.is_finite():
            raise ValueError("payment.amount must be finite.")
        amount_str = format(raw_amount, "f")
    elif isinstance(raw_amount, str):
        try:
            parsed_amount = Decimal(raw_amount)
        except InvalidOperation as exc:
            raise ValueError("payment.amount string is not a valid Decimal.") from exc
        if not parsed_amount.is_finite():
            raise ValueError("payment.amount must be finite.")
        amount_str = format(parsed_amount, "f")
    else:
        raise ValueError("payment.amount must be a Decimal, decimal string, or None.")

    txn_id = _validate_optional_str(raw["txn_id"], "payment.txn_id", max_len=64)
    if txn_id is not None and not _TXN_ID_RE.fullmatch(txn_id):
        raise ValueError("payment.txn_id has invalid characters or length.")

    time_val = _validate_optional_str(raw["time"], "payment.time", max_len=64)
    sender = _validate_optional_str(raw["sender"], "payment.sender", max_len=80)
    payment_app = _validate_optional_str(raw["payment_app"], "payment.payment_app", max_len=40)

    raw_conf = raw["confidence"]
    if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
        raise ValueError("payment.confidence must be a float between 0.0 and 1.0.")
    conf = float(raw_conf)
    if not math.isfinite(conf) or not (0.0 <= conf <= 1.0):
        raise ValueError("payment.confidence must be finite and within [0.0, 1.0].")
    if conf == 0.0:
        conf = 0.0

    return {
        "amount": amount_str,
        "txn_id": txn_id,
        "time": time_val,
        "sender": sender,
        "payment_app": payment_app,
        "confidence": conf,
    }


def _canonical_match_dict(match_result: Any) -> dict[str, Any]:
    """Build and strictly validate the canonical MatchResult dictionary."""
    if hasattr(match_result, "model_dump") and callable(match_result.model_dump):
        raw = match_result.model_dump()
    elif isinstance(match_result, dict):
        raw = match_result
    else:
        raise ValueError("match_result must be a MatchResult or dictionary.")

    keys = set(raw.keys())
    missing = _MATCH_KEYS - keys
    extra = keys - _MATCH_KEYS
    if missing:
        raise ValueError(f"Missing required match_result fields: {sorted(missing)}")
    if extra:
        raise ValueError(f"Unexpected match_result fields: {sorted(extra)}")

    id_found = raw["id_found"]
    is_duplicate = raw["is_duplicate"]
    amount_match = raw["amount_match"]
    time_diff_seconds = raw["time_diff_seconds"]

    if not isinstance(id_found, bool):
        raise ValueError("match_result.id_found must be a bool.")
    if not isinstance(is_duplicate, bool):
        raise ValueError("match_result.is_duplicate must be a bool.")
    if amount_match is not None and not isinstance(amount_match, bool):
        raise ValueError("match_result.amount_match must be a bool or None.")
    if time_diff_seconds is not None:
        if isinstance(time_diff_seconds, bool) or not isinstance(time_diff_seconds, int) or time_diff_seconds < 0:
            raise ValueError("match_result.time_diff_seconds must be a non-negative int or None.")

    return {
        "id_found": id_found,
        "is_duplicate": is_duplicate,
        "amount_match": amount_match,
        "time_diff_seconds": time_diff_seconds,
    }


def build_reader_handoff_payload(
    shop_id: str,
    payment: Any,
    reader_ok: bool,
    reader_error: str | None = None,
) -> dict[str, Any]:
    """Construct the canonical ``reader_to_guardian`` handoff payload."""
    payload = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "handoff_type": HANDOFF_READER_TO_GUARDIAN,
        "shop_id": shop_id,
        "reader_ok": reader_ok,
        "reader_error": reader_error,
        "payment": _canonical_payment_dict(payment),
    }
    return validate_handoff_payload(HANDOFF_READER_TO_GUARDIAN, payload)


def build_guardian_handoff_payload(
    shop_id: str,
    payment: Any,
    reader_ok: bool,
    reader_error: str | None = None,
    inspection_verdict: str = "clean",
) -> dict[str, Any]:
    """Construct the canonical ``guardian_to_matcher`` handoff payload."""
    payload = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "handoff_type": HANDOFF_GUARDIAN_TO_MATCHER,
        "shop_id": shop_id,
        "reader_ok": reader_ok,
        "reader_error": reader_error,
        "inspection_verdict": inspection_verdict,
        "payment": _canonical_payment_dict(payment),
    }
    return validate_handoff_payload(HANDOFF_GUARDIAN_TO_MATCHER, payload)


def build_matcher_handoff_payload(
    shop_id: str,
    payment: Any,
    reader_ok: bool,
    match_result: Any,
    sender_match: bool | None = None,
) -> dict[str, Any]:
    """Construct the canonical ``matcher_to_verdict`` handoff payload."""
    payload = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "handoff_type": HANDOFF_MATCHER_TO_VERDICT,
        "shop_id": shop_id,
        "reader_ok": reader_ok,
        "payment": _canonical_payment_dict(payment),
        "match_result": _canonical_match_dict(match_result),
        "sender_match": sender_match,
    }
    return validate_handoff_payload(HANDOFF_MATCHER_TO_VERDICT, payload)


_HANDOFF_SCHEMAS: dict[str, frozenset[str]] = {
    HANDOFF_READER_TO_GUARDIAN: frozenset({
        "schema_version",
        "handoff_type",
        "shop_id",
        "reader_ok",
        "reader_error",
        "payment",
    }),
    HANDOFF_GUARDIAN_TO_MATCHER: frozenset({
        "schema_version",
        "handoff_type",
        "shop_id",
        "reader_ok",
        "reader_error",
        "inspection_verdict",
        "payment",
    }),
    HANDOFF_MATCHER_TO_VERDICT: frozenset({
        "schema_version",
        "handoff_type",
        "shop_id",
        "reader_ok",
        "payment",
        "match_result",
        "sender_match",
    }),
}


def validate_handoff_payload(handoff_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate a typed inter-agent handoff payload and return canonical copy."""
    if handoff_type not in _HANDOFF_SCHEMAS:
        raise ValueError(f"Unknown handoff_type: '{handoff_type}'.")
    if not isinstance(payload, dict):
        raise ValueError("Handoff payload must be a dictionary.")

    expected_keys = _HANDOFF_SCHEMAS[handoff_type]
    actual_keys = set(payload.keys())
    missing = expected_keys - actual_keys
    extra = actual_keys - expected_keys
    if missing:
        raise ValueError(f"Missing required handoff fields for '{handoff_type}': {sorted(missing)}")
    if extra:
        raise ValueError(f"Unexpected extra fields in '{handoff_type}' handoff: {sorted(extra)}")

    if payload["schema_version"] != HANDOFF_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported handoff schema_version: {payload['schema_version']!r}."
        )
    if payload["handoff_type"] != handoff_type:
        raise ValueError(
            f"Handoff type mismatch: expected '{handoff_type}', got {payload['handoff_type']!r}."
        )

    shop_id = _validate_non_empty_str(payload["shop_id"], "shop_id", max_len=64)
    if not isinstance(payload["reader_ok"], bool):
        raise ValueError("Field 'reader_ok' must be a bool.")

    canonical_payment = _canonical_payment_dict(payload["payment"])

    validated: dict[str, Any] = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "handoff_type": handoff_type,
        "shop_id": shop_id,
        "reader_ok": payload["reader_ok"],
        "payment": canonical_payment,
    }

    if handoff_type in (HANDOFF_READER_TO_GUARDIAN, HANDOFF_GUARDIAN_TO_MATCHER):
        validated["reader_error"] = _validate_optional_str(
            payload["reader_error"], "reader_error", max_len=240
        )

    if handoff_type == HANDOFF_GUARDIAN_TO_MATCHER:
        verdict = _validate_non_empty_str(
            payload["inspection_verdict"], "inspection_verdict", max_len=32
        )
        if verdict != "clean":
            raise ValueError("Guardian handoff requires inspection_verdict == 'clean'.")
        validated["inspection_verdict"] = verdict

    if handoff_type == HANDOFF_MATCHER_TO_VERDICT:
        validated["match_result"] = _canonical_match_dict(payload["match_result"])
        sender_match = payload["sender_match"]
        if sender_match is not None and not isinstance(sender_match, bool):
            raise ValueError("Field 'sender_match' must be a bool or None.")
        validated["sender_match"] = sender_match

    return canonicalize_value(validated)


def extract_payment_from_payload(verified_payload: dict[str, Any]) -> Any:
    """Reconstruct a fresh ``ExtractedPayment`` strictly from a verified payload."""
    from app.schemas import ExtractedPayment

    raw = verified_payload["payment"]
    amount = Decimal(raw["amount"]) if raw["amount"] is not None else None
    return ExtractedPayment(
        amount=amount,
        txn_id=raw["txn_id"],
        time=raw["time"],
        sender=raw["sender"],
        payment_app=raw["payment_app"],
        confidence=float(raw["confidence"]),
    )


def extract_match_result_from_payload(verified_payload: dict[str, Any]) -> Any:
    """Reconstruct a fresh ``MatchResult`` strictly from a verified payload."""
    from app.schemas import MatchResult

    raw = verified_payload["match_result"]
    return MatchResult(
        id_found=raw["id_found"],
        is_duplicate=raw["is_duplicate"],
        amount_match=raw["amount_match"],
        time_diff_seconds=raw["time_diff_seconds"],
    )


# ---------------------------------------------------------------------------
# Message envelope
# ---------------------------------------------------------------------------


@dataclass
class SignedMessage:
    """A signed agent message envelope."""

    sender_id: str
    payload: dict[str, Any]
    timestamp: str
    signature_hex: str
    algorithm: str = ALGORITHM
    nonce: str | None = None
    recipient_id: str | None = None
    context: dict[str, Any] | None = None
    schema_version: str | None = None
    key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dictionary."""
        data: dict[str, Any] = {
            "sender_id": self.sender_id,
            "payload": copy.deepcopy(self.payload),
            "timestamp": self.timestamp,
            "signature_hex": self.signature_hex,
            "algorithm": self.algorithm,
        }
        if self.nonce is not None:
            data["nonce"] = self.nonce
        if self.recipient_id is not None:
            data["recipient_id"] = self.recipient_id
        if self.context is not None:
            data["context"] = copy.deepcopy(self.context)
        if self.schema_version is not None:
            data["schema_version"] = self.schema_version
        if self.key_id is not None:
            data["key_id"] = self.key_id
        return data

    def to_json(self) -> str:
        """Serialise deterministically to a JSON string."""
        return json.dumps(
            canonicalize_value(self.to_dict()),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "SignedMessage":
        """Deserialise from a plain dictionary with strict field validation."""
        if not isinstance(data, dict):
            raise ValueError("SignedMessage data must be a dictionary.")
        unexpected = set(data.keys()) - _ALLOWED_ENVELOPE_KEYS
        if unexpected:
            raise ValueError(f"Unexpected SignedMessage fields: {sorted(unexpected)}")
        for required_key in ("sender_id", "payload", "timestamp", "signature_hex"):
            if required_key not in data:
                raise ValueError(f"Missing required SignedMessage field: '{required_key}'.")

        sender_id = data["sender_id"]
        payload = data["payload"]
        timestamp = data["timestamp"]
        signature_hex = data["signature_hex"]
        algorithm = data.get("algorithm") if "algorithm" in data else ""
        nonce = data.get("nonce")
        recipient_id = data.get("recipient_id")
        context = data.get("context")
        schema_version = data.get("schema_version")
        key_id = data.get("key_id")

        if not isinstance(sender_id, str) or not sender_id.strip():
            raise ValueError("sender_id must be a non-empty string.")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a dictionary.")
        if not isinstance(timestamp, str) or not timestamp.strip():
            raise ValueError("timestamp must be a non-empty string.")
        if not isinstance(signature_hex, str):
            raise ValueError("signature_hex must be a string.")
        if not isinstance(algorithm, str):
            raise ValueError("algorithm must be a string.")
        if nonce is not None and (not isinstance(nonce, str) or not nonce.strip()):
            raise ValueError("nonce must be a non-empty string when provided.")
        if recipient_id is not None and (not isinstance(recipient_id, str) or not recipient_id.strip()):
            raise ValueError("recipient_id must be a non-empty string when provided.")
        if context is not None:
            if not isinstance(context, dict) or any(not isinstance(k, str) for k in context):
                raise ValueError("context must be a dictionary with string keys when provided.")
        if schema_version is not None and (not isinstance(schema_version, str) or not schema_version.strip()):
            raise ValueError("schema_version must be a non-empty string when provided.")
        if key_id is not None and (not isinstance(key_id, str) or not key_id.strip()):
            raise ValueError("key_id must be a non-empty string when provided.")

        return SignedMessage(
            sender_id=sender_id,
            payload=copy.deepcopy(payload),
            timestamp=timestamp,
            signature_hex=signature_hex,
            algorithm=algorithm,
            nonce=nonce,
            recipient_id=recipient_id,
            context=copy.deepcopy(context) if context is not None else None,
            schema_version=schema_version,
            key_id=key_id,
        )

    @staticmethod
    def from_json(raw_json: str) -> "SignedMessage":
        """Deserialise from JSON while rejecting duplicate keys and NaN/Inf."""
        if not isinstance(raw_json, str) or not raw_json.strip():
            raise ValueError("SignedMessage JSON must be a non-empty string.")
        parsed = json.loads(
            raw_json,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Invalid JSON constant: {c}")),
        )
        return SignedMessage.from_dict(parsed)


# ---------------------------------------------------------------------------
# Canonical payload serialisation
# ---------------------------------------------------------------------------


def _canonical_bytes(
    sender_id: str,
    payload: dict[str, Any],
    timestamp: str,
    nonce: str | None = None,
    *,
    recipient_id: str | None = None,
    context: dict[str, Any] | None = None,
    schema_version: str | None = None,
    key_id: str | None = None,
) -> bytes:
    """Produce the deterministic canonical byte string that is signed/verified."""
    envelope: dict[str, Any] = {
        "sender_id": sender_id,
        "payload": canonicalize_value(payload),
        "timestamp": timestamp,
        "algorithm": ALGORITHM,
    }
    if nonce is not None:
        envelope["nonce"] = nonce
    if recipient_id is not None:
        envelope["recipient_id"] = recipient_id
    if context is not None:
        envelope["context"] = canonicalize_value(context)
    if schema_version is not None:
        envelope["schema_version"] = schema_version
    if key_id is not None:
        envelope["key_id"] = key_id
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Signer
# ---------------------------------------------------------------------------


class MessageSigner:
    """Signs agent messages via either a ``KeyProvider`` or a direct Ed25519 key."""

    def __init__(
        self,
        agent_id: str,
        private_key: Ed25519PrivateKey | None = None,
        *,
        include_nonce: bool = False,
        key_provider: KeyProvider | None = None,
        key_id: str | None = None,
    ) -> None:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string.")
        if key_provider is None and private_key is None:
            raise ValueError("Either private_key or key_provider must be supplied.")
        self.agent_id = agent_id
        self._private_key = private_key
        self._include_nonce = include_nonce
        self._key_provider = key_provider
        self._key_id = key_id

    def sign(
        self,
        payload: dict[str, Any],
        *,
        include_nonce: bool | None = None,
        recipient_id: str | None = None,
        context: dict[str, Any] | None = None,
        schema_version: str | None = None,
    ) -> SignedMessage:
        """Sign *payload* (and optional recipient/context/key_id binding)."""
        if not isinstance(payload, dict):
            raise TypeError("Signed message payload must be a dictionary.")
        if recipient_id is not None and (not isinstance(recipient_id, str) or not recipient_id.strip()):
            raise ValueError("recipient_id must be a non-empty string when provided.")
        if context is not None:
            if not isinstance(context, dict) or any(not isinstance(k, str) for k in context):
                raise TypeError("context must be a dictionary with string keys when provided.")
        if schema_version is not None and (not isinstance(schema_version, str) or not schema_version.strip()):
            raise ValueError("schema_version must be a non-empty string when provided.")

        canonical_payload = canonicalize_value(payload)
        canonical_context = canonicalize_value(context) if context is not None else None
        use_nonce = self._include_nonce if include_nonce is None else include_nonce
        nonce = secrets.token_hex(16) if use_nonce else None
        timestamp = datetime.now(timezone.utc).isoformat()

        active_key_id: str | None = self._key_id
        if self._key_provider is not None and active_key_id is None:
            active_key_id = self._key_provider.get_active_key_id(self.agent_id)

        data = _canonical_bytes(
            self.agent_id,
            canonical_payload,
            timestamp,
            nonce=nonce,
            recipient_id=recipient_id,
            context=canonical_context,
            schema_version=schema_version,
            key_id=active_key_id,
        )
        if self._key_provider is not None:
            assert active_key_id is not None
            raw_sig = self._key_provider.sign_bytes(active_key_id, self.agent_id, data)
        else:
            assert self._private_key is not None
            raw_sig = self._private_key.sign(data)

        return SignedMessage(
            sender_id=self.agent_id,
            payload=canonical_payload,
            timestamp=timestamp,
            signature_hex=raw_sig.hex(),
            nonce=nonce,
            recipient_id=recipient_id,
            context=canonical_context,
            schema_version=schema_version,
            key_id=active_key_id,
        )


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerificationResult:
    """Result of a signature verification."""

    valid: bool
    sender_id: str
    reason: str
    recipient_id: str | None = None
    verified_payload: dict[str, Any] | None = None
    verified_context: dict[str, Any] | None = None
    key_id: str | None = None


class MessageVerifier:
    """
    Verifies ``SignedMessage`` objects against trusted public keys (via
    ``KeyProvider`` and/or explicit key pinning) and enforces freshness,
    schema, and atomic ``ReplayStore`` checks.
    """

    def __init__(
        self,
        *,
        enforce_replay: bool = False,
        max_age_seconds: int | None = None,
        key_provider: KeyProvider | None = None,
        replay_store: ReplayStore | None = None,
        require_key_id: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, Ed25519PublicKey] = {}
        self._key_provider = key_provider
        self._require_key_id = require_key_id
        self._enforce_replay = enforce_replay
        self._max_age_seconds = max_age_seconds
        self._replay_store: ReplayStore | None = (
            replay_store
            if replay_store is not None
            else (InMemoryReplayStore() if enforce_replay else None)
        )

    def register_public_key(self, agent_id: str, public_key: Ed25519PublicKey) -> None:
        """Pin an explicit trusted public key for *agent_id*."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string.")
        with self._lock:
            self._keys[agent_id] = public_key

    def _resolve_trusted_key(
        self,
        sender_id: str,
        key_id: str | None,
    ) -> tuple[Ed25519PublicKey | None, str]:
        """Resolve a trusted key bound to *sender_id*, rejecting revoked/mismatched keys."""
        if self._require_key_id and (not isinstance(key_id, str) or not key_id.strip()):
            return None, "Verification requires a non-empty key_id."

        with self._lock:
            pinned = self._keys.get(sender_id)

        if self._key_provider is not None:
            if key_id is not None:
                try:
                    pub, _meta = self._key_provider.get_trusted_public_key(key_id, sender_id)
                except (KeyError, KeyManagementError) as exc:
                    return None, str(exc)
                if pinned is not None:
                    return pinned, ""
                return pub, ""
            if pinned is not None:
                return pinned, ""
            try:
                pub, _meta = self._key_provider.get_trusted_public_key(None, sender_id)
                return pub, ""
            except (KeyError, KeyManagementError) as exc:
                return None, f"No public key registered for agent '{sender_id}': {exc}"

        if pinned is None:
            return None, f"No public key registered for agent '{sender_id}'."
        return pinned, ""

    def verify(
        self,
        message: SignedMessage,
        *,
        enforce_replay: bool | None = None,
        max_age_seconds: int | None = None,
        expected_sender: str | None = None,
        expected_recipient: str | None = None,
        expected_context: dict[str, Any] | None = None,
        expected_schema_version: str | None = None,
        required_payload_fields: Iterable[str] | None = None,
        allowed_payload_fields: Iterable[str] | None = None,
        handoff_type: str | None = None,
        schema_validator: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> VerificationResult:
        """
        Verify the signature, key trust, binding, freshness, schema, and replay
        protection on *message*. Never raises; returns ``VerificationResult``.
        """
        if not isinstance(message, SignedMessage):
            return VerificationResult(
                valid=False,
                sender_id="",
                reason="Invalid message object; expected SignedMessage.",
            )

        sender_id = message.sender_id if isinstance(message.sender_id, str) else ""
        if not sender_id.strip():
            return VerificationResult(
                valid=False,
                sender_id="",
                reason="Missing or empty sender_id.",
            )

        if expected_sender is not None and sender_id != expected_sender:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                reason=f"Sender mismatch: expected '{expected_sender}', got '{sender_id}'.",
            )

        if message.recipient_id is not None and (
            not isinstance(message.recipient_id, str) or not message.recipient_id.strip()
        ):
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                reason="Invalid recipient_id in signed message.",
            )

        if handoff_type is not None and (
            not isinstance(message.recipient_id, str) or not message.recipient_id.strip()
        ):
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                reason="Typed handoff requires a non-empty recipient_id.",
            )

        required_schema_version = (
            expected_schema_version
            if expected_schema_version is not None
            else (HANDOFF_SCHEMA_VERSION if handoff_type is not None else None)
        )
        if required_schema_version is not None and message.schema_version != required_schema_version:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason=(
                    f"Schema version mismatch: expected '{required_schema_version}', "
                    f"got {message.schema_version!r}."
                ),
            )

        if handoff_type is not None and (
            not isinstance(message.nonce, str) or not message.nonce.strip()
        ):
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason="Typed handoff requires a non-empty nonce.",
            )

        if expected_recipient is not None and message.recipient_id != expected_recipient:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason=(
                    f"Recipient mismatch: expected '{expected_recipient}', "
                    f"got {message.recipient_id!r}."
                ),
            )

        if not isinstance(message.payload, dict):
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason="Message payload must be a dictionary.",
            )

        if message.context is not None:
            if not isinstance(message.context, dict) or any(
                not isinstance(k, str) for k in message.context
            ):
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason="Message context must be a dictionary with string keys.",
                )

        if not isinstance(message.timestamp, str) or not message.timestamp.strip():
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason="Message timestamp is missing or invalid.",
            )

        if message.algorithm != ALGORITHM:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason=(
                    f"Algorithm mismatch: expected '{ALGORITHM}', "
                    f"got '{message.algorithm}'."
                ),
            )

        public_key, key_err = self._resolve_trusted_key(sender_id, message.key_id)
        if public_key is None:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                key_id=message.key_id,
                reason=key_err,
            )

        if not isinstance(message.signature_hex, str) or any(ch.isspace() for ch in message.signature_hex):
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason="Signature is not valid hex.",
            )
        try:
            sig_bytes = bytes.fromhex(message.signature_hex)
        except ValueError:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason="Signature is not valid hex.",
            )
        if len(message.signature_hex) != _ED25519_SIGNATURE_HEX_LEN or len(sig_bytes) != 64:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason="Signature verification failed — invalid Ed25519 signature length.",
            )

        try:
            canonical = _canonical_bytes(
                message.sender_id,
                message.payload,
                message.timestamp,
                nonce=message.nonce,
                recipient_id=message.recipient_id,
                context=message.context,
                schema_version=message.schema_version,
                key_id=message.key_id,
            )
        except (TypeError, ValueError) as exc:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason=f"Payload serialization error: {exc}",
            )

        try:
            public_key.verify(sig_bytes, canonical)
        except InvalidSignature:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                key_id=message.key_id,
                reason="Signature verification failed — message may be tampered.",
            )
        except Exception as exc:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                key_id=message.key_id,
                reason=f"Verification error: {exc}",
            )

        try:
            verified_envelope = json.loads(
                canonical.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except (ValueError, UnicodeDecodeError) as exc:
            return VerificationResult(
                valid=False,
                sender_id=sender_id,
                recipient_id=message.recipient_id,
                reason=f"Canonical payload decode error: {exc}",
            )

        verified_payload: dict[str, Any] = verified_envelope["payload"]
        verified_context: dict[str, Any] | None = verified_envelope.get("context")

        if expected_context is not None:
            try:
                canonical_expected_ctx = canonicalize_value(expected_context)
            except (TypeError, ValueError) as exc:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=f"Invalid expected_context: {exc}",
                )
            if verified_context != canonical_expected_ctx:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=(
                        f"Context mismatch: expected {canonical_expected_ctx!r}, "
                        f"got {verified_context!r}."
                    ),
                )

        active_max_age = self._max_age_seconds if max_age_seconds is None else max_age_seconds
        if active_max_age is not None or handoff_type is not None:
            try:
                parsed_ts = datetime.fromisoformat(message.timestamp.replace("Z", "+00:00"))
            except ValueError:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason="Invalid ISO-8601 timestamp for freshness check.",
                )
            if parsed_ts.tzinfo is None:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason="Timestamp must include timezone offset for freshness check.",
                )
            if active_max_age is not None:
                age = (datetime.now(timezone.utc) - parsed_ts.astimezone(timezone.utc)).total_seconds()
                if age > active_max_age or age < -_MAX_FUTURE_SKEW_SECONDS:
                    return VerificationResult(
                        valid=False,
                        sender_id=sender_id,
                        recipient_id=message.recipient_id,
                        reason="Message timestamp is outside the allowed freshness window.",
                    )

        if required_payload_fields is not None:
            missing_fields = sorted(set(required_payload_fields) - set(verified_payload.keys()))
            if missing_fields:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=f"Missing required signed payload fields: {missing_fields}",
                )

        if allowed_payload_fields is not None:
            extra_fields = sorted(set(verified_payload.keys()) - set(allowed_payload_fields))
            if extra_fields:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=f"Unexpected payload fields: {extra_fields}",
                )

        if handoff_type is not None:
            if verified_context is None or verified_context.get("stage") != handoff_type:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=(
                        f"Handoff context stage mismatch: expected '{handoff_type}', "
                        f"got {verified_context.get('stage') if isinstance(verified_context, dict) else None!r}."
                    ),
                )
            try:
                verified_payload = validate_handoff_payload(handoff_type, verified_payload)
            except ValueError as exc:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=f"Handoff payload schema validation failed: {exc}",
                )
            if "shop_id" in verified_context:
                if verified_context["shop_id"] != verified_payload["shop_id"]:
                    return VerificationResult(
                        valid=False,
                        sender_id=sender_id,
                        recipient_id=message.recipient_id,
                        reason="Context shop_id does not match signed payload shop_id.",
                    )

        if schema_validator is not None:
            try:
                verified_payload = schema_validator(copy.deepcopy(verified_payload))
            except Exception as exc:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason=f"Payload schema validation error: {exc}",
                )

        active_replay = self._enforce_replay if enforce_replay is None else enforce_replay
        if active_replay:
            if not isinstance(message.nonce, str) or not message.nonce.strip():
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    reason="Replay protection requires a non-empty nonce.",
                )
            with self._lock:
                if self._replay_store is None:
                    self._replay_store = InMemoryReplayStore()
                store = self._replay_store
            ttl = active_max_age if active_max_age is not None else 3600
            expires_at_epoch = time.time() + ttl + _MAX_FUTURE_SKEW_SECONDS
            try:
                unseen = store.check_and_record(
                    sender_id,
                    message.nonce,
                    message.signature_hex,
                    expires_at_epoch,
                )
            except Exception as exc:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    key_id=message.key_id,
                    reason=f"Replay protection store failure (fail-closed): {exc}",
                )
            if not unseen:
                return VerificationResult(
                    valid=False,
                    sender_id=sender_id,
                    recipient_id=message.recipient_id,
                    key_id=message.key_id,
                    reason="Replay detected: message nonce or signature was already processed.",
                )

        return VerificationResult(
            valid=True,
            sender_id=sender_id,
            recipient_id=message.recipient_id,
            key_id=message.key_id,
            reason=f"Signature verified for agent '{sender_id}'.",
            verified_payload=copy.deepcopy(verified_payload),
            verified_context=copy.deepcopy(verified_context) if verified_context is not None else None,
        )

    def is_registered(self, agent_id: str) -> bool:
        """Return True if a trusted public key is registered for *agent_id*."""
        with self._lock:
            if agent_id in self._keys:
                return True
        if self._key_provider is not None:
            return self._key_provider.has_active_key(agent_id)
        return False


# ---------------------------------------------------------------------------
# Convenience: pre-wired signing infrastructure
# ---------------------------------------------------------------------------


class AgentSigningRegistry:
    """
    Manages key lifecycle and provides signers/verifiers via a pluggable
    ``KeyProvider`` and ``ReplayStore``.
    """

    def __init__(
        self,
        *,
        enforce_replay: bool = False,
        max_age_seconds: int | None = None,
        key_provider: KeyProvider | None = None,
        replay_store: ReplayStore | None = None,
        require_key_id: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self.key_provider: KeyProvider = key_provider or InMemoryKeyProvider()
        self.replay_store: ReplayStore | None = replay_store
        self.verifier = MessageVerifier(
            enforce_replay=enforce_replay,
            max_age_seconds=max_age_seconds,
            key_provider=self.key_provider,
            replay_store=replay_store,
            require_key_id=require_key_id,
        )

    def generate_key_for(
        self,
        agent_id: str,
        *,
        key_id: str | None = None,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        """Generate and register an active key pair for *agent_id*."""
        return self.key_provider.generate_key(agent_id, key_id=key_id, expires_at=expires_at)

    def rotate_key_for(
        self,
        agent_id: str,
        *,
        revoke_previous: bool = False,
        expires_at: datetime | None = None,
    ) -> KeyMetadata:
        """Rotate the active key for *agent_id*."""
        return self.key_provider.rotate_key(
            agent_id,
            revoke_previous=revoke_previous,
            expires_at=expires_at,
        )

    def revoke_key(self, key_id: str, *, reason: str = "revoked") -> KeyMetadata:
        """Revoke *key_id* immediately."""
        return self.key_provider.revoke_key(key_id, reason=reason)

    def get_signer(self, agent_id: str, *, include_nonce: bool = False) -> MessageSigner:
        """Return a ``MessageSigner`` bound to *agent_id*'s active managed key."""
        active_key_id = self.key_provider.get_active_key_id(agent_id)
        return MessageSigner(
            agent_id,
            key_provider=self.key_provider,
            key_id=active_key_id,
            include_nonce=include_nonce,
        )

    def generate_all_keys(self, agent_ids: list[str]) -> None:
        """Generate key pairs for all *agent_ids* in one call."""
        for agent_id in agent_ids:
            self.generate_key_for(agent_id)

    def has_key(self, agent_id: str) -> bool:
        """Return True if an active signing key exists for *agent_id*."""
        return self.key_provider.has_active_key(agent_id)

    @property
    def registered_agents(self) -> list[str]:
        """Return agent IDs that currently hold an active key."""
        seen: list[str] = []
        for meta in self.key_provider.list_keys():
            if meta.status == KeyStatus.ACTIVE and meta.agent_id not in seen:
                seen.append(meta.agent_id)
        return seen
