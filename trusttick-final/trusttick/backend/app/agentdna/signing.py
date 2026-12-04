"""
Compatibility shim: re-exports agentdna.signing for app.agentdna.signing.
"""

from agentdna.signing import *
from agentdna.signing import (  # noqa: F401
    ALGORITHM,
    HANDOFF_GUARDIAN_TO_MATCHER,
    HANDOFF_MATCHER_TO_VERDICT,
    HANDOFF_READER_TO_GUARDIAN,
    HANDOFF_SCHEMA_VERSION,
    AgentSigningRegistry,
    DistributedReplayStoreBoundary,
    ExternalKMSKeyProvider,
    InMemoryKeyProvider,
    InMemoryReplayStore,
    KMSClientProtocol,
    KeyManagementError,
    KeyMetadata,
    KeyProvider,
    KeyStatus,
    MessageSigner,
    MessageVerifier,
    ReplayStore,
    ReplayStoreError,
    SQLiteReplayStore,
    SignedMessage,
    VerificationResult,
    _canonical_bytes,
    build_guardian_handoff_payload,
    build_matcher_handoff_payload,
    build_reader_handoff_payload,
    canonicalize_value,
    extract_match_result_from_payload,
    extract_payment_from_payload,
    generate_keypair,
    validate_handoff_payload,
)
