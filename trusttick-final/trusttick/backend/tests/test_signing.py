"""
Tests for GAP 2 — Cryptographic agent-message signing.

Covers:
- Key generation.
- Valid signature accepted.
- Tampered payload rejected.
- Invalid signature hex rejected.
- Unknown sender rejected.
- Algorithm mismatch rejected.
- Convenience registry generates and manages key pairs.
- Prototype limitations are documented.
"""

from __future__ import annotations

import json

import pytest

from agentdna.signing import (
    AgentSigningRegistry,
    MessageSigner,
    MessageVerifier,
    SignedMessage,
    VerificationResult,
    generate_keypair,
)


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------


class TestKeyGeneration:
    def test_generates_distinct_key_pairs(self) -> None:
        priv1, pub1 = generate_keypair()
        priv2, pub2 = generate_keypair()
        # Public keys must differ (probability of collision is negligible).
        pub1_bytes = pub1.public_bytes_raw()
        pub2_bytes = pub2.public_bytes_raw()
        assert pub1_bytes != pub2_bytes

    def test_private_key_produces_public_key(self) -> None:
        priv, pub = generate_keypair()
        # Confirm public_key() returns a public key object.
        derived = priv.public_key()
        assert derived.public_bytes_raw() == pub.public_bytes_raw()


# ---------------------------------------------------------------------------
# Valid signatures
# ---------------------------------------------------------------------------


class TestValidSignatures:
    @pytest.fixture()
    def setup(self):
        priv, pub = generate_keypair()
        signer = MessageSigner("reader_agent", priv)
        verifier = MessageVerifier()
        verifier.register_public_key("reader_agent", pub)
        return signer, verifier

    def test_signed_message_verifies_successfully(self, setup) -> None:
        signer, verifier = setup
        payload = {"txn_id": "TT-0001", "amount": "1500.00"}
        msg = signer.sign(payload)
        result = verifier.verify(msg)
        assert result.valid is True
        assert result.sender_id == "reader_agent"
        assert "verified" in result.reason.lower()

    def test_signed_message_contains_sender_id(self, setup) -> None:
        signer, verifier = setup
        msg = signer.sign({"data": "test"})
        assert msg.sender_id == "reader_agent"

    def test_signed_message_contains_timestamp(self, setup) -> None:
        signer, verifier = setup
        msg = signer.sign({"data": "test"})
        assert msg.timestamp != ""

    def test_signed_message_contains_algorithm(self, setup) -> None:
        signer, verifier = setup
        msg = signer.sign({"data": "test"})
        assert msg.algorithm == "Ed25519"

    def test_signed_message_round_trips_through_dict(self, setup) -> None:
        signer, verifier = setup
        payload = {"amount": "500.00", "shop": "shop_demo"}
        msg = signer.sign(payload)
        reconstructed = SignedMessage.from_dict(msg.to_dict())
        result = verifier.verify(reconstructed)
        assert result.valid is True


# ---------------------------------------------------------------------------
# Tampered payloads
# ---------------------------------------------------------------------------


class TestTamperedPayload:
    @pytest.fixture()
    def signed_msg(self):
        priv, pub = generate_keypair()
        signer = MessageSigner("matcher_agent", priv)
        verifier = MessageVerifier()
        verifier.register_public_key("matcher_agent", pub)
        msg = signer.sign({"amount": "1500.00", "txn_id": "TT-002"})
        return msg, verifier

    def test_modified_payload_fails_verification(self, signed_msg) -> None:
        msg, verifier = signed_msg
        # Tamper with the payload after signing.
        tampered = SignedMessage(
            sender_id=msg.sender_id,
            payload={"amount": "9999.00", "txn_id": msg.payload["txn_id"]},
            timestamp=msg.timestamp,
            signature_hex=msg.signature_hex,
            algorithm=msg.algorithm,
        )
        result = verifier.verify(tampered)
        assert result.valid is False
        assert "tampered" in result.reason.lower() or "failed" in result.reason.lower()

    def test_modified_sender_id_fails_verification(self, signed_msg) -> None:
        msg, verifier = signed_msg
        # Register attacker's key under a different name but try to spoof sender.
        tampered = SignedMessage(
            sender_id="guardian_agent",  # attacker pretends to be guardian
            payload=msg.payload,
            timestamp=msg.timestamp,
            signature_hex=msg.signature_hex,
            algorithm=msg.algorithm,
        )
        result = verifier.verify(tampered)
        assert result.valid is False

    def test_modified_timestamp_fails_verification(self, signed_msg) -> None:
        msg, verifier = signed_msg
        tampered = SignedMessage(
            sender_id=msg.sender_id,
            payload=msg.payload,
            timestamp="2000-01-01T00:00:00+00:00",  # changed timestamp
            signature_hex=msg.signature_hex,
            algorithm=msg.algorithm,
        )
        result = verifier.verify(tampered)
        assert result.valid is False


# ---------------------------------------------------------------------------
# Invalid signatures
# ---------------------------------------------------------------------------


class TestInvalidSignatures:
    @pytest.fixture()
    def verifier_with_key(self):
        _, pub = generate_keypair()
        verifier = MessageVerifier()
        verifier.register_public_key("verdict_agent", pub)
        return verifier

    def test_garbage_signature_hex_rejected(self, verifier_with_key) -> None:
        msg = SignedMessage(
            sender_id="verdict_agent",
            payload={"result": "REAL"},
            timestamp="2026-11-01T10:00:00+00:00",
            signature_hex="deadbeef" * 8,  # random bytes, not a valid sig
        )
        result = verifier_with_key.verify(msg)
        assert result.valid is False

    def test_invalid_hex_string_rejected(self, verifier_with_key) -> None:
        msg = SignedMessage(
            sender_id="verdict_agent",
            payload={"result": "REAL"},
            timestamp="2026-11-01T10:00:00+00:00",
            signature_hex="ZZZZ-NOT-HEX",
        )
        result = verifier_with_key.verify(msg)
        assert result.valid is False
        assert "hex" in result.reason.lower()

    def test_empty_signature_rejected(self, verifier_with_key) -> None:
        msg = SignedMessage(
            sender_id="verdict_agent",
            payload={"result": "REAL"},
            timestamp="2026-11-01T10:00:00+00:00",
            signature_hex="",
        )
        result = verifier_with_key.verify(msg)
        assert result.valid is False

    def test_wrong_key_fails_verification(self) -> None:
        """Signing with key A and verifying with key B must fail."""
        priv_a, _ = generate_keypair()
        _, pub_b = generate_keypair()

        signer = MessageSigner("reader_agent", priv_a)
        verifier = MessageVerifier()
        verifier.register_public_key("reader_agent", pub_b)  # wrong public key

        msg = signer.sign({"data": "test"})
        result = verifier.verify(msg)
        assert result.valid is False


# ---------------------------------------------------------------------------
# Unknown sender
# ---------------------------------------------------------------------------


class TestUnknownSender:
    def test_unregistered_sender_rejected(self) -> None:
        priv, pub = generate_keypair()
        signer = MessageSigner("rogue_agent", priv)
        verifier = MessageVerifier()
        # Note: public key for "rogue_agent" is NOT registered.

        msg = signer.sign({"evil": "payload"})
        result = verifier.verify(msg)
        assert result.valid is False
        assert "No public key" in result.reason or "not" in result.reason.lower()

    def test_is_registered_returns_false_for_unknown(self) -> None:
        verifier = MessageVerifier()
        assert verifier.is_registered("unknown_agent") is False

    def test_is_registered_returns_true_after_registration(self) -> None:
        _, pub = generate_keypair()
        verifier = MessageVerifier()
        verifier.register_public_key("known_agent", pub)
        assert verifier.is_registered("known_agent") is True


# ---------------------------------------------------------------------------
# Algorithm mismatch
# ---------------------------------------------------------------------------


class TestAlgorithmMismatch:
    def test_wrong_algorithm_rejected(self) -> None:
        priv, pub = generate_keypair()
        signer = MessageSigner("reader_agent", priv)
        verifier = MessageVerifier()
        verifier.register_public_key("reader_agent", pub)

        msg = signer.sign({"data": "value"})
        tampered = SignedMessage(
            sender_id=msg.sender_id,
            payload=msg.payload,
            timestamp=msg.timestamp,
            signature_hex=msg.signature_hex,
            algorithm="RS256",  # attacker claims different algorithm
        )
        result = verifier.verify(tampered)
        assert result.valid is False
        assert "mismatch" in result.reason.lower() or "algorithm" in result.reason.lower()


# ---------------------------------------------------------------------------
# Convenience registry
# ---------------------------------------------------------------------------


class TestAgentSigningRegistry:
    def test_registry_generates_key_for_agent(self) -> None:
        registry = AgentSigningRegistry()
        registry.generate_key_for("reader_agent")
        assert registry.verifier.is_registered("reader_agent")

    def test_registry_sign_and_verify(self) -> None:
        registry = AgentSigningRegistry()
        registry.generate_key_for("matcher_agent")
        signer = registry.get_signer("matcher_agent")
        msg = signer.sign({"txn_id": "TT-999", "amount": "750.00"})
        result = registry.verifier.verify(msg)
        assert result.valid is True

    def test_generate_all_keys(self) -> None:
        registry = AgentSigningRegistry()
        agents = ["reader_agent", "matcher_agent", "verdict_agent", "guardian_agent"]
        registry.generate_all_keys(agents)
        for agent_id in agents:
            assert registry.verifier.is_registered(agent_id)

    def test_registry_registered_agents_property(self) -> None:
        registry = AgentSigningRegistry()
        registry.generate_all_keys(["reader_agent", "guardian_agent"])
        agents = registry.registered_agents
        assert "reader_agent" in agents
        assert "guardian_agent" in agents

    def test_missing_key_raises_keyerror(self) -> None:
        registry = AgentSigningRegistry()
        with pytest.raises(KeyError):
            registry.get_signer("unregistered_agent")


# ---------------------------------------------------------------------------
# Prototype limitations are explicitly documented
# ---------------------------------------------------------------------------


class TestPrototypeLimitations:
    """
    These tests document known limitations of the prototype implementation.
    They are informational; they verify that the code works as designed
    while acknowledging what must be changed for production use.
    """

    def test_keys_are_ephemeral(self) -> None:
        """Keys are in memory only — lost on process exit (prototype limitation)."""
        registry = AgentSigningRegistry()
        registry.generate_key_for("reader_agent")
        # Verify the key works in this session.
        signer = registry.get_signer("reader_agent")
        msg = signer.sign({"note": "prototype_key"})
        result = registry.verifier.verify(msg)
        assert result.valid is True
        # Production note: private keys must be stored in a KMS or HSM.

    def test_no_replay_protection(self) -> None:
        """Prototype: same signed message can be re-verified (no nonce/sequence)."""
        priv, pub = generate_keypair()
        signer = MessageSigner("reader_agent", priv)
        verifier = MessageVerifier()
        verifier.register_public_key("reader_agent", pub)
        msg = signer.sign({"txn_id": "TT-001"})
        # Both verifications succeed — no replay protection in prototype.
        r1 = verifier.verify(msg)
        r2 = verifier.verify(msg)
        assert r1.valid is True
        assert r2.valid is True
        # Production note: add monotonic nonces or timestamp windows.


# ---------------------------------------------------------------------------
# Hardening: opt-in replay protection, timestamp freshness, malformed inputs,
# and governor integration
# ---------------------------------------------------------------------------


class TestSigningHardeningAndIntegration:
    def test_replay_protection_blocks_reused_nonce(self) -> None:
        priv, pub = generate_keypair()
        signer = MessageSigner("reader_agent", priv, include_nonce=True)
        verifier = MessageVerifier(enforce_replay=True, max_age_seconds=300)
        verifier.register_public_key("reader_agent", pub)

        msg = signer.sign({"txn_id": "TT-001"})
        assert msg.nonce is not None
        assert verifier.verify(msg).valid is True
        replayed = verifier.verify(msg)
        assert replayed.valid is False
        assert "replay" in replayed.reason.lower()

    def test_replay_protection_requires_nonce(self) -> None:
        priv, pub = generate_keypair()
        signer = MessageSigner("reader_agent", priv, include_nonce=False)
        verifier = MessageVerifier(enforce_replay=True)
        verifier.register_public_key("reader_agent", pub)

        msg = signer.sign({"txn_id": "TT-001"})
        res = verifier.verify(msg)
        assert res.valid is False
        assert "nonce" in res.reason.lower()

    def test_timestamp_freshness_rejects_stale_and_naive_timestamps(self) -> None:
        from agentdna.signing import _canonical_bytes

        priv, pub = generate_keypair()
        verifier = MessageVerifier(max_age_seconds=60)
        verifier.register_public_key("matcher_agent", pub)

        stale_ts = "2020-01-01T00:00:00+00:00"
        stale_sig = priv.sign(_canonical_bytes("matcher_agent", {"a": 1}, stale_ts)).hex()
        stale_msg = SignedMessage("matcher_agent", {"a": 1}, stale_ts, stale_sig)
        res_stale = verifier.verify(stale_msg)
        assert res_stale.valid is False
        assert "freshness" in res_stale.reason.lower()

        naive_ts = "2026-12-01T00:00:00"
        naive_sig = priv.sign(_canonical_bytes("matcher_agent", {"a": 1}, naive_ts)).hex()
        naive_msg = SignedMessage("matcher_agent", {"a": 1}, naive_ts, naive_sig)
        assert verifier.verify(naive_msg).valid is False

    def test_from_dict_and_verify_handle_malformed_inputs(self) -> None:
        with pytest.raises(ValueError):
            SignedMessage.from_dict({"sender_id": "reader_agent"})
        with pytest.raises(ValueError):
            SignedMessage.from_dict("not a dict")  # type: ignore[arg-type]

        verifier = MessageVerifier()
        _, pub = generate_keypair()
        verifier.register_public_key("reader_agent", pub)

        assert verifier.verify(None).valid is False  # type: ignore[arg-type]
        bad_sig_ws = SignedMessage("reader_agent", {"k": "v"}, "2026-12-01T00:00:00+00:00", "ab cd" * 32)
        assert verifier.verify(bad_sig_ws).valid is False

    def test_governor_signing_handoff_and_tamper_rejection(self) -> None:
        from app.agentdna.audit import AuditAction, AuditOutcome
        from app.agentdna.integration import AgentDNAGovernor

        gov = AgentDNAGovernor()
        msg = gov.sign_agent_message("reader_agent", {"txn_id": "TT000001"})
        assert gov.verify_agent_message(msg).valid is True
        # Replay is rejected and logged
        assert gov.verify_agent_message(msg).valid is False

        handoff = gov.sign_and_verify_handoff("matcher_agent", "verdict_agent", {"id_found": True})
        assert handoff.valid is True

        # Replace public key to simulate tampering/spoofing -> rejected and audited
        _, rogue_pub = generate_keypair()
        gov.signing_registry.verifier.register_public_key("reader_agent", rogue_pub)
        failed = gov.sign_and_verify_handoff("reader_agent", "guardian_agent", {"txn_id": "TT000001"})
        assert failed.valid is False
        denied_sec = [
            e for e in gov.audit_log.events
            if e.action == AuditAction.SECURITY_EVENT and e.outcome == AuditOutcome.DENIED
        ]
        assert len(denied_sec) >= 2


# ---------------------------------------------------------------------------
# End-to-end canonical handoffs, recipient/context binding, and payload integrity
# ---------------------------------------------------------------------------


class TestCanonicalSignedHandoffs:
    """Issue 1 regression tests: complete payload signing, binding, and isolation."""

    def _sample_payment(self):
        from decimal import Decimal
        from app.schemas import ExtractedPayment

        return ExtractedPayment(
            amount=Decimal("1500.00"),
            txn_id="TT-2026-0001",
            time="2026-11-01T10:30:00Z",
            sender="Ali Hassan",
            payment_app="EasyPaisa",
            confidence=0.98,
        )

    def _sample_match(self):
        from app.schemas import MatchResult

        return MatchResult(
            id_found=True,
            is_duplicate=False,
            amount_match=True,
            time_diff_seconds=12,
        )

    def test_legitimate_reader_guardian_matcher_handoffs_verify(self) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import (
            HANDOFF_GUARDIAN_TO_MATCHER,
            HANDOFF_MATCHER_TO_VERDICT,
            HANDOFF_READER_TO_GUARDIAN,
            build_guardian_handoff_payload,
            build_matcher_handoff_payload,
            build_reader_handoff_payload,
            extract_match_result_from_payload,
            extract_payment_from_payload,
        )

        gov = AgentDNAGovernor()
        payment = self._sample_payment()
        match_res = self._sample_match()

        # 1. Reader -> Guardian
        r_payload = build_reader_handoff_payload("shop_demo", payment, True, None)
        r_msg = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            r_payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        r_ver = gov.verify_handoff(
            r_msg,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert r_ver.valid is True
        assert r_ver.verified_payload is not None
        verified_payment = extract_payment_from_payload(r_ver.verified_payload)
        assert verified_payment == payment
        assert verified_payment is not payment

        # 2. Guardian -> Matcher
        g_payload = build_guardian_handoff_payload("shop_demo", verified_payment, True, None, "clean")
        g_msg = gov.sign_handoff(
            "guardian_agent",
            "matcher_agent",
            g_payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_GUARDIAN_TO_MATCHER,
        )
        g_ver = gov.verify_handoff(
            g_msg,
            expected_sender="guardian_agent",
            expected_recipient="matcher_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_GUARDIAN_TO_MATCHER,
        )
        assert g_ver.valid is True
        assert g_ver.verified_payload is not None

        # 3. Matcher -> Verdict
        m_payload = build_matcher_handoff_payload("shop_demo", verified_payment, True, match_res, True)
        m_msg = gov.sign_handoff(
            "matcher_agent",
            "verdict_agent",
            m_payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_MATCHER_TO_VERDICT,
        )
        m_ver = gov.verify_handoff(
            m_msg,
            expected_sender="matcher_agent",
            expected_recipient="verdict_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_MATCHER_TO_VERDICT,
        )
        assert m_ver.valid is True
        assert m_ver.verified_payload is not None
        assert extract_payment_from_payload(m_ver.verified_payload) == payment
        assert extract_match_result_from_payload(m_ver.verified_payload) == match_res
        assert m_ver.verified_payload["sender_match"] is True

    @pytest.mark.parametrize("tamper_field,tamper_value", [
        ("amount", "9999.00"),
        ("txn_id", "TT-TAMPERED"),
        ("time", "2026-12-01T00:00:00Z"),
        ("sender", "Mallory"),
        ("payment_app", "JazzCash"),
        ("confidence", 0.11),
    ])
    def test_tampering_any_payment_field_after_signing_is_rejected(
        self, tamper_field: str, tamper_value
    ) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import (
            HANDOFF_READER_TO_GUARDIAN,
            build_reader_handoff_payload,
        )

        gov = AgentDNAGovernor()
        payload = build_reader_handoff_payload("shop_demo", self._sample_payment(), True, None)
        signed = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        signed.payload["payment"][tamper_field] = tamper_value
        res = gov.verify_handoff(
            signed,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert res.valid is False
        assert res.verified_payload is None

    def test_tampering_shop_id_reader_ok_and_match_fields_rejected(self) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import (
            HANDOFF_MATCHER_TO_VERDICT,
            HANDOFF_READER_TO_GUARDIAN,
            build_matcher_handoff_payload,
            build_reader_handoff_payload,
        )

        gov = AgentDNAGovernor()
        payment = self._sample_payment()

        # Tamper shop_id on reader handoff
        s1 = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            build_reader_handoff_payload("shop_demo", payment, False, "bad ocr"),
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        s1.payload["shop_id"] = "other_shop"
        assert gov.verify_handoff(
            s1,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        ).valid is False

        # Tamper reader_ok on fresh signed handoff
        s2 = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            build_reader_handoff_payload("shop_demo", payment, False, "bad ocr"),
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        s2.payload["reader_ok"] = True
        assert gov.verify_handoff(
            s2,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        ).valid is False

        # Tamper matcher match_result & sender_match
        for field_name, bad_val in [
            ("id_found", False),
            ("is_duplicate", True),
            ("amount_match", False),
            ("time_diff_seconds", 99999),
        ]:
            sm = gov.sign_handoff(
                "matcher_agent",
                "verdict_agent",
                build_matcher_handoff_payload("shop_demo", payment, True, self._sample_match(), True),
                context={"shop_id": "shop_demo"},
                handoff_type=HANDOFF_MATCHER_TO_VERDICT,
            )
            sm.payload["match_result"][field_name] = bad_val
            assert gov.verify_handoff(
                sm,
                expected_sender="matcher_agent",
                expected_recipient="verdict_agent",
                expected_context={"shop_id": "shop_demo"},
                handoff_type=HANDOFF_MATCHER_TO_VERDICT,
            ).valid is False

        sm_sender = gov.sign_handoff(
            "matcher_agent",
            "verdict_agent",
            build_matcher_handoff_payload("shop_demo", payment, True, self._sample_match(), True),
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_MATCHER_TO_VERDICT,
        )
        sm_sender.payload["sender_match"] = False
        assert gov.verify_handoff(
            sm_sender,
            expected_sender="matcher_agent",
            expected_recipient="verdict_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_MATCHER_TO_VERDICT,
        ).valid is False

    def test_wrong_recipient_context_sender_and_replay_rejected(self) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import (
            HANDOFF_READER_TO_GUARDIAN,
            build_reader_handoff_payload,
        )

        gov = AgentDNAGovernor()
        payload = build_reader_handoff_payload("shop_demo", self._sample_payment(), True, None)
        signed = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )

        # Wrong recipient
        assert gov.verify_handoff(
            signed,
            expected_sender="reader_agent",
            expected_recipient="verdict_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        ).valid is False

        # Wrong context
        assert gov.verify_handoff(
            signed,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_other"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        ).valid is False

        # Wrong sender
        assert gov.verify_handoff(
            signed,
            expected_sender="matcher_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        ).valid is False

        # Legitimate verification succeeds once
        ok = gov.verify_handoff(
            signed,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert ok.valid is True

        # Replay of the exact same handoff is rejected
        replay = gov.verify_handoff(
            signed,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert replay.valid is False
        assert "replay" in replay.reason.lower()

    def test_missing_extra_fields_and_non_canonical_serialization_rejected(self) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import (
            HANDOFF_READER_TO_GUARDIAN,
            build_reader_handoff_payload,
            canonicalize_value,
        )

        gov = AgentDNAGovernor()
        payment = self._sample_payment()
        payload = build_reader_handoff_payload("shop_demo", payment, True, None)

        # Missing field fails schema validation at sign_handoff
        bad_missing = dict(payload)
        bad_missing.pop("reader_ok")
        with pytest.raises(ValueError, match="Missing"):
            gov.sign_handoff("reader_agent", "guardian_agent", bad_missing, handoff_type=HANDOFF_READER_TO_GUARDIAN)

        # Extra unexpected field fails schema validation even if signed with generic signer
        bad_extra = dict(payload)
        bad_extra["force_real"] = True
        signer = gov.signing_registry.get_signer("reader_agent", include_nonce=True)
        forged_extra = signer.sign(
            bad_extra,
            recipient_id="guardian_agent",
            context={"stage": HANDOFF_READER_TO_GUARDIAN, "shop_id": "shop_demo"},
            schema_version="2.0",
        )
        res = gov.verify_handoff(
            forged_extra,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert res.valid is False
        assert "Unexpected" in res.reason

        # Duplicate JSON keys and unexpected envelope fields rejected
        with pytest.raises(ValueError, match="Duplicate"):
            SignedMessage.from_json(
                '{"sender_id":"a","sender_id":"b","payload":{},"timestamp":"2026-11-01T00:00:00Z","signature_hex":"00"}'
            )
        with pytest.raises(ValueError, match="Unexpected"):
            SignedMessage.from_dict({
                "sender_id": "reader_agent",
                "payload": {},
                "timestamp": "2026-11-01T00:00:00Z",
                "signature_hex": "00" * 64,
                "algorithm": "Ed25519",
                "evil_extra": 1,
            })

        # Non-finite float rejected in canonicalization
        with pytest.raises(ValueError):
            canonicalize_value({"x": float("nan")})

    def test_deterministic_serialization_and_consumer_payload_isolation(self) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import _canonical_bytes

        b1 = _canonical_bytes("reader_agent", {"b": 2, "a": {"y": 1, "x": 0}}, "2026-11-01T00:00:00Z", recipient_id="guardian_agent", context={"k2": "v2", "k1": "v1"})
        b2 = _canonical_bytes("reader_agent", {"a": {"x": 0, "y": 1}, "b": 2}, "2026-11-01T00:00:00Z", recipient_id="guardian_agent", context={"k1": "v1", "k2": "v2"})
        assert b1 == b2

        gov = AgentDNAGovernor()
        raw_payload = {"amount": "1500.00", "txn_id": "TT-001"}
        signed = gov.sign_handoff("reader_agent", "guardian_agent", raw_payload)
        # Caller mutating raw_payload after signing cannot alter the signed message
        raw_payload["amount"] = "999999.00"
        assert signed.payload["amount"] == "1500.00"

        res = gov.verify_handoff(signed, expected_sender="reader_agent", expected_recipient="guardian_agent")
        assert res.valid is True
        assert res.verified_payload == {"amount": "1500.00", "txn_id": "TT-001"}

        # Mutating signed.payload after verification does not mutate res.verified_payload
        signed.payload["amount"] = "0.00"
        assert res.verified_payload["amount"] == "1500.00"

    def test_schema_mismatch_missing_signature_and_newline_txn_id_rejected(self) -> None:
        from app.agentdna.integration import AgentDNAGovernor
        from app.agentdna.signing import (
            HANDOFF_READER_TO_GUARDIAN,
            build_reader_handoff_payload,
        )

        gov = AgentDNAGovernor()
        payment = self._sample_payment()
        payload = build_reader_handoff_payload("shop_demo", payment, True, None)

        # Schema version mismatch on envelope rejected
        signed_bad_schema = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        signed_bad_schema.schema_version = "1.0"
        res_schema = gov.verify_handoff(
            signed_bad_schema,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert res_schema.valid is False
        assert "schema" in res_schema.reason.lower()

        # Missing signature rejected
        signed_no_sig = gov.sign_handoff(
            "reader_agent",
            "guardian_agent",
            payload,
            context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        signed_no_sig.signature_hex = ""
        res_nosig = gov.verify_handoff(
            signed_no_sig,
            expected_sender="reader_agent",
            expected_recipient="guardian_agent",
            expected_context={"shop_id": "shop_demo"},
            handoff_type=HANDOFF_READER_TO_GUARDIAN,
        )
        assert res_nosig.valid is False

        # Trailing newline in txn_id rejected by canonical payload validator
        bad_payload = build_reader_handoff_payload("shop_demo", payment, True, None)
        bad_payload["payment"]["txn_id"] = "TT000001\n"
        with pytest.raises(ValueError, match="txn_id"):
            gov.sign_handoff(
                "reader_agent",
                "guardian_agent",
                bad_payload,
                context={"shop_id": "shop_demo"},
                handoff_type=HANDOFF_READER_TO_GUARDIAN,
            )

