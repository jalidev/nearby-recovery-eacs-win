"""Tests for transient SRP-6a Pair-Setup (M1..M4) and CUPairingStream."""

from __future__ import annotations

import hashlib
import os

import pytest
from srptools import SRPContext, SRPServerSession, constants

from nearby_eacs.pair_setup import (
    CUPairingStream,
    PairSetupError,
    TransientPairSetupClient,
    validate_six_digit_pin,
)
from nearby_eacs.tlv8 import PairingError, PairingState, TlvType, decode_tlv, encode_tlv


class MockPairSetupServer:
    """RFC 5054 3072-bit SHA-512 Pair-Setup server matching Apple HAP/CoreUtils."""

    def __init__(self, pin: str) -> None:
        self.ctx = SRPContext(
            "Pair-Setup",
            pin,
            prime=constants.PRIME_3072,
            generator=constants.PRIME_3072_GEN,
            hash_func=hashlib.sha512,
            bits_salt=128,
        )
        _, self.verifier, self.salt = self.ctx.get_user_data_triplet(binary=True)
        self.session: SRPServerSession | None = None
        self.shared_secret: bytes | None = None

    def handle_m1(self, m1_bytes: bytes) -> bytes:
        tlv = decode_tlv(m1_bytes)
        assert tlv[TlvType.STATE] == bytes([PairingState.M1])
        self.session = SRPServerSession(
            self.ctx,
            password_verifier=self.verifier,
            private=os.urandom(32),
        )
        return encode_tlv(
            {
                TlvType.STATE: bytes([PairingState.M2]),
                TlvType.SALT: self.salt,
                TlvType.PUBLIC_KEY: self.session.public_bin,
            }
        )

    def handle_m3(self, m3_bytes: bytes) -> bytes:
        assert self.session is not None
        tlv = decode_tlv(m3_bytes)
        assert tlv[TlvType.STATE] == bytes([PairingState.M3])
        client_pub = tlv[TlvType.PUBLIC_KEY]
        client_proof = tlv[TlvType.PROOF]
        self.session.process(client_pub, self.salt)
        if not self.session.verify_proof(client_proof):
            return encode_tlv(
                {
                    TlvType.STATE: bytes([PairingState.M4]),
                    TlvType.ERROR: bytes([PairingError.AUTHENTICATION]),
                }
            )
        self.shared_secret = self.session.key_bin
        return encode_tlv(
            {
                TlvType.STATE: bytes([PairingState.M4]),
                TlvType.PROOF: self.session.key_proof_hash_bin,
            }
        )


def test_pin_validation() -> None:
    assert validate_six_digit_pin("123456") == "123456"
    for bad in ("12345", "1234567", "12345a", "", "١٢٣٤٥٦"):
        with pytest.raises(ValueError):
            validate_six_digit_pin(bad)


def test_transient_pair_setup_m1_to_m4_success() -> None:
    server = MockPairSetupServer("654321")
    client = TransientPairSetupClient()

    m1 = client.build_m1()
    m2 = server.handle_m1(m1)
    challenge = client.parse_m2(m2)
    m3 = client.build_m3(challenge, "654321")
    m4 = server.handle_m3(m3)
    client_secret = client.process_m4(m4)

    assert len(client_secret) == 64
    assert client_secret == server.shared_secret


def test_transient_pair_setup_wrong_pin_rejected() -> None:
    server = MockPairSetupServer("654321")
    client = TransientPairSetupClient()

    m1 = client.build_m1()
    m2 = server.handle_m1(m1)
    challenge = client.parse_m2(m2)
    m3 = client.build_m3(challenge, "000000")
    m4 = server.handle_m3(m3)

    with pytest.raises(PairSetupError, match="AUTHENTICATION"):
        client.process_m4(m4)


def test_cu_pairing_stream_nonce_and_tamper_detection() -> None:
    secret = os.urandom(64)
    c_stream = CUPairingStream.from_shared_secret(secret, "main", is_client=True)
    s_stream = CUPairingStream.from_shared_secret(secret, "main", is_client=False)

    # Test >256 messages to exercise carry across byte[0] -> byte[1] of 12-byte LE nonce
    for idx in range(260):
        aad = bytes([5, 0, 0, idx & 0xFF])
        msg = f"packet-{idx}".encode()
        ct = c_stream.encrypt(msg, aad=aad)
        assert s_stream.decrypt(ct, aad=aad) == msg

        reply = f"ack-{idx}".encode()
        s_ct = s_stream.encrypt(reply, aad=aad)
        assert c_stream.decrypt(s_ct, aad=aad) == reply

    assert c_stream._encrypt_nonce[:2] == bytearray([260 & 0xFF, 260 >> 8])

    # AAD tamper rejected
    ct_bad_aad = c_stream.encrypt(b"hello", aad=b"\x05\x00\x00\x15")
    with pytest.raises(PairSetupError, match="authentication tag"):
        s_stream.decrypt(ct_bad_aad, aad=b"\x05\x00\x00\x99")

    # Ciphertext tamper rejected (use fresh pair since failed decrypt incremented s_stream nonce)
    c2 = CUPairingStream.from_shared_secret(secret, "main", is_client=True)
    s2 = CUPairingStream.from_shared_secret(secret, "main", is_client=False)
    ct = bytearray(c2.encrypt(b"sensitive", aad=b"\x05\x00\x00\x19"))
    ct[0] ^= 0xFF
    with pytest.raises(PairSetupError, match="authentication tag"):
        s2.decrypt(bytes(ct), aad=b"\x05\x00\x00\x19")
