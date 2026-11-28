"""Tests for Apple HAP / CoreUtils TLV8 encoding and decoding."""

from __future__ import annotations

import pytest

from nearby_eacs.tlv8 import PairingFlags, PairingMethod, PairingState, TlvType, decode_tlv, encode_tlv, format_tlv


def test_tlv8_roundtrip_and_zero_length() -> None:
    raw = encode_tlv(
        {
            TlvType.METHOD: bytes([PairingMethod.PAIR_SETUP]),
            TlvType.STATE: bytes([PairingState.M1]),
            TlvType.FLAGS: bytes([PairingFlags.TRANSIENT]),
            TlvType.SALT: b"",
        }
    )
    decoded = decode_tlv(raw)
    assert decoded[TlvType.METHOD] == b"\x00"
    assert decoded[TlvType.STATE] == b"\x01"
    assert decoded[TlvType.FLAGS] == b"\x10"
    assert decoded[TlvType.SALT] == b""
    assert "METHOD=PAIR_SETUP" in format_tlv(decoded)
    assert "STATE=M1" in format_tlv(decoded)


def test_tlv8_fragmentation_over_255_bytes() -> None:
    # 3072-bit SRP public key is 384 bytes -> requires 2 TLV8 chunks (255 + 129)
    srp_pub = bytes((i % 256) for i in range(384))
    wire = encode_tlv(
        {
            TlvType.STATE: bytes([PairingState.M3]),
            TlvType.PUBLIC_KEY: srp_pub,
            TlvType.PROOF: b"\xAA" * 64,
        }
    )
    assert wire[3] == TlvType.PUBLIC_KEY
    assert wire[4] == 255
    assert wire[4 + 255 + 1] == TlvType.PUBLIC_KEY
    assert wire[4 + 255 + 2] == 129
    decoded = decode_tlv(wire)
    assert decoded[TlvType.PUBLIC_KEY] == srp_pub
    assert decoded[TlvType.PROOF] == b"\xAA" * 64


def test_tlv8_truncated_rejected() -> None:
    with pytest.raises(ValueError):
        decode_tlv(b"\x01")
    with pytest.raises(ValueError):
        decode_tlv(b"\x03\x10\x01\x02")
