"""BLE advertisement parser for Apple Nearby Recovery (action 0x25).

Directly ported from ``dreampiggy/nearby-recovery-eacs/src/nearby_probe.m``.
"""

from __future__ import annotations

import struct
from typing import Iterable

APPLE_COMPANY_ID = 0x004C
NEARBY_ACTION_TLV_TYPE = 0x0F
OS_RECOVERY_ACTION = 0x25  # 37


def build_manufacturer_bytes(company_id: int, payload: bytes) -> bytes:
    """Prepend the 2-byte little-endian Bluetooth SIG company ID to payload."""
    return struct.pack("<H", company_id) + bytes(payload)


def parse_recovery_fields(data: bytes | bytearray | memoryview) -> dict[str, int] | None:
    """Parse Apple Continuity manufacturer data and return Nearby Recovery fields.

    Returns ``None`` if the data is not Apple manufacturer data (0x004C),
    contains malformed/truncated TLVs or trailing bytes, lacks Nearby Action
    TLV ``0x0F`` with action ``0x25`` (37), or sets flag bit ``0x80`` with
    TLV length ``< 5``.
    """
    raw = bytes(data)
    if len(raw) < 2 or raw[0] != 0x4C or raw[1] != 0x00:
        return None

    match: dict[str, int] | None = None
    pos = 2
    total = len(raw)
    while pos < total:
        if total - pos < 2:
            return None
        tlv_type = raw[pos]
        tlv_len = raw[pos + 1]
        pos += 2
        if tlv_len > total - pos:
            return None
        if (
            tlv_type == NEARBY_ACTION_TLV_TYPE
            and tlv_len >= 3
            and raw[pos + 1] == OS_RECOVERY_ACTION
        ):
            flags = raw[pos]
            if (flags & 0x80) and tlv_len < 5:
                return None
            match = {
                "nearbyActionType": OS_RECOVERY_ACTION,
                "nearbyActionFlags": flags,
                "nearbyActionLength": tlv_len,
            }
        pos += tlv_len
    return match


# Exact 8 boundary/filter vectors from nearby_probe.m (--test-parser).
# Cases 0 and 1 must match; cases 2 through 7 must return None.
PARSER_TEST_VECTORS: tuple[tuple[bytes, bool], ...] = (
    (bytes([0x4C, 0x00, 0x0F, 0x03, 0x40, 0x25, 0x00]), True),
    (bytes([0x4C, 0x00, 0x0F, 0x05, 0x80, 0x25, 0x01, 0x02, 0x03]), True),
    (bytes([0x4C, 0x00, 0x0F, 0x05, 0x40, 0x25, 0x00]), False),
    (bytes([0x4C, 0x00, 0x0F, 0x02, 0x40, 0x25]), False),
    (bytes([0x4C, 0x00, 0x0F, 0x03, 0x40, 0x27, 0x00]), False),
    (bytes([0x4C, 0x00, 0x0F, 0x03, 0x40, 0x25, 0x00, 0x01]), False),
    (bytes([0x4C, 0x00, 0x0F, 0x03, 0x80, 0x25, 0x00]), False),
    (bytes([0x4D, 0x00, 0x0F, 0x03, 0x40, 0x25, 0x00]), False),
)


def run_parser_selftest(vectors: Iterable[tuple[bytes, bool]] = PARSER_TEST_VECTORS) -> int:
    """Run the 8 parser boundary/filter test vectors; return case count."""
    count = 0
    for idx, (raw, expected_match) in enumerate(vectors):
        parsed = parse_recovery_fields(raw)
        if (parsed is not None) != expected_match:
            raise AssertionError(
                f"Parser case {idx} failed: expected match={expected_match}, got {parsed!r}"
            )
        count += 1
    return count
