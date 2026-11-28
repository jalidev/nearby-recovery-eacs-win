"""Tests for Apple Continuity Nearby Recovery (0x25) BLE advertisement parsing."""

from __future__ import annotations

import json

from nearby_eacs.ble_adv import (
    APPLE_COMPANY_ID,
    PARSER_TEST_VECTORS,
    build_manufacturer_bytes,
    parse_recovery_fields,
    run_parser_selftest,
)
from nearby_eacs.transports.base import ScanResult, format_scan_record_ndjson


def test_nearby_probe_exact_8_vectors() -> None:
    assert run_parser_selftest() == 8
    for idx, (raw, expected) in enumerate(PARSER_TEST_VECTORS):
        res = parse_recovery_fields(raw)
        assert (res is not None) == expected, f"vector {idx} mismatch"


def test_build_manufacturer_bytes_and_multi_tlv() -> None:
    # Two TLVs inside Apple manufacturer data: 0x10 (len 2) then 0x0F (len 3, action 0x25)
    payload = bytes([0x10, 0x02, 0xAA, 0xBB, 0x0F, 0x03, 0x40, 0x25, 0x00])
    raw = build_manufacturer_bytes(APPLE_COMPANY_ID, payload)
    assert raw[:2] == b"\x4c\x00"
    parsed = parse_recovery_fields(raw)
    assert parsed == {
        "nearbyActionType": 37,
        "nearbyActionFlags": 0x40,
        "nearbyActionLength": 3,
    }


def test_ndjson_scan_formatting() -> None:
    fields = parse_recovery_fields(PARSER_TEST_VECTORS[0][0])
    record = ScanResult(
        address="AA:BB:CC:DD:EE:FF",
        address_type="random",
        local_name="",
        rssi=-42,
        apple_manufacturer=True,
        manufacturer_length=7,
        service_uuids=[],
        recovery_fields=fields,
    )
    line = format_scan_record_ndjson(record, nerd_only=True)
    decoded = json.loads(line)
    assert decoded["observation"] == "osrecovery_candidate_identity_unconfirmed"
    assert decoded["identifier"] == "AA:BB:CC:DD:EE:FF"
    assert decoded["nearbyActionType"] == 37
    assert decoded["appleManufacturer"] is True
