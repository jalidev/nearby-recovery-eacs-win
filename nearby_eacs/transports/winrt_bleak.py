"""Passive BLE advertisement observer using cross-platform Bleak (WinRT on Windows)."""

from __future__ import annotations

import asyncio
import sys
from typing import Callable

from ..ble_adv import APPLE_COMPANY_ID, build_manufacturer_bytes, parse_recovery_fields
from .base import ScanResult, format_scan_record_ndjson


def _extract_address_type(device: object, advertisement_data: object) -> str:
    details = getattr(device, "details", None)
    if isinstance(details, dict):
        props = details.get("props")
        if isinstance(props, dict) and "AddressType" in props:
            return str(props["AddressType"])
    if sys.platform == "win32":
        # Windows WinRT advertisement metadata exposes BluetoothAddressType on raw args when available;
        # Apple Nearby Recovery peripherals use LE random addresses.
        return "random_or_winrt"
    return "unknown"


async def scan_bleak(
    *,
    seconds: int = 20,
    show_all: bool = False,
    nerd_only: bool = False,
    emit_line: Callable[[str], None] = print,
    log_fn: Callable[[str], None] | None = None,
) -> tuple[int, int]:
    """Passively observe BLE advertisements with Bleak without connecting or pairing.

    Returns ``(total_advertisements_received, unique_records_emitted)``.
    """
    try:
        from bleak import BleakScanner
    except ImportError as exc:
        raise RuntimeError(
            "bleak is not installed. Run: pip install bleak"
        ) from exc

    seen: set[str] = set()
    received = 0
    emitted = 0

    def _on_detect(device: object, adv: object) -> None:
        nonlocal received, emitted
        received += 1

        mfg_map = getattr(adv, "manufacturer_data", None) or {}
        apple_payload = mfg_map.get(APPLE_COMPANY_ID)
        if apple_payload is not None:
            raw_mfg = build_manufacturer_bytes(APPLE_COMPANY_ID, apple_payload)
            is_apple = True
        elif mfg_map:
            first_cid = next(iter(mfg_map))
            raw_mfg = build_manufacturer_bytes(first_cid, mfg_map[first_cid])
            is_apple = False
        else:
            raw_mfg = b""
            is_apple = False

        if not show_all and not is_apple:
            return

        fields = parse_recovery_fields(raw_mfg) if is_apple else None
        if nerd_only and fields is None:
            return

        address = str(getattr(device, "address", "") or "")
        if not address or address in seen:
            return
        seen.add(address)

        local_name = str(
            getattr(adv, "local_name", None)
            or getattr(device, "name", None)
            or ""
        )
        rssi = int(getattr(adv, "rssi", 0) or 0)
        service_uuids = [str(u) for u in (getattr(adv, "service_uuids", None) or [])]

        result = ScanResult(
            address=address,
            address_type=_extract_address_type(device, adv),
            local_name=local_name,
            rssi=rssi,
            apple_manufacturer=is_apple,
            manufacturer_length=len(raw_mfg),
            service_uuids=service_uuids,
            recovery_fields=fields,
        )
        emit_line(format_scan_record_ndjson(result, nerd_only=nerd_only))
        emitted += 1

    if log_fn:
        log_fn("Observing BLE advertisements via Bleak; no connection will be made.")
    scanner = BleakScanner(detection_callback=_on_detect)
    await scanner.start()
    try:
        await asyncio.sleep(seconds)
    finally:
        await scanner.stop()

    if log_fn:
        log_fn(f"Observation deadline reached; scan stopped. Received={received} emitted={emitted}")
    return received, emitted
