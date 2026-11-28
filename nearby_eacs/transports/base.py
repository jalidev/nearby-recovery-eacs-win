"""Abstract L2CAP transport interface and shared BLE scan record formatting."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ScanResult:
    """Observed BLE peripheral advertisement summary."""

    address: str
    address_type: str
    local_name: str
    rssi: int
    apple_manufacturer: bool
    manufacturer_length: int
    service_uuids: list[str] = field(default_factory=list)
    recovery_fields: dict[str, int] | None = None


def format_scan_record_ndjson(result: ScanResult, *, nerd_only: bool) -> str:
    """Format a ScanResult as one compact sorted-key NDJSON line."""
    record: dict[str, object] = {
        "observation": (
            "osrecovery_candidate_identity_unconfirmed"
            if nerd_only
            else "advertisement_only_not_recovery_identification"
        ),
        "identifier": result.address,
        "addressType": result.address_type,
        "localName": result.local_name,
        "rssi": result.rssi,
        "appleManufacturer": result.apple_manufacturer,
        "manufacturerLength": result.manufacturer_length,
        "serviceUUIDs": result.service_uuids,
    }
    if result.recovery_fields:
        record.update(result.recovery_fields)
    return json.dumps(record, sort_keys=True, separators=(",", ":"))


class L2CAPTransport(ABC):
    """Abstract async byte-stream abstraction over a BLE L2CAP CoC channel."""

    @abstractmethod
    async def connect(self) -> None:
        """Open the BLE link and establish the L2CAP CoC channel."""

    @abstractmethod
    async def read_exact(self, n: int) -> bytes:
        """Read exactly ``n`` bytes or raise EOFError/ConnectionError."""

    @abstractmethod
    async def write(self, data: bytes) -> None:
        """Write all ``data`` bytes to the L2CAP channel."""

    @abstractmethod
    async def close(self) -> None:
        """Close the L2CAP channel and underlying transport cleanly."""
