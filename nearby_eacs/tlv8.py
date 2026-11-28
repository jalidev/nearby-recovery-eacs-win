"""Apple HAP / CoreUtils TLV8 encoder and decoder."""

from __future__ import annotations

from enum import IntEnum
from typing import Iterable


class TlvType(IntEnum):
    """Standard HAP & Apple pairing TLV8 tag identifiers."""

    METHOD = 0x00
    IDENTIFIER = 0x01
    SALT = 0x02
    PUBLIC_KEY = 0x03
    PROOF = 0x04
    ENCRYPTED_DATA = 0x05
    STATE = 0x06
    ERROR = 0x07
    RETRY_DELAY = 0x08
    CERTIFICATE = 0x09
    SIGNATURE = 0x0A
    PERMISSIONS = 0x0B
    FRAGMENT_DATA = 0x0C
    FRAGMENT_LAST = 0x0D
    NAME = 0x11
    FLAGS = 0x13


class PairingMethod(IntEnum):
    """Pairing method identifiers (TLV 0x00)."""

    PAIR_SETUP = 0x00
    PAIR_SETUP_WITH_AUTH = 0x01
    PAIR_VERIFY = 0x02
    ADD_PAIRING = 0x03
    REMOVE_PAIRING = 0x04
    LIST_PAIRING = 0x05


class PairingState(IntEnum):
    """Pairing sequence numbers (TLV 0x06)."""

    M1 = 0x01
    M2 = 0x02
    M3 = 0x03
    M4 = 0x04
    M5 = 0x05
    M6 = 0x06


class PairingError(IntEnum):
    """Pairing error codes (TLV 0x07)."""

    UNKNOWN = 0x01
    AUTHENTICATION = 0x02
    BACKOFF = 0x03
    MAX_PEERS = 0x04
    MAX_TRIES = 0x05
    UNAVAILABLE = 0x06
    BUSY = 0x07


class PairingFlags(IntEnum):
    """Pairing flags bitmask (TLV 0x13)."""

    TRANSIENT = 0x10
    SPLIT = 0x01000000


def encode_tlv(items: dict[int, bytes] | Iterable[tuple[int, bytes]]) -> bytes:
    """Encode a mapping or sequence of (tag, bytes) into TLV8 wire format.

    Values longer than 255 bytes are split into consecutive 255-byte TLV8 chunks
    with the same tag. Zero-length values encode as ``bytes([tag, 0])``.
    """
    pairs = items.items() if isinstance(items, dict) else items
    out = bytearray()
    for raw_tag, raw_value in pairs:
        tag = int(raw_tag)
        if not 0 <= tag <= 0xFF:
            raise ValueError(f"TLV8 tag out of byte range: {tag}")
        value = bytes(raw_value)
        if len(value) == 0:
            out.append(tag)
            out.append(0)
            continue
        offset = 0
        while offset < len(value):
            chunk = value[offset : offset + 255]
            out.append(tag)
            out.append(len(chunk))
            out.extend(chunk)
            offset += len(chunk)
    return bytes(out)


def decode_tlv(data: bytes | bytearray | memoryview) -> dict[int, bytes]:
    """Decode TLV8 bytes into a dict, merging consecutive/repeated chunks per tag."""
    raw = bytes(data)
    result: dict[int, bytes] = {}
    pos = 0
    total = len(raw)
    while pos < total:
        if total - pos < 2:
            raise ValueError(f"Truncated TLV8 header at offset {pos} (len={total})")
        tag = raw[pos]
        length = raw[pos + 1]
        pos += 2
        if length > total - pos:
            raise ValueError(
                f"Truncated TLV8 payload for tag 0x{tag:02x}: need {length}, have {total - pos}"
            )
        value = raw[pos : pos + length]
        pos += length
        if tag in result:
            result[tag] += value
        else:
            result[tag] = value
    return result


def format_tlv(tlv: dict[int, bytes]) -> str:
    """Format TLV8 structure safely for diagnostics without leaking secret payloads."""
    parts: list[str] = []
    for tag, value in tlv.items():
        try:
            name = TlvType(tag).name
        except ValueError:
            name = f"0x{tag:02x}"
        if tag == TlvType.METHOD and value:
            val_int = int.from_bytes(value, "little")
            try:
                val_str = PairingMethod(val_int).name
            except ValueError:
                val_str = f"0x{val_int:x}"
            parts.append(f"{name}={val_str}")
        elif tag == TlvType.STATE and value:
            val_int = int.from_bytes(value, "little")
            try:
                val_str = PairingState(val_int).name
            except ValueError:
                val_str = f"0x{val_int:x}"
            parts.append(f"{name}={val_str}")
        elif tag == TlvType.ERROR and value:
            val_int = int.from_bytes(value, "little")
            try:
                val_str = PairingError(val_int).name
            except ValueError:
                val_str = f"0x{val_int:x}"
            parts.append(f"{name}={val_str}")
        elif tag == TlvType.RETRY_DELAY and value:
            secs = int.from_bytes(value, "little")
            parts.append(f"{name}={secs}s")
        elif tag == TlvType.FLAGS and value:
            flags = int.from_bytes(value, "little")
            parts.append(f"{name}=0x{flags:x}")
        else:
            parts.append(f"{name}=<{len(value)} bytes>")
    return ", ".join(parts)
