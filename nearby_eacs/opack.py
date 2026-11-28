"""Apple OPACK compact binary serialization encoder and decoder."""

from __future__ import annotations

import struct
from datetime import datetime
from typing import Any
from uuid import UUID

_TERMINATOR = 0x03


class OPACKError(ValueError):
    """Raised on unsupported types or malformed OPACK binary streams."""


def _encode_int(value: int) -> bytes:
    if value == -1:
        return b"\x07"
    if 0 <= value <= 0x27:
        return bytes([value + 0x08])
    if value < 0:
        if -0x80 <= value < 0:
            return b"\x30" + value.to_bytes(1, "little", signed=True)
        if -0x8000 <= value < -0x80:
            return b"\x31" + value.to_bytes(2, "little", signed=True)
        if -0x80000000 <= value < -0x8000:
            return b"\x32" + value.to_bytes(4, "little", signed=True)
        if -0x8000000000000000 <= value < -0x80000000:
            return b"\x33" + value.to_bytes(8, "little", signed=True)
        return b"\x34" + value.to_bytes(16, "little", signed=True)
    # Positive integers >= 0x28: use signed widths so positive and negative ints
    # never collide in 0x30..0x33 when round-tripping.
    if value <= 0x7F:
        return b"\x30" + value.to_bytes(1, "little", signed=True)
    if value <= 0x7FFF:
        return b"\x31" + value.to_bytes(2, "little", signed=True)
    if value <= 0x7FFFFFFF:
        return b"\x32" + value.to_bytes(4, "little", signed=True)
    if value <= 0x7FFFFFFFFFFFFFFF:
        return b"\x33" + value.to_bytes(8, "little", signed=True)
    if value <= 0xFFFFFFFFFFFFFFFF:
        return b"\x34" + value.to_bytes(16, "little", signed=True)
    raise OPACKError(f"Integer out of OPACK range: {value}")


def _encode_str(value: str) -> bytes:
    encoded = value.encode("utf-8")
    n = len(encoded)
    if n <= 0x20:
        return bytes([0x40 + n]) + encoded
    if n <= 0xFF:
        return b"\x61" + n.to_bytes(1, "little") + encoded
    if n <= 0xFFFF:
        return b"\x62" + n.to_bytes(2, "little") + encoded
    if n <= 0xFFFFFF:
        return b"\x63" + n.to_bytes(3, "little") + encoded
    if n <= 0xFFFFFFFF:
        return b"\x64" + n.to_bytes(4, "little") + encoded
    raise OPACKError(f"String too large for OPACK: {n} bytes")


def _encode_bytes(value: bytes) -> bytes:
    n = len(value)
    if n <= 0x20:
        return bytes([0x70 + n]) + value
    if n <= 0xFF:
        return b"\x91" + n.to_bytes(1, "little") + value
    if n <= 0xFFFF:
        return b"\x92" + n.to_bytes(2, "little") + value
    if n <= 0xFFFFFFFF:
        return b"\x93" + n.to_bytes(4, "little") + value
    return b"\x94" + n.to_bytes(8, "little") + value


def _encode_backref(index: int) -> bytes:
    if index <= 0x20:
        return bytes([0xA0 + index])
    if index <= 0xFF:
        return b"\xC1" + index.to_bytes(1, "little")
    if index <= 0xFFFF:
        return b"\xC2" + index.to_bytes(2, "little")
    if index <= 0xFFFFFFFF:
        return b"\xC3" + index.to_bytes(4, "little")
    return b"\xC4" + index.to_bytes(8, "little")


def pack(obj: Any) -> bytes:
    """Serialize a Python object into Apple OPACK binary bytes."""
    object_indices: dict[bytes, int] = {}
    return _pack(obj, object_indices)


def _pack(obj: Any, object_indices: dict[bytes, int]) -> bytes:
    if obj is None:
        return b"\x04"
    if isinstance(obj, bool):
        return b"\x01" if obj else b"\x02"
    if isinstance(obj, UUID):
        raw = b"\x05" + obj.bytes
    elif isinstance(obj, datetime):
        raise NotImplementedError("OPACK absolute time encoding is not implemented")
    elif isinstance(obj, int):
        raw = _encode_int(obj)
    elif isinstance(obj, float):
        raw = b"\x36" + struct.pack("<d", obj)
    elif isinstance(obj, str):
        raw = _encode_str(obj)
    elif isinstance(obj, (bytes, bytearray, memoryview)):
        raw = _encode_bytes(bytes(obj))
    elif isinstance(obj, (list, tuple)):
        count = len(obj)
        header = bytes([0xD0 + min(count, 0x0F)])
        body = b"".join(_pack(item, object_indices) for item in obj)
        trailer = bytes([_TERMINATOR]) if count >= 0x0F else b""
        return header + body + trailer
    elif isinstance(obj, dict):
        count = len(obj)
        header = bytes([0xE0 + min(count, 0x0F)])
        body = b"".join(
            _pack(k, object_indices) + _pack(v, object_indices) for k, v in obj.items()
        )
        trailer = bytes([_TERMINATOR]) if count >= 0x0F else b""
        return header + body + trailer
    else:
        raise TypeError(f"Unsupported type for OPACK: {type(obj).__name__}")

    # Only scalars whose wire representation exceeds 1 byte participate in
    # back-referencing, keeping encoder and decoder tables strictly identical.
    if len(raw) > 1:
        existing = object_indices.get(raw)
        if existing is not None:
            return _encode_backref(existing)
        object_indices[raw] = len(object_indices)
    return raw


def unpack(data: bytes | bytearray | memoryview) -> tuple[Any, bytes]:
    """Decode one OPACK object from bytes and return ``(value, remaining_bytes)``."""
    raw = bytes(data)
    if not raw:
        raise OPACKError("Empty OPACK buffer")
    object_list: list[Any] = []
    seen_keys: set[tuple[type, Any]] = set()
    return _unpack(raw, 0, object_list, seen_keys)


def loads(data: bytes | bytearray | memoryview) -> Any:
    """Decode a complete OPACK payload, rejecting trailing unparsed bytes."""
    value, rest = unpack(data)
    if rest:
        raise OPACKError(f"Trailing {len(rest)} unparsed byte(s) after OPACK object")
    return value


def _record_scalar(
    value: Any,
    object_list: list[Any],
    seen_keys: set[tuple[type, Any]],
) -> None:
    key = (type(value), value)
    if key not in seen_keys:
        seen_keys.add(key)
        object_list.append(value)


def _unpack(
    raw: bytes,
    pos: int,
    object_list: list[Any],
    seen_keys: set[tuple[type, Any]],
) -> tuple[Any, bytes]:
    total = len(raw)
    if pos >= total:
        raise OPACKError(f"Unexpected end of OPACK stream at offset {pos}")

    tag = raw[pos]
    pos += 1

    if tag == 0x01:
        return True, raw[pos:]
    if tag == 0x02:
        return False, raw[pos:]
    if tag == 0x04:
        return None, raw[pos:]
    if tag == 0x05:
        if total - pos < 16:
            raise OPACKError("Truncated UUID in OPACK")
        val: Any = UUID(bytes=raw[pos : pos + 16])
        _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + 16 :]
    if tag == 0x06:
        if total - pos < 8:
            raise OPACKError("Truncated absolute time in OPACK")
        val = int.from_bytes(raw[pos : pos + 8], "little", signed=False)
        _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + 8 :]
    if tag == 0x07:
        return -1, raw[pos:]
    if 0x08 <= tag <= 0x2F:
        return tag - 0x08, raw[pos:]

    if tag in (0x30, 0x31, 0x32, 0x33, 0x34):
        nbytes = 1 << (tag & 0x0F)
        if total - pos < nbytes:
            raise OPACKError(f"Truncated integer (tag 0x{tag:02x}) in OPACK")
        val = int.from_bytes(raw[pos : pos + nbytes], "little", signed=True)
        _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + nbytes :]

    if tag == 0x35:
        if total - pos < 4:
            raise OPACKError("Truncated float32 in OPACK")
        val = struct.unpack("<f", raw[pos : pos + 4])[0]
        _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + 4 :]

    if tag == 0x36:
        if total - pos < 8:
            raise OPACKError("Truncated float64 in OPACK")
        val = struct.unpack("<d", raw[pos : pos + 8])[0]
        _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + 8 :]

    if 0x40 <= tag <= 0x60:
        length = tag - 0x40
        if total - pos < length:
            raise OPACKError("Truncated short UTF-8 string in OPACK")
        val = raw[pos : pos + length].decode("utf-8")
        if length > 0:
            _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + length :]

    if 0x61 <= tag <= 0x64:
        len_bytes = tag - 0x60
        if total - pos < len_bytes:
            raise OPACKError("Truncated string length prefix in OPACK")
        length = int.from_bytes(raw[pos : pos + len_bytes], "little")
        pos += len_bytes
        if total - pos < length:
            raise OPACKError("Truncated long UTF-8 string in OPACK")
        val = raw[pos : pos + length].decode("utf-8")
        if length > 0:
            _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + length :]

    if 0x70 <= tag <= 0x90:
        length = tag - 0x70
        if total - pos < length:
            raise OPACKError("Truncated short bytes in OPACK")
        val = raw[pos : pos + length]
        if length > 0:
            _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + length :]

    if 0x91 <= tag <= 0x94:
        len_bytes = 1 << ((tag & 0x0F) - 1)
        if total - pos < len_bytes:
            raise OPACKError("Truncated bytes length prefix in OPACK")
        length = int.from_bytes(raw[pos : pos + len_bytes], "little")
        pos += len_bytes
        if total - pos < length:
            raise OPACKError("Truncated long bytes in OPACK")
        val = raw[pos : pos + length]
        if length > 0:
            _record_scalar(val, object_list, seen_keys)
        return val, raw[pos + length :]

    if 0xA0 <= tag <= 0xC0:
        idx = tag - 0xA0
        if idx >= len(object_list):
            raise OPACKError(f"OPACK backref index {idx} out of range ({len(object_list)})")
        return object_list[idx], raw[pos:]

    if 0xC1 <= tag <= 0xC4:
        idx_bytes = tag - 0xC0
        if total - pos < idx_bytes:
            raise OPACKError("Truncated OPACK backref index")
        idx = int.from_bytes(raw[pos : pos + idx_bytes], "little")
        if idx >= len(object_list):
            raise OPACKError(f"OPACK backref index {idx} out of range ({len(object_list)})")
        return object_list[idx], raw[pos + idx_bytes :]

    if 0xD0 <= tag <= 0xDF:
        count = tag & 0x0F
        items: list[Any] = []
        cursor = raw[pos:]
        if count == 0x0F:
            while True:
                if not cursor:
                    raise OPACKError("Unterminated endless OPACK array")
                if cursor[0] == _TERMINATOR:
                    cursor = cursor[1:]
                    break
                elem, cursor = _unpack(cursor, 0, object_list, seen_keys)
                items.append(elem)
        else:
            for _ in range(count):
                elem, cursor = _unpack(cursor, 0, object_list, seen_keys)
                items.append(elem)
        return items, cursor

    if 0xE0 <= tag <= 0xEF:
        count = tag & 0x0F
        mapping: dict[Any, Any] = {}
        cursor = raw[pos:]
        if count == 0x0F:
            while True:
                if not cursor:
                    raise OPACKError("Unterminated endless OPACK dict")
                if cursor[0] == _TERMINATOR:
                    cursor = cursor[1:]
                    break
                k, cursor = _unpack(cursor, 0, object_list, seen_keys)
                v, cursor = _unpack(cursor, 0, object_list, seen_keys)
                mapping[k] = v
        else:
            for _ in range(count):
                k, cursor = _unpack(cursor, 0, object_list, seen_keys)
                v, cursor = _unpack(cursor, 0, object_list, seen_keys)
                mapping[k] = v
        return mapping, cursor

    raise OPACKError(f"Unsupported OPACK tag byte: 0x{tag:02x}")
