"""Apple SetupKit SKConnection 4-byte framing, Pair-Setup wrapper, and OPACK messaging."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Awaitable, Callable

from . import opack
from .guards import ApplicationCommandPolicy, GuardViolationError, REQUEST_ID_BASIC_CONFIG
from .pair_setup import CUPairingStream, M2Challenge, PairSetupError, TransientPairSetupClient
from .tlv8 import PairingFlags
from .transports.base import L2CAPTransport

DEFAULT_BLE_PSM = 130  # 0x0082 from SKConnection._clientConnectStartBLE

MSG_TYPE_EVENT = 1
MSG_TYPE_REQUEST = 2
MSG_TYPE_RESPONSE = 3


class FrameType(IntEnum):
    """SKConnection 4-byte frame header types."""

    NOP = 1
    PAIR_SETUP_START = 2
    PAIR_SETUP_NEXT = 3
    ENCRYPTED_OBJECT = 5
    PAIR_VERIFY_START = 6
    PAIR_VERIFY_NEXT = 7
    UNENCRYPTED_CONFIG = 8


class SKConnectionError(RuntimeError):
    """Raised on SKConnection protocol, framing, or peer errors."""


def encode_frame_header(frame_type: int, body_len: int) -> bytes:
    """Encode 4-byte SKConnection frame header: [type, len_be24]."""
    if not 0 <= frame_type <= 0xFF:
        raise ValueError(f"Frame type out of range: {frame_type}")
    if not 0 <= body_len < (1 << 24):
        raise ValueError(f"Frame body length exceeds 24-bit limit: {body_len}")
    return bytes(
        [
            frame_type,
            (body_len >> 16) & 0xFF,
            (body_len >> 8) & 0xFF,
            body_len & 0xFF,
        ]
    )


def decode_frame_header(header: bytes | bytearray | memoryview) -> tuple[int, int]:
    """Decode 4-byte SKConnection frame header into ``(frame_type, body_len)``."""
    raw = bytes(header)
    if len(raw) != 4:
        raise SKConnectionError(f"Expected 4-byte frame header, got {len(raw)} bytes")
    body_len = (raw[1] << 16) | (raw[2] << 8) | raw[3]
    return raw[0], body_len


def _parse_key_token(token: str) -> int | str:
    stripped = token.strip()
    if not stripped:
        raise ValueError("Empty SK envelope key token")
    if stripped.lstrip("+-").isdigit() and stripped not in ("+", "-"):
        return int(stripped, 10)
    return stripped


@dataclass(frozen=True)
class SKEnvelopeKeys:
    """OPACK dictionary keys used by SKConnection request/event/response envelopes.

    In iOS 18.2 SetupKit.framework/SKConnection.m disassembly, these keys are
    referenced as 4 distinct NSNumber literals (&unk_26D1D0370/388/3A0/3D0),
    whereas Rapport RPConnection uses string keys ("_c", "_i", "_t", "_x").
    Override with ``--sk-keys body,id,type,xid`` during live probing if needed.
    """

    body_key: int | str = 1
    id_key: int | str = 2
    type_key: int | str = 3
    xid_key: int | str = 4

    @classmethod
    def parse(cls, spec: str) -> SKEnvelopeKeys:
        """Parse ``body,id,type,xid`` key specification into SKEnvelopeKeys."""
        parts = spec.split(",")
        if len(parts) != 4:
            raise ValueError(
                f"--sk-keys must have exactly 4 comma-separated tokens (body,id,type,xid), got {spec!r}"
            )
        parsed = [_parse_key_token(p) for p in parts]
        if len({(type(k), k) for k in parsed}) != 4:
            raise ValueError(f"--sk-keys tokens must be distinct, got {parsed!r}")
        return cls(
            body_key=parsed[0],
            id_key=parsed[1],
            type_key=parsed[2],
            xid_key=parsed[3],
        )


def _extract_peer_error_string(obj: dict[Any, Any]) -> str | None:
    """Extract CoreUtils CUDecodeNSErrorDictionary fields if present."""
    if "_em" in obj or "_ec" in obj or "_ed" in obj:
        domain = obj.get("_ed", "CoreUtils")
        code = obj.get("_ec", "?")
        msg = obj.get("_em", "")
        return f"Peer error ({domain} {code}): {msg}".strip()
    return None


class SKConnectionClient:
    """Async client implementing SKConnection framing, Pair-Setup, and NeRD messaging."""

    def __init__(
        self,
        transport: L2CAPTransport,
        command_policy: ApplicationCommandPolicy,
        *,
        envelope_keys: SKEnvelopeKeys | None = None,
        verbose: bool = False,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.transport = transport
        self.command_policy = command_policy
        self.keys = envelope_keys or SKEnvelopeKeys()
        self.verbose = verbose
        self._log_fn = log_fn
        self._pair_setup = TransientPairSetupClient()
        self._stream: CUPairingStream | None = None
        self._xid: int = 0
        self._basic_config_sent: bool = False
        self._pending_events: deque[tuple[str, dict[Any, Any]]] = deque()

    def _log(self, message: str) -> None:
        if self.verbose and self._log_fn is not None:
            self._log_fn(message)

    async def _read_raw_frame(self) -> tuple[int, bytes, bytes]:
        while True:
            header = await self.transport.read_exact(4)
            frame_type, body_len = decode_frame_header(header)
            body = await self.transport.read_exact(body_len) if body_len > 0 else b""
            self._log(f"[sk] recv frame type={frame_type} len={body_len}")
            if frame_type == FrameType.NOP:
                continue
            return frame_type, header, body

    async def _send_unencrypted_object(self, frame_type: FrameType, obj: dict[Any, Any]) -> None:
        body = opack.pack(obj)
        header = encode_frame_header(int(frame_type), len(body))
        self._log(f"[sk] send unencrypted frame type={int(frame_type)} len={len(body)}")
        await self.transport.write(header + body)

    async def _send_encrypted_object(self, obj: dict[Any, Any]) -> None:
        if self._stream is None:
            raise SKConnectionError("Encrypted stream not initialized; Pair-Setup incomplete")
        plaintext = opack.pack(obj)
        wire_len = len(plaintext) + CUPairingStream.AUTH_TAG_LENGTH
        header = encode_frame_header(int(FrameType.ENCRYPTED_OBJECT), wire_len)
        ciphertext = self._stream.encrypt(plaintext, aad=header)
        self._log(
            f"[sk] send encrypted frame len={wire_len} keys={list(obj.keys())!r}"
        )
        await self.transport.write(header + ciphertext)

    def _decode_pair_setup_body(self, body: bytes) -> bytes:
        obj = opack.loads(body)
        if not isinstance(obj, dict):
            raise SKConnectionError(f"Expected dict in Pair-Setup frame, got {type(obj).__name__}")
        err = _extract_peer_error_string(obj)
        if err:
            raise SKConnectionError(err)
        pd = obj.get("_pd")
        if not isinstance(pd, (bytes, bytearray)):
            raise SKConnectionError("Pair-Setup frame missing '_pd' bytes")
        return bytes(pd)

    async def _read_pair_setup_next(self) -> bytes:
        while True:
            frame_type, _, body = await self._read_raw_frame()
            if frame_type == FrameType.UNENCRYPTED_CONFIG:
                self._log(f"[sk] unencrypted config frame: {opack.loads(body)!r}")
                continue
            if frame_type != FrameType.PAIR_SETUP_NEXT:
                raise SKConnectionError(
                    f"Expected Pair-Setup Next (3) frame, got frame_type={frame_type}"
                )
            return self._decode_pair_setup_body(body)

    async def _read_encrypted_dict(self) -> dict[Any, Any]:
        if self._stream is None:
            raise SKConnectionError("Encrypted stream not initialized")
        while True:
            frame_type, header, body = await self._read_raw_frame()
            if frame_type == FrameType.UNENCRYPTED_CONFIG:
                self._log(f"[sk] unencrypted config frame: {opack.loads(body)!r}")
                continue
            if frame_type != FrameType.ENCRYPTED_OBJECT:
                raise SKConnectionError(
                    f"Expected Encrypted Object (5) frame, got frame_type={frame_type}"
                )
            plaintext = self._stream.decrypt(body, aad=header)
            obj = opack.loads(plaintext)
            if not isinstance(obj, dict):
                raise SKConnectionError(
                    f"Expected dict inside encrypted frame, got {type(obj).__name__}"
                )
            self._log(f"[sk] decrypted envelope keys={list(obj.keys())!r}")
            return obj

    async def run_auth_probe(self, flags: int = PairingFlags.TRANSIENT) -> M2Challenge:
        """Send M1 and verify peer M2 challenge without submitting any PIN."""
        m1_tlv = self._pair_setup.build_m1(flags=flags)
        await self._send_unencrypted_object(FrameType.PAIR_SETUP_START, {"_pd": m1_tlv})
        m2_tlv = await self._read_pair_setup_next()
        return self._pair_setup.parse_m2(m2_tlv)

    async def pair_setup(
        self,
        pin_provider: Callable[[], Awaitable[str]],
        *,
        flags: int = PairingFlags.TRANSIENT,
    ) -> None:
        """Execute transient Pair-Setup (M1..M4) and open the 'main' encrypted stream."""
        challenge = await self.run_auth_probe(flags=flags)
        pin = await pin_provider()
        m3_tlv = self._pair_setup.build_m3(challenge, pin)
        await self._send_unencrypted_object(FrameType.PAIR_SETUP_NEXT, {"_pd": m3_tlv})
        m4_tlv = await self._read_pair_setup_next()
        shared_secret = self._pair_setup.process_m4(m4_tlv)
        self._stream = CUPairingStream.from_shared_secret(
            shared_secret, stream_name="main", is_client=True
        )

    def _next_xid(self) -> int:
        self._xid = (self._xid + 1) & 0xFFFFFFFF
        if self._xid == 0:
            self._xid = 1
        return self._xid

    async def send_request(self, request_id: str, payload: dict[str, Any]) -> dict[Any, Any]:
        """Send one BasicConfig ('_bsCf') request and await its matching response."""
        if request_id != REQUEST_ID_BASIC_CONFIG:
            raise GuardViolationError(
                f"Blocked unexpected setup requestID={request_id!r}; only '_bsCf' is permitted."
            )
        if self._basic_config_sent:
            raise GuardViolationError(
                "Blocked additional BasicConfig step; exactly one BasicConfig request is allowed."
            )
        self._basic_config_sent = True

        xid = self._next_xid()
        envelope = {
            self.keys.body_key: payload,
            self.keys.id_key: request_id,
            self.keys.type_key: MSG_TYPE_REQUEST,
            self.keys.xid_key: xid,
        }
        await self._send_encrypted_object(envelope)

        while True:
            msg = await self._read_encrypted_dict()
            msg_type = msg.get(self.keys.type_key)
            if msg_type == MSG_TYPE_EVENT:
                event_id = msg.get(self.keys.id_key)
                event_body = msg.get(self.keys.body_key)
                if isinstance(event_id, str) and isinstance(event_body, dict):
                    self._pending_events.append((event_id, event_body))
                continue
            if msg_type == MSG_TYPE_RESPONSE:
                resp_xid = msg.get(self.keys.xid_key)
                if resp_xid != xid:
                    raise SKConnectionError(
                        f"Mismatched response XID: expected {xid}, got {resp_xid!r}"
                    )
                err = _extract_peer_error_string(msg)
                if err:
                    raise SKConnectionError(err)
                body = msg.get(self.keys.body_key)
                if not isinstance(body, dict):
                    raise SKConnectionError(
                        f"Response body missing or unexpected type: {body!r}; "
                        f"raw envelope keys={list(msg.keys())!r}"
                    )
                return body
            raise SKConnectionError(
                f"Unexpected SKConnection object type={msg_type!r}; "
                f"raw envelope keys={list(msg.keys())!r}"
            )

    async def send_event(self, event_id: str, payload: dict[str, Any]) -> None:
        """Send an encrypted application event after passing ApplicationCommandPolicy."""
        self.command_policy.check_and_latch_send(event_id, payload)
        xid = self._next_xid()
        envelope = {
            self.keys.body_key: payload,
            self.keys.id_key: event_id,
            self.keys.type_key: MSG_TYPE_EVENT,
            self.keys.xid_key: xid,
        }
        await self._send_encrypted_object(envelope)

    async def receive_next_event(self) -> tuple[str, dict[Any, Any]]:
        """Return the next encrypted event ``(event_id, body)`` from the peer."""
        if self._pending_events:
            return self._pending_events.popleft()
        while True:
            msg = await self._read_encrypted_dict()
            msg_type = msg.get(self.keys.type_key)
            if msg_type != MSG_TYPE_EVENT:
                raise SKConnectionError(
                    f"Expected event frame (type=1), got type={msg_type!r}; "
                    f"raw envelope keys={list(msg.keys())!r}"
                )
            event_id = msg.get(self.keys.id_key)
            body = msg.get(self.keys.body_key)
            if not isinstance(event_id, str) or not isinstance(body, dict):
                raise SKConnectionError(
                    f"Malformed event payload: id={event_id!r}, body={body!r}"
                )
            return event_id, body
