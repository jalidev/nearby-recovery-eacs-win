"""End-to-end async SKConnection + mock NeRD server tests over in-memory transport."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

import pytest

from nearby_eacs import opack
from nearby_eacs.cli import run_auth_probe_flow, run_basicconfig_read_flow, run_eacs_flow
from nearby_eacs.guards import (
    ApplicationCommandPolicy,
    EVENT_ID_OSR,
    GuardViolationError,
    NERD_STATE_EACS_FAILED,
    NERD_STATE_EACS_SUCCESS,
    REQUEST_ID_BASIC_CONFIG,
)
from nearby_eacs.pair_setup import CUPairingStream, PairSetupError
from nearby_eacs.sk_connection import (
    FrameType,
    MSG_TYPE_EVENT,
    MSG_TYPE_REQUEST,
    MSG_TYPE_RESPONSE,
    SKConnectionClient,
    SKConnectionError,
    SKEnvelopeKeys,
    decode_frame_header,
    encode_frame_header,
)
from nearby_eacs.transports.base import L2CAPTransport

from tests.test_pair_setup import MockPairSetupServer


class MemoryDuplexEndpoint(L2CAPTransport):
    """In-memory bidirectional byte stream emulating an L2CAP CoC socket."""

    def __init__(self, rx_queue: asyncio.Queue[bytes | None], tx_queue: asyncio.Queue[bytes | None]) -> None:
        self._rx = rx_queue
        self._tx = tx_queue
        self._buf = bytearray()
        self._eof = False
        self.connected = False

    async def connect(self) -> None:
        self.connected = True

    async def read_exact(self, n: int) -> bytes:
        if n <= 0:
            return b""
        while len(self._buf) < n:
            if self._eof:
                raise EOFError("In-memory pipe closed")
            item = await self._rx.get()
            if item is None:
                self._eof = True
                continue
            self._buf.extend(item)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def write(self, data: bytes) -> None:
        await self._tx.put(bytes(data))

    async def close(self) -> None:
        self.connected = False
        await self._tx.put(None)


def make_duplex_pair() -> tuple[MemoryDuplexEndpoint, MemoryDuplexEndpoint]:
    q_c2s: asyncio.Queue[bytes | None] = asyncio.Queue()
    q_s2c: asyncio.Queue[bytes | None] = asyncio.Queue()
    return MemoryDuplexEndpoint(q_s2c, q_c2s), MemoryDuplexEndpoint(q_c2s, q_s2c)


class MockNeRDServer:
    """Simulates SetupKit SKConnection + NeRDTapToManager state machine."""

    def __init__(
        self,
        endpoint: MemoryDuplexEndpoint,
        *,
        pin: str = "246810",
        server_config: dict[str, Any] | None = None,
        eacs_result_state: str = NERD_STATE_EACS_SUCCESS,
        keys: SKEnvelopeKeys | None = None,
    ) -> None:
        self.ep = endpoint
        self.srp = MockPairSetupServer(pin)
        self.keys = keys or SKEnvelopeKeys()
        self.server_config = server_config or {
            "NeRDIntent": "NeRDIntentRecoveryMenu",
            "NeRDVersionKey": 2,
            "NeRDSupportsMessaging": True,
            "NeRDSupportsOOBMessaging": True,
            "NeRDSupportsEACS": False,
        }
        self.eacs_result_state = eacs_result_state
        self.stream: CUPairingStream | None = None
        self.received_events: list[tuple[str, dict[str, Any]]] = []
        self.received_requests: list[tuple[str, dict[str, Any]]] = []

    async def _send_frame(self, ftype: FrameType, body: bytes) -> None:
        header = encode_frame_header(int(ftype), len(body))
        await self.ep.write(header + body)

    async def _send_encrypted(self, obj: dict[Any, Any]) -> None:
        assert self.stream is not None
        plain = opack.pack(obj)
        wire_len = len(plain) + CUPairingStream.AUTH_TAG_LENGTH
        header = encode_frame_header(int(FrameType.ENCRYPTED_OBJECT), wire_len)
        ct = self.stream.encrypt(plain, aad=header)
        await self.ep.write(header + ct)

    async def serve(self) -> None:
        try:
            while True:
                try:
                    header = await self.ep.read_exact(4)
                except EOFError:
                    break
                ftype, body_len = decode_frame_header(header)
                body = await self.ep.read_exact(body_len) if body_len else b""

                if ftype == FrameType.PAIR_SETUP_START:
                    payload = opack.loads(body)
                    m2 = self.srp.handle_m1(payload["_pd"])
                    await self._send_frame(FrameType.PAIR_SETUP_NEXT, opack.pack({"_pd": m2}))
                elif ftype == FrameType.PAIR_SETUP_NEXT:
                    payload = opack.loads(body)
                    m4 = self.srp.handle_m3(payload["_pd"])
                    await self._send_frame(FrameType.PAIR_SETUP_NEXT, opack.pack({"_pd": m4}))
                    if self.srp.shared_secret is not None:
                        self.stream = CUPairingStream.from_shared_secret(
                            self.srp.shared_secret, "main", is_client=False
                        )
                elif ftype == FrameType.ENCRYPTED_OBJECT:
                    assert self.stream is not None
                    plain = self.stream.decrypt(body, aad=header)
                    env = opack.loads(plain)
                    mtype = env[self.keys.type_key]
                    if mtype == MSG_TYPE_REQUEST:
                        req_id = env[self.keys.id_key]
                        req_body = env[self.keys.body_key]
                        xid = env[self.keys.xid_key]
                        self.received_requests.append((req_id, req_body))
                        if req_id == REQUEST_ID_BASIC_CONFIG:
                            await self._send_encrypted(
                                {
                                    self.keys.body_key: self.server_config,
                                    self.keys.type_key: MSG_TYPE_RESPONSE,
                                    self.keys.xid_key: xid,
                                }
                            )
                    elif mtype == MSG_TYPE_EVENT:
                        ev_id = env[self.keys.id_key]
                        ev_body = env[self.keys.body_key]
                        self.received_events.append((ev_id, ev_body))
                        if ev_id == EVENT_ID_OSR and ev_body == {"NeRDCommand": "NeRDCommandEACS"}:
                            await self._send_encrypted(
                                {
                                    self.keys.body_key: {"NeRDState": self.eacs_result_state},
                                    self.keys.id_key: EVENT_ID_OSR,
                                    self.keys.type_key: MSG_TYPE_EVENT,
                                    self.keys.xid_key: 1,
                                }
                            )
        except asyncio.CancelledError:
            raise
        except Exception:
            await self.ep.close()


async def _run_with_mock_server(server: MockNeRDServer, coro):
    task = asyncio.create_task(server.serve())
    try:
        return await coro
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_auth_probe_reaches_m2_without_pin() -> None:
    c_ep, s_ep = make_duplex_pair()
    server = MockNeRDServer(s_ep)

    rc = await _run_with_mock_server(
        server,
        run_auth_probe_flow(c_ep, hold_seconds=0.0, log_fn=lambda _: None),
    )
    assert rc == 0
    assert server.srp.shared_secret is None
    assert server.received_requests == []
    assert server.received_events == []


@pytest.mark.asyncio
async def test_basicconfig_read_blocks_events_and_returns_whitelist() -> None:
    c_ep, s_ep = make_duplex_pair()
    server = MockNeRDServer(
        s_ep,
        server_config={
            "NeRDIntent": "NeRDIntentRecoveryMenu",
            "NeRDVersionKey": 2,
            "NeRDSupportsMessaging": True,
            "NeRDSupportsOOBMessaging": True,
            "NeRDSupportsEACS": False,
            "InternalSecret": "ignored",
        },
    )

    async def pin() -> str:
        return "246810"

    summary = await _run_with_mock_server(
        server,
        run_basicconfig_read_flow(c_ep, pin_provider=pin, log_fn=lambda _: None),
    )
    assert summary["NeRDIntent"] == "NeRDIntentRecoveryMenu"
    assert summary["NeRDSupportsEACS"] is False
    assert "InternalSecret" not in summary
    assert len(server.received_requests) == 1
    assert server.received_requests[0][0] == "_bsCf"
    assert server.received_events == []


@pytest.mark.asyncio
async def test_eacs_success_end_to_end() -> None:
    c_ep, s_ep = make_duplex_pair()
    server = MockNeRDServer(s_ep, eacs_result_state=NERD_STATE_EACS_SUCCESS)

    async def pin() -> str:
        return "246810"

    summary, state = await _run_with_mock_server(
        server,
        run_eacs_flow(c_ep, pin_provider=pin, grace_seconds=0.0, log_fn=lambda _: None),
    )
    assert state == NERD_STATE_EACS_SUCCESS
    assert summary["NeRDVersionKey"] == 2
    assert server.received_events == [("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})]


@pytest.mark.asyncio
async def test_eacs_aborts_on_wrong_intent_without_sending_command() -> None:
    c_ep, s_ep = make_duplex_pair()
    server = MockNeRDServer(
        s_ep,
        server_config={
            "NeRDIntent": "NeRDIntentRecovery",
            "NeRDVersionKey": 2,
            "NeRDSupportsMessaging": True,
            "NeRDSupportsOOBMessaging": True,
            "NeRDSupportsEACS": False,
        },
    )

    async def pin() -> str:
        return "246810"

    with pytest.raises(GuardViolationError, match="differs from reviewed"):
        await _run_with_mock_server(
            server,
            run_eacs_flow(c_ep, pin_provider=pin, grace_seconds=0.0, log_fn=lambda _: None),
        )
    assert server.received_events == []


@pytest.mark.asyncio
async def test_eacs_aborts_when_supports_eacs_true() -> None:
    c_ep, s_ep = make_duplex_pair()
    server = MockNeRDServer(
        s_ep,
        server_config={
            "NeRDIntent": "NeRDIntentRecoveryMenu",
            "NeRDVersionKey": 2,
            "NeRDSupportsMessaging": True,
            "NeRDSupportsOOBMessaging": True,
            "NeRDSupportsEACS": True,
        },
    )

    async def pin() -> str:
        return "246810"

    with pytest.raises(GuardViolationError):
        await _run_with_mock_server(
            server,
            run_eacs_flow(c_ep, pin_provider=pin, grace_seconds=0.0, log_fn=lambda _: None),
        )
    assert server.received_events == []


@pytest.mark.asyncio
async def test_eacs_stops_cleanly_on_device_failure_no_fallback() -> None:
    c_ep, s_ep = make_duplex_pair()
    server = MockNeRDServer(s_ep, eacs_result_state=NERD_STATE_EACS_FAILED)

    async def pin() -> str:
        return "246810"

    with pytest.raises(SKConnectionError, match="EACS failed"):
        await _run_with_mock_server(
            server,
            run_eacs_flow(c_ep, pin_provider=pin, grace_seconds=0.0, log_fn=lambda _: None),
        )
    assert len(server.received_events) == 1


@pytest.mark.asyncio
async def test_sk_connection_blocks_duplicate_eacs_and_unexpected_steps() -> None:
    c_ep, s_ep = make_duplex_pair()
    keys = SKEnvelopeKeys.parse("_c,_i,_t,_x")
    server = MockNeRDServer(s_ep, keys=keys)

    async def pin() -> str:
        return "246810"

    async def client_scenario() -> None:
        policy = ApplicationCommandPolicy("single_eacs")
        client = SKConnectionClient(c_ep, policy, envelope_keys=keys)
        await c_ep.connect()
        try:
            await client.pair_setup(pin)
            with pytest.raises(GuardViolationError, match="only '_bsCf'"):
                await client.send_request("_wifi", {})
            cfg = await client.send_request("_bsCf", {"NeRDVersionKey": 2})
            policy.mark_config_validated(cfg)
            with pytest.raises(GuardViolationError, match="additional BasicConfig"):
                await client.send_request("_bsCf", {"NeRDVersionKey": 2})
            policy.mark_event_registered()
            await client.send_event("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})
            with pytest.raises(GuardViolationError, match="repeated"):
                await client.send_event("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})
            ev_id, ev_body = await client.receive_next_event()
            assert ev_id == "osrEventID"
            assert ev_body["NeRDState"] == NERD_STATE_EACS_SUCCESS
        finally:
            await c_ep.close()

    await _run_with_mock_server(server, client_scenario())
    assert len(server.received_events) == 1
