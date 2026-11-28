"""Native Linux / WSL2 BlueZ BLE L2CAP Credit-Based Channel (CoC) transport."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import socket
import struct
import sys

from .base import L2CAPTransport

AF_BLUETOOTH = getattr(socket, "AF_BLUETOOTH", 31)
BTPROTO_L2CAP = getattr(socket, "BTPROTO_L2CAP", 0)
SOL_BLUETOOTH = 274
BT_SECURITY = 4
BT_SECURITY_LOW = 1
BDADDR_LE_PUBLIC = 1
BDADDR_LE_RANDOM = 2


def is_bluez_l2cap_supported() -> bool:
    """Return True if running on Linux with AF_BLUETOOTH socket support."""
    return sys.platform.startswith("linux") and hasattr(socket, "AF_BLUETOOTH")


def _parse_bdaddr_le(address: str) -> bytes:
    clean = address.strip().split("/")[0]
    parts = clean.split(":")
    if len(parts) != 6:
        raise ValueError(f"Expected 6-byte BLE MAC address (AA:BB:CC:DD:EE:FF), got {address!r}")
    raw = bytes(int(p, 16) for p in parts)
    return raw[::-1]  # Linux sockaddr_l2 expects little-endian BD_ADDR


def pack_sockaddr_l2(address: str, psm: int, addr_type: str = "random") -> bytes:
    """Pack Linux ``struct sockaddr_l2`` for BLE L2CAP CoC."""
    if addr_type not in ("random", "public"):
        raise ValueError(f"addr_type must be 'random' or 'public', got {addr_type!r}")
    bdaddr = _parse_bdaddr_le(address)
    le_type = BDADDR_LE_RANDOM if addr_type == "random" else BDADDR_LE_PUBLIC
    return struct.pack("<HH6sHB", AF_BLUETOOTH, psm, bdaddr, 0, le_type)


class BlueZL2CAPTransport(L2CAPTransport):
    """Native Linux BlueZ SEQPACKET BLE L2CAP CoC transport."""

    def __init__(
        self,
        *,
        address: str,
        addr_type: str = "random",
        psm: int = 130,
        connect_timeout: float = 15.0,
    ) -> None:
        self.address = address
        self.addr_type = addr_type
        self.psm = psm
        self.connect_timeout = connect_timeout
        self._sock: socket.socket | None = None
        self._rx_buffer = bytearray()

    async def connect(self) -> None:
        if not is_bluez_l2cap_supported():
            raise RuntimeError(
                "Native BlueZ L2CAP CoC sockets are only supported on Linux/WSL2 "
                "(Windows WinRT does not expose BLE L2CAP CoC to user-space). "
                "Use '--transport bumble' with a WinUSB dongle on Windows, or run inside WSL2."
            )

        sock = socket.socket(AF_BLUETOOTH, socket.SOCK_SEQPACKET, BTPROTO_L2CAP)
        try:
            sock.setblocking(False)
            # SetupKit encrypts inside CUPairingStream; keep link-layer BT security LOW.
            with contextlib.suppress(OSError):
                sock.setsockopt(SOL_BLUETOOTH, BT_SECURITY, struct.pack("<BB", BT_SECURITY_LOW, 0))

            loop = asyncio.get_running_loop()
            addr_bytes = pack_sockaddr_l2(self.address, self.psm, self.addr_type)

            # Use Python socket.connect on raw sockaddr via ctypes/connect_ex fallback if tuple rejected.
            try:
                await asyncio.wait_for(
                    self._connect_raw(loop, sock, addr_bytes),
                    timeout=self.connect_timeout,
                )
            except Exception:
                sock.close()
                raise
            self._sock = sock
        except Exception:
            with contextlib.suppress(OSError):
                sock.close()
            raise

    async def _connect_raw(
        self,
        loop: asyncio.AbstractEventLoop,
        sock: socket.socket,
        addr_bytes: bytes,
    ) -> None:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        buf = ctypes.create_string_buffer(addr_bytes)
        rc = libc.connect(sock.fileno(), ctypes.byref(buf), len(addr_bytes))
        if rc == 0:
            return
        err = ctypes.get_errno()
        if err != errno.EINPROGRESS:
            raise OSError(err, f"BlueZ L2CAP connect failed: {errno.errorcode.get(err, err)}")

        fut: asyncio.Future[None] = loop.create_future()

        def _on_writable() -> None:
            loop.remove_writer(sock.fileno())
            so_err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if so_err != 0:
                if not fut.done():
                    fut.set_exception(OSError(so_err, f"BlueZ L2CAP connect error: {so_err}"))
            elif not fut.done():
                fut.set_result(None)

        loop.add_writer(sock.fileno(), _on_writable)
        try:
            await fut
        finally:
            loop.remove_writer(sock.fileno())

    async def read_exact(self, n: int) -> bytes:
        if n <= 0:
            return b""
        if self._sock is None:
            raise ConnectionError("BlueZ L2CAP socket is not connected")
        loop = asyncio.get_running_loop()
        while len(self._rx_buffer) < n:
            chunk = await loop.sock_recv(self._sock, max(4096, n - len(self._rx_buffer)))
            if not chunk:
                raise EOFError(
                    f"BlueZ L2CAP socket closed with {len(self._rx_buffer)}/{n} buffered bytes"
                )
            self._rx_buffer.extend(chunk)
        out = bytes(self._rx_buffer[:n])
        del self._rx_buffer[:n]
        return out

    async def write(self, data: bytes) -> None:
        if self._sock is None:
            raise ConnectionError("BlueZ L2CAP socket is not connected")
        loop = asyncio.get_running_loop()
        await loop.sock_sendall(self._sock, data)

    async def close(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None
