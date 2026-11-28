"""Optional Google Bumble BLE scanner and L2CAP CoC transport.

Works with USB Bluetooth controllers on Windows via UsbDk (no external dongle
or driver replacement required) or WinUSB (Zadig), and on WSL2/Linux via libusb
without requiring a custom WSL2 Bluetooth kernel.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import ctypes.util
import sys
from pathlib import Path
from typing import Any, Callable, Iterator

from ..ble_adv import APPLE_COMPANY_ID, build_manufacturer_bytes, parse_recovery_fields
from .base import L2CAPTransport, ScanResult, format_scan_record_ndjson


def is_bumble_available() -> bool:
    """Return True if the optional bumble package can be imported."""
    try:
        import bumble  # noqa: F401
        return True
    except ImportError:
        return False


def is_usbdk_installed() -> bool:
    """Return True if the Windows UsbDk filter driver/library appears installed."""
    if sys.platform != "win32":
        return False
    candidates = (
        Path(r"C:\Windows\System32\drivers\UsbDk.sys"),
        Path(r"C:\Windows\System32\UsbDkHelper.dll"),
        Path(r"C:\Program Files\UsbDk Runtime Library\UsbDkHelper.dll"),
        Path(r"C:\Program Files (x86)\UsbDk Runtime Library\UsbDkHelper.dll"),
    )
    if any(p.is_file() for p in candidates):
        return True
    return ctypes.util.find_library("UsbDkHelper") is not None


def _get_loaded_libusb_dll() -> Any:
    """Return the loaded libusb-1.0 ctypes DLL exposing libusb_set_option, if available."""
    try:
        import usb1.libusb1 as libusb_mod

        for attr in ("libusb", "_libusb"):
            dll = getattr(libusb_mod, attr, None)
            if dll is not None and hasattr(dll, "libusb_set_option"):
                return dll
    except ImportError:
        pass
    try:
        import libusb_package

        lib_path = libusb_package.get_library_path()
        if lib_path:
            dll = ctypes.WinDLL(str(lib_path), use_errno=True, use_last_error=True)
            if hasattr(dll, "libusb_set_option"):
                return dll
    except Exception:
        pass
    return None


@contextlib.contextmanager
def _usbdk_context_patch(use_usbdk: bool) -> Iterator[None]:
    """Temporarily enable LIBUSB_OPTION_USE_USBDK on usb1.USBContext.

    Bumble loads ``libusb_package``'s libusb-1.0.26 DLL, which supports UsbDk via
    ``libusb_set_option(ctx, LIBUSB_OPTION_USE_USBDK)`` rather than libusb 1.0.27's
    ``libusb_init_context``. Calling ``libusb_set_option`` immediately after
    ``super().open()`` enables UsbDk without requiring libusb_init_context.
    """
    if not use_usbdk or sys.platform != "win32":
        yield
        return

    import usb1

    original_cls = usb1.USBContext

    class _UsbDkContext(original_cls):  # type: ignore[misc,valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._usbdk_via_set_option = _get_loaded_libusb_dll() is not None
            if not self._usbdk_via_set_option:
                kwargs.setdefault("use_usbdk", True)
            super().__init__(*args, **kwargs)

        def open(self) -> Any:
            ret = super().open()
            if self._usbdk_via_set_option:
                dll = _get_loaded_libusb_dll()
                ctx_p = getattr(self, "_USBContext__context_p", None)
                if dll is not None and ctx_p is not None:
                    set_opt = dll.libusb_set_option
                    set_opt.argtypes = [ctypes.c_void_p, ctypes.c_int]
                    set_opt.restype = ctypes.c_int
                    rc = int(set_opt(ctx_p, usb1.OPTION_USE_USBDK))
                    if rc != 0:
                        usb1.raiseUSBError(rc)
            return ret

    usb1.USBContext = _UsbDkContext
    try:
        yield
    finally:
        usb1.USBContext = original_cls


async def _open_bumble_hci(hci_spec: str, use_usbdk: bool | None) -> Any:
    from bumble.transport import open_transport_or_link

    # Never auto-enable UsbDk: UsbDk 1.0.22 triggers WDF_VIOLATION (0x10d) BSOD
    # on Windows 11 when detaching active BthUSB / Intel AX211 controllers.
    effective_usbdk = bool(use_usbdk) if use_usbdk is not None else False
    try:
        with _usbdk_context_patch(effective_usbdk):
            return await open_transport_or_link(hci_spec)
    except Exception as exc:
        msg = str(exc)
        if sys.platform == "win32" and (
            "LIBUSB_ERROR_NOT_SUPPORTED" in msg or "[-12]" in msg
        ):
            raise RuntimeError(
                "Windows native Bluetooth driver blocked direct USB access "
                "(LIBUSB_ERROR_NOT_SUPPORTED [-12]). Use a dedicated external USB "
                "Bluetooth dongle bound to WinUSB via Zadig, or run under Linux / "
                "Ubuntu VM with BlueZ. (Do NOT use UsbDk 1.0.22 on built-in Windows 11 "
                "Bluetooth controllers as it can trigger a WDF_VIOLATION 0x10d BSOD.)"
            ) from exc
        raise


class BumbleL2CAPTransport(L2CAPTransport):
    """BLE L2CAP Credit-Based Connection (CoC) transport using Google Bumble."""

    def __init__(
        self,
        *,
        address: str,
        addr_type: str = "random",
        psm: int = 130,
        hci_spec: str = "usb:0",
        connect_timeout: float = 15.0,
        use_usbdk: bool | None = None,
    ) -> None:
        self.address = address
        self.addr_type = addr_type
        self.psm = psm
        self.hci_spec = hci_spec
        self.connect_timeout = connect_timeout
        self.use_usbdk = use_usbdk
        self._hci_transport: Any = None
        self._device: Any = None
        self._connection: Any = None
        self._channel: Any = None
        self._rx_buffer = bytearray()
        self._rx_event = asyncio.Event()
        self._closed = False
        self._error: BaseException | None = None

    async def connect(self) -> None:
        try:
            from bumble.device import Device
            from bumble.hci import Address
            from bumble.l2cap import LeCreditBasedChannelSpec
        except ImportError as exc:
            raise RuntimeError(
                "Google Bumble is not installed or unavailable. Install with: pip install bumble"
            ) from exc

        self._hci_transport = await _open_bumble_hci(self.hci_spec, self.use_usbdk)
        try:
            self._device = Device.with_hci(
                "NearbyRecoveryClient",
                Address("F0:F1:F2:F3:F4:F5"),
                self._hci_transport.source,
                self._hci_transport.sink,
            )
            await self._device.power_on()

            target_suffix = "/P" if self.addr_type == "public" else ""
            target_addr = self.address
            if "/" not in target_addr and target_suffix:
                target_addr = f"{target_addr}{target_suffix}"

            self._connection = await asyncio.wait_for(
                self._device.connect(target_addr),
                timeout=self.connect_timeout,
            )

            spec = LeCreditBasedChannelSpec(psm=self.psm)
            self._channel = await asyncio.wait_for(
                self._connection.create_l2cap_channel(spec),
                timeout=self.connect_timeout,
            )
            self._channel.sink = self._on_sdu
            self._channel.on("close", self._on_channel_close)
        except Exception:
            await self.close()
            raise

    def _on_sdu(self, sdu: bytes) -> None:
        if sdu:
            self._rx_buffer.extend(sdu)
            self._rx_event.set()

    def _on_channel_close(self) -> None:
        self._closed = True
        self._rx_event.set()

    async def read_exact(self, n: int) -> bytes:
        if n <= 0:
            return b""
        while len(self._rx_buffer) < n:
            if self._error is not None:
                raise ConnectionError(f"L2CAP channel error: {self._error}") from self._error
            if self._closed:
                raise EOFError(
                    f"Bumble L2CAP channel closed with {len(self._rx_buffer)}/{n} buffered bytes"
                )
            self._rx_event.clear()
            if len(self._rx_buffer) >= n or self._closed or self._error is not None:
                continue
            await self._rx_event.wait()
        chunk = bytes(self._rx_buffer[:n])
        del self._rx_buffer[:n]
        return chunk

    async def write(self, data: bytes) -> None:
        if self._channel is None or self._closed:
            raise ConnectionError("Bumble L2CAP channel is not open")
        self._channel.write(data)
        await asyncio.sleep(0)

    async def close(self) -> None:
        self._closed = True
        self._rx_event.set()
        if self._channel is not None:
            with contextlib.suppress(Exception):
                await self._channel.close()
            self._channel = None
        if self._connection is not None:
            with contextlib.suppress(Exception):
                await self._connection.disconnect()
            self._connection = None
        if self._device is not None:
            with contextlib.suppress(Exception):
                await self._device.power_off()
            self._device = None
        if self._hci_transport is not None:
            with contextlib.suppress(Exception):
                await self._hci_transport.close()
            self._hci_transport = None


async def scan_bumble(
    *,
    hci_spec: str = "usb:0",
    seconds: int = 20,
    show_all: bool = False,
    nerd_only: bool = False,
    use_usbdk: bool | None = None,
    emit_line: Callable[[str], None] = print,
    log_fn: Callable[[str], None] | None = None,
) -> tuple[int, int]:
    """Passively observe BLE advertisements via Google Bumble HCI transport."""
    try:
        from bumble.core import AdvertisingData
        from bumble.device import Device
        from bumble.hci import Address
    except ImportError as exc:
        raise RuntimeError(
            "Google Bumble is not installed. Run: pip install bumble"
        ) from exc

    seen: set[str] = set()
    received = 0
    emitted = 0

    hci_transport = await _open_bumble_hci(hci_spec, use_usbdk)
    device = Device.with_hci(
        "NearbyRecoveryScanner",
        Address("F0:F1:F2:F3:F4:F5"),
        hci_transport.source,
        hci_transport.sink,
    )

    def _on_advertisement(adv: Any) -> None:
        nonlocal received, emitted
        received += 1
        mfg = adv.data.get(AdvertisingData.MANUFACTURER_SPECIFIC_DATA, raw=True)
        raw_mfg = bytes(mfg) if mfg else b""
        is_apple = len(raw_mfg) >= 2 and raw_mfg[0] == 0x4C and raw_mfg[1] == 0x00
        if not show_all and not is_apple:
            return
        fields = parse_recovery_fields(raw_mfg) if is_apple else None
        if nerd_only and fields is None:
            return

        addr_str = str(adv.address).split("/")[0]
        if addr_str in seen:
            return
        seen.add(addr_str)

        addr_type = "public" if adv.address.is_public else "random"
        local_name = str(adv.data.get(AdvertisingData.COMPLETE_LOCAL_NAME) or "")
        service_uuids = [
            str(u)
            for u in (
                adv.data.get(AdvertisingData.COMPLETE_LIST_OF_16_BIT_SERVICE_CLASS_UUIDS)
                or []
            )
        ]
        result = ScanResult(
            address=addr_str,
            address_type=addr_type,
            local_name=local_name,
            rssi=int(getattr(adv, "rssi", 0) or 0),
            apple_manufacturer=is_apple,
            manufacturer_length=len(raw_mfg),
            service_uuids=service_uuids,
            recovery_fields=fields,
        )
        emit_line(format_scan_record_ndjson(result, nerd_only=nerd_only))
        emitted += 1

    try:
        await device.power_on()
        device.on("advertisement", _on_advertisement)
        if log_fn:
            log_fn(f"Observing BLE advertisements via Bumble ({hci_spec}); no connection will be made.")
        await device.start_scanning(active=False)
        await asyncio.sleep(seconds)
        await device.stop_scanning()
    finally:
        with contextlib.suppress(Exception):
            await device.power_off()
        with contextlib.suppress(Exception):
            await hci_transport.close()

    if log_fn:
        log_fn(f"Observation deadline reached; scan stopped. Received={received} emitted={emitted}")
    return received, emitted
