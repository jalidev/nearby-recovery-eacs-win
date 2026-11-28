"""Unit tests for Windows UsbDk context hook and detection."""

from __future__ import annotations

import sys

import pytest
import usb1

import nearby_eacs.transports.bumble_l2cap as bumble_mod
from nearby_eacs.transports.bumble_l2cap import _usbdk_context_patch, is_usbdk_installed


class _FakeSetOptionFunc:
    def __init__(self, rc: int = 0) -> None:
        self.rc = rc
        self.argtypes = None
        self.restype = None
        self.calls: list[tuple[object, int]] = []

    def __call__(self, ctx_p: object, option: int) -> int:
        self.calls.append((ctx_p, option))
        return self.rc


class _FakeDll:
    def __init__(self, rc: int = 0) -> None:
        self.libusb_set_option = _FakeSetOptionFunc(rc=rc)


class _FakeUSBContext:
    def __init__(self, *args, **kwargs) -> None:
        self.args = args
        self.kwargs = kwargs
        self._USBContext__context_p = 0x1234

    def open(self):
        return self


def test_is_usbdk_installed_returns_bool() -> None:
    assert isinstance(is_usbdk_installed(), bool)


def test_usbdk_context_patch_calls_libusb_set_option_and_restores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_dll = _FakeDll(rc=0)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(usb1, "USBContext", _FakeUSBContext)
    monkeypatch.setattr(bumble_mod, "_get_loaded_libusb_dll", lambda: fake_dll)

    with _usbdk_context_patch(True):
        assert usb1.USBContext is not _FakeUSBContext
        ctx = usb1.USBContext()
        assert "use_usbdk" not in ctx.kwargs
        ctx.open()
        assert fake_dll.libusb_set_option.calls == [(0x1234, usb1.OPTION_USE_USBDK)]

    assert usb1.USBContext is _FakeUSBContext


def test_usbdk_context_patch_falls_back_when_no_set_option(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(usb1, "USBContext", _FakeUSBContext)
    monkeypatch.setattr(bumble_mod, "_get_loaded_libusb_dll", lambda: None)

    with _usbdk_context_patch(True):
        ctx = usb1.USBContext()
        assert ctx.kwargs.get("use_usbdk") is True

    assert usb1.USBContext is _FakeUSBContext


def test_usbdk_context_patch_restores_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(usb1, "USBContext", _FakeUSBContext)

    with pytest.raises(RuntimeError, match="boom"):
        with _usbdk_context_patch(True):
            raise RuntimeError("boom")

    assert usb1.USBContext is _FakeUSBContext


def test_usbdk_context_patch_noop_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(usb1, "USBContext", _FakeUSBContext)

    with _usbdk_context_patch(False):
        assert usb1.USBContext is _FakeUSBContext
        ctx = usb1.USBContext()
        assert "use_usbdk" not in ctx.kwargs
