"""Command-line interface for Nearby Recovery BLE observation, BasicConfig, and EACS."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import platform
import plistlib
import re
import sys
from typing import Awaitable, Callable, Sequence

from . import __version__
from .ble_adv import run_parser_selftest
from .guards import (
    ApplicationCommandPolicy,
    CLIENT_CONFIG,
    EACS_COMMAND_PAYLOAD,
    EVENT_ID_OSR,
    GuardViolationError,
    NERD_STATE_EACS_FAILED,
    NERD_STATE_EACS_SUCCESS,
    REQUEST_ID_BASIC_CONFIG,
    run_guard_selftest,
    summarize_basic_config,
)
from .pair_setup import PairSetupError, validate_six_digit_pin
from .sk_connection import DEFAULT_BLE_PSM, SKConnectionClient, SKConnectionError, SKEnvelopeKeys
from .transports.base import L2CAPTransport
from .transports.bluez_l2cap import BlueZL2CAPTransport, is_bluez_l2cap_supported
from .transports.bumble_l2cap import (
    BumbleL2CAPTransport,
    is_bumble_available,
    is_usbdk_installed,
    scan_bumble,
)
from .transports.winrt_bleak import scan_bleak

HARD_DEADLINE_SECONDS = 120.0
_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?:/[PRpr])?$")


def _stderr(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _validate_ble_address(address: str) -> str:
    clean = address.strip()
    if not _MAC_RE.match(clean):
        raise ValueError(
            f"Invalid BLE MAC address {address!r}; expected AA:BB:CC:DD:EE:FF"
        )
    return clean


def _build_l2cap_transport(
    *,
    transport_name: str,
    address: str,
    addr_type: str,
    psm: int,
    hci_spec: str,
    use_usbdk: bool | None = None,
) -> L2CAPTransport:
    if transport_name == "bumble":
        return BumbleL2CAPTransport(
            address=address,
            addr_type=addr_type,
            psm=psm,
            hci_spec=hci_spec,
            use_usbdk=use_usbdk,
        )
    if transport_name == "bluez":
        return BlueZL2CAPTransport(
            address=address,
            addr_type=addr_type,
            psm=psm,
        )
    raise ValueError(f"Unsupported L2CAP transport: {transport_name!r}")


async def _prompt_six_digit_pin() -> str:
    code = await asyncio.to_thread(
        getpass.getpass,
        "Enter the six-digit code displayed on the specified device: ",
    )
    return validate_six_digit_pin(code)


async def run_auth_probe_flow(
    transport: L2CAPTransport,
    *,
    hold_seconds: float = 20.0,
    verbose: bool = False,
    log_fn: Callable[[str], None] = _stderr,
) -> int:
    """Connect, send Pair-Setup M1, verify M2 challenge, hold briefly without submitting PIN."""
    policy = ApplicationCommandPolicy("block_all")
    client = SKConnectionClient(
        transport,
        policy,
        verbose=verbose,
        log_fn=log_fn,
    )
    await transport.connect()
    try:
        challenge = await client.run_auth_probe()
        log_fn(
            f"Authentication challenge reached (salt={len(challenge.salt)}B, "
            f"pubkey={len(challenge.server_public_key)}B). "
            f"No pairing code will be submitted. Observe the intended device screen now; "
            f"disconnecting in {hold_seconds:.0f} seconds."
        )
        if hold_seconds > 0:
            await asyncio.sleep(hold_seconds)
        log_fn("Authentication-only probe finished without submitting a code.")
        return 0
    finally:
        await transport.close()


async def run_basicconfig_read_flow(
    transport: L2CAPTransport,
    *,
    pin_provider: Callable[[], Awaitable[str]],
    envelope_keys: SKEnvelopeKeys | None = None,
    verbose: bool = False,
    log_fn: Callable[[str], None] = _stderr,
) -> dict[str, str | int | bool]:
    """Pair once via transient Pair-Setup, fetch BasicConfig, return whitelisted summary."""
    policy = ApplicationCommandPolicy("block_all")
    client = SKConnectionClient(
        transport,
        policy,
        envelope_keys=envelope_keys,
        verbose=verbose,
        log_fn=log_fn,
    )
    await transport.connect()
    try:
        await client.pair_setup(pin_provider)
        log_fn("Pairing succeeded; waiting only for BasicConfig.")
        raw_config = await client.send_request(REQUEST_ID_BASIC_CONFIG, dict(CLIENT_CONFIG))
        if verbose:
            log_fn(f"[verbose] Raw BasicConfig keys: {list(raw_config.keys())!r}")
        summary = summarize_basic_config(raw_config)
        log_fn("BasicConfig received; disconnecting immediately.")
        return summary
    finally:
        await transport.close()


async def run_eacs_flow(
    transport: L2CAPTransport,
    *,
    pin_provider: Callable[[], Awaitable[str]],
    envelope_keys: SKEnvelopeKeys | None = None,
    grace_seconds: float = 3.0,
    verbose: bool = False,
    log_fn: Callable[[str], None] = _stderr,
) -> tuple[dict[str, str | int | bool], str]:
    """Execute one fail-closed EACS session: Pair-Setup -> BasicConfig guard -> one EACS event."""
    policy = ApplicationCommandPolicy("single_eacs")
    client = SKConnectionClient(
        transport,
        policy,
        envelope_keys=envelope_keys,
        verbose=verbose,
        log_fn=log_fn,
    )
    await transport.connect()
    try:
        await client.pair_setup(pin_provider)
        log_fn("Pairing succeeded; validating BasicConfig before the authorized erase.")
        raw_config = await client.send_request(REQUEST_ID_BASIC_CONFIG, dict(CLIENT_CONFIG))
        if verbose:
            log_fn(f"[verbose] Raw BasicConfig: {raw_config!r}")
        policy.mark_config_validated(raw_config)
        summary = summarize_basic_config(raw_config)
        policy.mark_event_registered()

        log_fn("Submitting ONE experimental EACS command. No retry or recovery fallback.")
        await client.send_event(EVENT_ID_OSR, dict(EACS_COMMAND_PAYLOAD))
        log_fn("EACS transport accepted; waiting for device status, not proof of erase.")

        while True:
            event_id, payload = await client.receive_next_event()
            if event_id != EVENT_ID_OSR:
                if verbose:
                    log_fn(f"[verbose] Ignoring unrelated event {event_id!r}")
                continue
            state = payload.get("NeRDState")
            if not isinstance(state, str):
                continue
            log_fn(f"Device state: {state}")
            if state == NERD_STATE_EACS_SUCCESS:
                if grace_seconds > 0:
                    await asyncio.sleep(grace_seconds)
                log_fn("Device reports EACS marking success. Verify erase and OS version after reboot.")
                return summary, state
            if state == NERD_STATE_EACS_FAILED:
                raise SKConnectionError("Device reports EACS failed. No fallback command sent.")
            raise SKConnectionError(
                f"Unexpected device state {state!r}; stopping without further commands."
            )
    finally:
        await transport.close()


def _cmd_env_check() -> int:
    def _has_mod(name: str) -> bool:
        try:
            __import__(name)
            return True
        except ImportError:
            return False

    info = {
        "version": __version__,
        "platform": sys.platform,
        "system": platform.system(),
        "release": platform.release(),
        "python": platform.python_version(),
        "modules": {
            "cryptography": _has_mod("cryptography"),
            "srptools": _has_mod("srptools"),
            "bleak": _has_mod("bleak"),
            "bumble": is_bumble_available(),
            "pytest": _has_mod("pytest"),
        },
        "transports": {
            "bleak_scan": _has_mod("bleak"),
            "bumble_l2cap": is_bumble_available(),
            "usbdk_installed": is_usbdk_installed(),
            "bluez_l2cap": is_bluez_l2cap_supported(),
        },
        "notes": (
            "Windows WinRT supports passive BLE scanning via bleak, but does not expose "
            "BLE L2CAP CoC (PSM 130) to user-space. Use --transport bumble with a WinUSB "
            "dongle or run inside Linux/WSL2 with BlueZ or Bumble."
            if sys.platform == "win32"
            else "Running on non-Windows platform."
        ),
    }
    print(json.dumps(info, indent=2))
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    if args.test_parser:
        count = run_parser_selftest()
        print(f"{count} parser boundary/filter cases passed; Bluetooth not initialized.")
        return 0
    if args.check or not args.scan:
        print("Build OK. Observation-only prototype. Bluetooth has NOT been initialized.")
        print("Usage: nearby-eacs probe --scan [--seconds 1..120] [--all | --nerd] [--transport bleak|bumble]")
        return 0
    if args.all and args.nerd:
        _stderr("Choose at most one of --all or --nerd.")
        return 2
    if not 1 <= args.seconds <= 120:
        _stderr("seconds must be 1..120.")
        return 2

    if args.transport == "bleak":
        asyncio.run(
            scan_bleak(
                seconds=args.seconds,
                show_all=args.all,
                nerd_only=args.nerd,
                emit_line=lambda line: print(line, flush=True),
                log_fn=_stderr,
            )
        )
        return 0
    if args.transport == "bumble":
        asyncio.run(
            scan_bumble(
                hci_spec=args.hci,
                seconds=args.seconds,
                show_all=args.all,
                nerd_only=args.nerd,
                use_usbdk=args.use_usbdk,
                emit_line=lambda line: print(line, flush=True),
                log_fn=_stderr,
            )
        )
        return 0
    _stderr(f"Unsupported probe transport: {args.transport}")
    return 2


def _check_transport_prereqs(transport_name: str) -> bool:
    import cryptography  # noqa: F401
    import srptools  # noqa: F401

    if transport_name == "bumble":
        return is_bumble_available()
    if transport_name == "bluez":
        return is_bluez_l2cap_supported()
    return False


def _cmd_basicconfig(args: argparse.Namespace) -> int:
    if args.check or (not args.auth_probe and not args.read):
        bumble_ok = is_bumble_available()
        bluez_ok = is_bluez_l2cap_supported()
        print("crypto_opack_tlv8: OK")
        print(f"transport_bumble: {'AVAILABLE' if bumble_ok else 'MISSING'}")
        if sys.platform == "win32":
            print(f"windows_usbdk: {'INSTALLED' if is_usbdk_installed() else 'NOT_INSTALLED'}")
        print(f"transport_bluez_l2cap: {'AVAILABLE' if bluez_ok else 'UNAVAILABLE_ON_THIS_OS'}")
        print("Metadata only; no transport opened, scan, or connection performed.")
        return 0

    if args.auth_probe and args.read:
        _stderr("Specify either --auth-probe or --read, not both.")
        return 2

    try:
        keys = SKEnvelopeKeys.parse(args.sk_keys) if args.sk_keys else None
        target = _validate_ble_address(args.auth_probe or args.read)
    except ValueError as exc:
        _stderr(str(exc))
        return 2

    if args.read and not sys.stdin.isatty():
        _stderr("Interactive terminal required for pairing code.")
        return 2

    if not _check_transport_prereqs(args.transport):
        _stderr(
            f"Requested transport {args.transport!r} is unavailable on {sys.platform}. "
            "Run 'env-check' for details."
        )
        return 1

    transport = _build_l2cap_transport(
        transport_name=args.transport,
        address=target,
        addr_type=args.addr_type,
        psm=args.psm,
        hci_spec=args.hci,
        use_usbdk=args.use_usbdk,
    )

    try:
        if args.auth_probe:
            _stderr(
                f"Connecting only to explicitly selected address {target} (PSM {args.psm}). "
                "No automatic device selection."
            )
            return asyncio.run(
                asyncio.wait_for(
                    run_auth_probe_flow(
                        transport,
                        hold_seconds=args.hold,
                        verbose=args.verbose,
                    ),
                    timeout=HARD_DEADLINE_SECONDS,
                )
            )

        _stderr(
            f"Connecting only to explicitly selected address {target} (PSM {args.psm}). "
            "No automatic device selection."
        )
        summary = asyncio.run(
            asyncio.wait_for(
                run_basicconfig_read_flow(
                    transport,
                    pin_provider=_prompt_six_digit_pin,
                    envelope_keys=keys,
                    verbose=args.verbose,
                ),
                timeout=HARD_DEADLINE_SECONDS,
            )
        )
        xml_bytes = plistlib.dumps(summary, fmt=plistlib.FMT_XML, sort_keys=True)
        sys.stdout.buffer.write(xml_bytes)
        sys.stdout.buffer.flush()
        return 0
    except asyncio.TimeoutError:
        _stderr("Deadline reached; disconnecting.")
        return 1
    except (ValueError, PairSetupError, GuardViolationError, SKConnectionError, OSError, EOFError, RuntimeError) as exc:
        _stderr(f"BasicConfig failed: {exc}")
        return 1


def _cmd_eacs(args: argparse.Namespace) -> int:
    if args.selftest:
        run_guard_selftest()
        print("Offline config/command guard tests passed; no Bluetooth transport initialized.")
        return 0

    if args.check or not args.execute_eacs:
        bumble_ok = is_bumble_available()
        bluez_ok = is_bluez_l2cap_supported()
        print("crypto_opack_tlv8_guards: OK")
        print(f"transport_bumble: {'AVAILABLE' if bumble_ok else 'MISSING'}")
        if sys.platform == "win32":
            print(f"windows_usbdk: {'INSTALLED' if is_usbdk_installed() else 'NOT_INSTALLED'}")
        print(f"transport_bluez_l2cap: {'AVAILABLE' if bluez_ok else 'UNAVAILABLE_ON_THIS_OS'}")
        print("Metadata only; no transport opened, scan, or connection performed.")
        return 0

    if not args.ack_unsupported_erase:
        _stderr("Refusing EACS execution without explicit --ack-unsupported-erase flag.")
        return 2

    try:
        keys = SKEnvelopeKeys.parse(args.sk_keys) if args.sk_keys else None
        target = _validate_ble_address(args.execute_eacs)
    except ValueError as exc:
        _stderr(str(exc))
        return 2

    if not sys.stdin.isatty():
        _stderr("Interactive terminal required for pairing code.")
        return 2

    if not _check_transport_prereqs(args.transport):
        _stderr(
            f"Requested transport {args.transport!r} is unavailable on {sys.platform}. "
            "Run 'env-check' for details."
        )
        return 1

    transport = _build_l2cap_transport(
        transport_name=args.transport,
        address=target,
        addr_type=args.addr_type,
        psm=args.psm,
        hci_spec=args.hci,
        use_usbdk=args.use_usbdk,
    )

    _stderr(
        f"Connecting only to explicitly selected address {target} (PSM {args.psm}). "
        "No automatic device selection."
    )
    try:
        summary, _ = asyncio.run(
            asyncio.wait_for(
                run_eacs_flow(
                    transport,
                    pin_provider=_prompt_six_digit_pin,
                    envelope_keys=keys,
                    verbose=args.verbose,
                ),
                timeout=HARD_DEADLINE_SECONDS,
            )
        )
        xml_bytes = plistlib.dumps(summary, fmt=plistlib.FMT_XML, sort_keys=True)
        sys.stdout.buffer.write(xml_bytes)
        sys.stdout.buffer.flush()
        return 0
    except asyncio.TimeoutError:
        _stderr("Deadline reached; disconnecting. Timeout does NOT prove command was not executed; do NOT retry.")
        return 1
    except (ValueError, PairSetupError, GuardViolationError, SKConnectionError, OSError, EOFError, RuntimeError) as exc:
        _stderr(f"EACS aborted: {exc}")
        return 1


def _add_usbdk_flags(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument(
        "--use-usbdk",
        dest="use_usbdk",
        action="store_true",
        default=None,
        help="Force Windows UsbDk backend for Bumble USB transport.",
    )
    grp.add_argument(
        "--no-usbdk",
        dest="use_usbdk",
        action="store_false",
        default=None,
        help="Disable UsbDk backend even if installed (use WinUSB directly).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nearby-eacs",
        description="Cross-platform Apple Nearby Recovery (SetupKit/NeRD) research prototype.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("env-check", help="Print read-only local environment and transport availability.")

    p_probe = sub.add_parser("probe", help="Passive BLE advertisement observer (no connection).")
    p_probe.add_argument("--check", action="store_true", help="Print status without initializing Bluetooth.")
    p_probe.add_argument("--test-parser", action="store_true", help="Run 8 offline parser test vectors.")
    p_probe.add_argument("--scan", action="store_true", help="Passively scan BLE advertisements.")
    p_probe.add_argument("--seconds", type=int, default=20, help="Scan duration 1..120 seconds.")
    p_probe.add_argument("--all", action="store_true", help="Emit all BLE advertisements.")
    p_probe.add_argument("--nerd", action="store_true", help="Emit only Nearby Recovery (0x25) candidates.")
    p_probe.add_argument("--transport", choices=("bleak", "bumble"), default="bleak")
    p_probe.add_argument("--hci", default="usb:0", help="Bumble HCI spec when --transport bumble.")
    _add_usbdk_flags(p_probe)

    p_bc = sub.add_parser("basicconfig", help="Read-only auth probe or BasicConfig exchange.")
    p_bc.add_argument("--check", action="store_true", help="Offline dependency/transport check.")
    p_bc.add_argument("--auth-probe", metavar="ADDRESS", help="Reach pairing prompt without submitting PIN.")
    p_bc.add_argument("--read", metavar="ADDRESS", help="Pair once, read BasicConfig, and disconnect.")
    p_bc.add_argument("--addr-type", choices=("random", "public"), default="random")
    p_bc.add_argument("--psm", type=int, default=DEFAULT_BLE_PSM)
    p_bc.add_argument("--transport", choices=("bumble", "bluez"), default="bumble")
    p_bc.add_argument("--hci", default="usb:0")
    p_bc.add_argument("--hold", type=float, default=20.0, help="Seconds to hold auth-probe screen.")
    p_bc.add_argument("--sk-keys", help="Override SKConnection envelope keys as body,id,type,xid.")
    p_bc.add_argument("--verbose", action="store_true")
    _add_usbdk_flags(p_bc)

    p_eacs = sub.add_parser("eacs", help="Fail-closed single-shot experimental EACS client.")
    p_eacs.add_argument("--check", action="store_true", help="Offline dependency/transport check.")
    p_eacs.add_argument("--selftest", action="store_true", help="Run offline config/command guard tests.")
    p_eacs.add_argument("--execute-eacs", metavar="ADDRESS", help="Execute one EACS command on target.")
    p_eacs.add_argument(
        "--ack-unsupported-erase",
        action="store_true",
        help="Explicitly acknowledge destructive unsupported erase risk.",
    )
    p_eacs.add_argument("--addr-type", choices=("random", "public"), default="random")
    p_eacs.add_argument("--psm", type=int, default=DEFAULT_BLE_PSM)
    p_eacs.add_argument("--transport", choices=("bumble", "bluez"), default="bumble")
    p_eacs.add_argument("--hci", default="usb:0")
    p_eacs.add_argument("--sk-keys", help="Override SKConnection envelope keys as body,id,type,xid.")
    p_eacs.add_argument("--verbose", action="store_true")
    _add_usbdk_flags(p_eacs)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "env-check":
        return _cmd_env_check()
    if args.command == "probe":
        return _cmd_probe(args)
    if args.command == "basicconfig":
        return _cmd_basicconfig(args)
    if args.command == "eacs":
        return _cmd_eacs(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
