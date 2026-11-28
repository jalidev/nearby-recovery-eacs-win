"""Fail-closed configuration and command policy guards.

Ported directly from ``dreampiggy/nearby-recovery-eacs/src/nearby_eacs.m`` and
``src/nearby_basicconfig.m``.
"""

from __future__ import annotations

from typing import Literal

CLIENT_CONFIG: dict[str, object] = {
    "NeRDVersionKey": 2,
    "NeRDSupportsMessaging": True,
    "NeRDSupportsOOBMessaging": True,
}

BASICCONFIG_SUMMARY_KEYS: tuple[str, ...] = (
    "NeRDVersionKey",
    "NeRDIntent",
    "NeRDSupportsMessaging",
    "NeRDSupportsOOBMessaging",
    "NeRDSupportsEACS",
)

EVENT_ID_OSR = "osrEventID"
REQUEST_ID_BASIC_CONFIG = "_bsCf"
EACS_COMMAND_PAYLOAD: dict[str, str] = {"NeRDCommand": "NeRDCommandEACS"}

EXPECTED_NERD_INTENT = "NeRDIntentRecoveryMenu"
NERD_STATE_EACS_SUCCESS = "NeRDStateEACSSuccess"
NERD_STATE_EACS_FAILED = "NeRDStateEACSFailed"


class GuardViolationError(RuntimeError):
    """Raised when a safety invariant or command restriction is violated."""


def _is_strict_int(value: object, expected: int) -> bool:
    return type(value) is int and value == expected


def reviewed_config(config: object) -> bool:
    """Validate that peer BasicConfig matches the exact reviewed 18.6.2 conditions.

    Strict type checks prevent Python's ``bool``-is-``int`` subtlety (e.g.
    ``True == 1``, ``False == 0``) from passing accidentally.
    """
    if not isinstance(config, dict):
        return False
    return (
        config.get("NeRDIntent") == EXPECTED_NERD_INTENT
        and config.get("NeRDSupportsMessaging") is True
        and config.get("NeRDSupportsOOBMessaging") is True
        and _is_strict_int(config.get("NeRDVersionKey"), 2)
        and config.get("NeRDSupportsEACS") is False
    )


def summarize_basic_config(config: object) -> dict[str, str | int | bool]:
    """Extract only whitelisted scalar fields from a BasicConfig dictionary."""
    if not isinstance(config, dict):
        raise GuardViolationError("Unexpected BasicConfig type; expected dict.")
    summary: dict[str, str | int | bool] = {}
    for key in BASICCONFIG_SUMMARY_KEYS:
        if key not in config:
            continue
        value = config[key]
        if isinstance(value, (str, int, bool)):
            summary[key] = value
    return summary


def allowed_message(event_id: object, message: object) -> bool:
    """Return True iff the outgoing application message is strictly single EACS."""
    if event_id != EVENT_ID_OSR:
        return False
    if not isinstance(message, dict):
        return False
    return list(message.keys()) == ["NeRDCommand"] and message["NeRDCommand"] == "NeRDCommandEACS"


class ApplicationCommandPolicy:
    """Enforces fail-closed application command limits per operating mode."""

    def __init__(self, mode: Literal["block_all", "single_eacs"]) -> None:
        if mode not in ("block_all", "single_eacs"):
            raise ValueError(f"Unsupported command policy mode: {mode!r}")
        self.mode: Literal["block_all", "single_eacs"] = mode
        self.config_validated: bool = False
        self.event_registered: bool = False
        self.sent: bool = False

    def mark_config_validated(self, config: object) -> None:
        """Validate and latch BasicConfig; raises GuardViolationError on mismatch."""
        if not reviewed_config(config):
            raise GuardViolationError(
                "Device configuration differs from reviewed conditions; no command sent."
            )
        self.config_validated = True

    def mark_event_registered(self) -> None:
        """Mark local osrEventID receiver as ready."""
        self.event_registered = True

    def check_and_latch_send(self, event_id: object, message: object) -> None:
        """Gate outgoing application events; fails closed on any unexpected state."""
        if self.mode == "block_all":
            raise GuardViolationError("Blocked application event in read-only BasicConfig mode.")
        if not self.config_validated:
            raise GuardViolationError("Blocked application command before BasicConfig validation.")
        if not self.event_registered:
            raise GuardViolationError("Blocked application command before osrEventID registration.")
        if self.sent:
            raise GuardViolationError("Blocked repeated application command; single-shot only.")
        if not allowed_message(event_id, message):
            raise GuardViolationError(
                f"Blocked disallowed application command: event_id={event_id!r}, message={message!r}"
            )
        self.sent = True


def run_guard_selftest() -> None:
    """Execute offline config & command guard self-tests (ported from nearby_eacs.m)."""
    base_config: dict[str, object] = {
        "NeRDIntent": "NeRDIntentRecoveryMenu",
        "NeRDSupportsMessaging": True,
        "NeRDSupportsOOBMessaging": True,
        "NeRDVersionKey": 2,
        "NeRDSupportsEACS": False,
    }
    assert reviewed_config(base_config), "Base reviewed config must pass"
    assert not reviewed_config(None), "None config must fail"
    assert not reviewed_config("invalid"), "Non-dict config must fail"

    for key in list(base_config.keys()):
        missing = dict(base_config)
        del missing[key]
        assert not reviewed_config(missing), f"Config missing {key} must fail"

    wrong_intent = dict(base_config)
    wrong_intent["NeRDIntent"] = "NeRDIntentRecovery"
    assert not reviewed_config(wrong_intent), "NeRDIntentRecovery must fail"

    # Strict bool/int discrimination checks specific to Python
    bool_version = dict(base_config)
    bool_version["NeRDVersionKey"] = True
    assert not reviewed_config(bool_version), "bool version must fail"

    int_messaging = dict(base_config)
    int_messaging["NeRDSupportsMessaging"] = 1
    assert not reviewed_config(int_messaging), "int messaging flag must fail"

    int_eacs = dict(base_config)
    int_eacs["NeRDSupportsEACS"] = 0
    assert not reviewed_config(int_eacs), "int 0 NeRDSupportsEACS must fail"

    true_eacs = dict(base_config)
    true_eacs["NeRDSupportsEACS"] = True
    assert not reviewed_config(true_eacs), "True NeRDSupportsEACS must fail"

    assert allowed_message("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})
    for cmd in ("NeRDCommandRecover", "NeRDCommandReboot", "NeRDOOBCommandSelectSU"):
        assert not allowed_message("osrEventID", {"NeRDCommand": cmd}), f"{cmd} must fail"

    assert not allowed_message("other", {"NeRDCommand": "NeRDCommandEACS"})
    assert not allowed_message(
        "osrEventID", {"NeRDCommand": "NeRDCommandEACS", "extra": True}
    )
