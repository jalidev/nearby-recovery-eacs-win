"""Tests for fail-closed BasicConfig and EACS command policy guards."""

from __future__ import annotations

import pytest

from nearby_eacs.guards import (
    ApplicationCommandPolicy,
    GuardViolationError,
    allowed_message,
    reviewed_config,
    run_guard_selftest,
    summarize_basic_config,
)


def _valid_config() -> dict[str, object]:
    return {
        "NeRDIntent": "NeRDIntentRecoveryMenu",
        "NeRDSupportsMessaging": True,
        "NeRDSupportsOOBMessaging": True,
        "NeRDVersionKey": 2,
        "NeRDSupportsEACS": False,
        "ExtraIgnored": "secret",
    }


def test_guard_selftest_suite() -> None:
    run_guard_selftest()


def test_summarize_basic_config_whitelist() -> None:
    summary = summarize_basic_config(_valid_config())
    assert set(summary.keys()) == {
        "NeRDIntent",
        "NeRDSupportsMessaging",
        "NeRDSupportsOOBMessaging",
        "NeRDVersionKey",
        "NeRDSupportsEACS",
    }
    assert "ExtraIgnored" not in summary


def test_policy_block_all_mode() -> None:
    policy = ApplicationCommandPolicy("block_all")
    policy.mark_config_validated(_valid_config())
    policy.mark_event_registered()
    with pytest.raises(GuardViolationError):
        policy.check_and_latch_send("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})


def test_policy_single_eacs_latch_and_rejections() -> None:
    policy = ApplicationCommandPolicy("single_eacs")
    with pytest.raises(GuardViolationError):
        policy.check_and_latch_send("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})

    policy.mark_config_validated(_valid_config())
    with pytest.raises(GuardViolationError):
        policy.check_and_latch_send("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})

    policy.mark_event_registered()
    with pytest.raises(GuardViolationError):
        policy.check_and_latch_send("osrEventID", {"NeRDCommand": "NeRDCommandRecover"})

    # First valid EACS send succeeds and latches
    policy.check_and_latch_send("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})
    assert policy.sent is True

    # Duplicate send is blocked
    with pytest.raises(GuardViolationError):
        policy.check_and_latch_send("osrEventID", {"NeRDCommand": "NeRDCommandEACS"})

    assert reviewed_config(_valid_config()) is True
    assert allowed_message("osrEventID", {"NeRDCommand": "NeRDCommandEACS"}) is True
