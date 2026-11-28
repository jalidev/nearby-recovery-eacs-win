"""Unit and smoke tests for the Tkinter desktop GUI."""

from __future__ import annotations

import json
import tkinter as tk

import pytest

from nearby_eacs.gui import (
    NearbyRecoveryApp,
    compute_eacs_button_enabled,
    parse_ndjson_scan_row,
)


def test_parse_ndjson_scan_row_variants() -> None:
    nerd_line = json.dumps(
        {
            "observation": "osrecovery_candidate_identity_unconfirmed",
            "identifier": "AA:BB:CC:DD:EE:FF",
            "addressType": "random",
            "localName": "iPad",
            "rssi": -48,
            "appleManufacturer": True,
            "manufacturerLength": 7,
            "serviceUUIDs": [],
            "nearbyActionType": 37,
            "nearbyActionFlags": 0x40,
            "nearbyActionLength": 3,
        }
    )
    row = parse_ndjson_scan_row(nerd_line)
    assert row == ("AA:BB:CC:DD:EE:FF", "random", "-48", "Yes", "0x25 (flags=0x40)", "iPad", "7")

    plain_line = json.dumps(
        {
            "observation": "advertisement_only_not_recovery_identification",
            "identifier": "11:22:33:44:55:66",
            "addressType": "public",
            "localName": "",
            "rssi": -72,
            "appleManufacturer": False,
            "manufacturerLength": 12,
            "serviceUUIDs": [],
        }
    )
    row2 = parse_ndjson_scan_row(plain_line)
    assert row2 == ("11:22:33:44:55:66", "public", "-72", "No", "-", "", "12")


def test_compute_eacs_button_enabled() -> None:
    assert compute_eacs_button_enabled(False, False) is False
    assert compute_eacs_button_enabled(False, True) is False
    assert compute_eacs_button_enabled(True, True) is False
    assert compute_eacs_button_enabled(True, False) is True


def test_gui_smoke_and_offline_callbacks() -> None:
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")

    root.withdraw()
    app = NearbyRecoveryApp(root)
    try:
        root.update_idletasks()
        assert str(app.btn_eacs_execute.cget("state")) == "disabled"

        app.eacs_ack_var.set(True)
        app._sync_control_states()
        assert str(app.btn_eacs_execute.cget("state")) == "normal"

        app.eacs_ack_var.set(False)
        app._sync_control_states()
        assert str(app.btn_eacs_execute.cget("state")) == "disabled"

        app._run_parser_test()
        app._run_guard_test()
        app._run_env_check()

        sample_line = json.dumps(
            {
                "identifier": "AA:BB:CC:DD:EE:FF",
                "addressType": "random",
                "rssi": -50,
                "appleManufacturer": True,
                "manufacturerLength": 7,
                "localName": "",
                "nearbyActionType": 37,
                "nearbyActionFlags": 0x40,
                "nearbyActionLength": 3,
            }
        )
        app._upsert_probe_row(sample_line)
        assert len(app.probe_tree.get_children()) == 1

        log_contents = app.log_text.get("1.0", "end")
        assert "8 parser boundary/filter cases passed" in log_contents
        assert "Offline config/command guard tests passed" in log_contents
        assert "Environment check" in log_contents
    finally:
        app.on_close()
