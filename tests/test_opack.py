"""Tests for Apple OPACK binary serialization."""

from __future__ import annotations

from uuid import UUID

import pytest

from nearby_eacs import opack


def test_primitives_and_int_bool_non_collision() -> None:
    samples = [
        None,
        True,
        False,
        -1,
        -42,
        -300,
        -70000,
        -(1 << 40),
        0,
        1,
        39,
        40,
        127,
        128,
        255,
        256,
        65535,
        65536,
        1254122577,
        1 << 40,
        1.5,
        -3.25,
        UUID("17ed160a-81f8-4488-962c-6b1a83eb0081"),
    ]
    for item in samples:
        encoded = opack.pack(item)
        decoded = opack.loads(encoded)
        assert type(decoded) is type(item)
        assert decoded == item

    # Explicit bool vs int preservation inside lists and dicts
    # (note: in Python dicts, key 1 == True so separate dicts test keys vs values).
    seq = [1, True, 0, False, 1, True]
    decoded_seq = opack.loads(opack.pack(seq))
    assert [type(x) for x in decoded_seq] == [int, bool, int, bool, int, bool]
    assert decoded_seq == seq

    d_int_keys = {1: True, 0: False}
    dec_int_keys = opack.loads(opack.pack(d_int_keys))
    assert dec_int_keys[1] is True
    assert dec_int_keys[0] is False

    d_bool_keys = {True: 1, False: 0}
    dec_bool_keys = opack.loads(opack.pack(d_bool_keys))
    assert type(dec_bool_keys[True]) is int and dec_bool_keys[True] == 1
    assert type(dec_bool_keys[False]) is int and dec_bool_keys[False] == 0


def test_strings_and_bytes_all_length_tiers() -> None:
    for length in (0, 1, 32, 33, 255, 256, 70000):
        s = "x" * length
        b = b"\xAB" * length
        assert opack.loads(opack.pack(s)) == s
        assert opack.loads(opack.pack(b)) == b


def test_containers_short_and_endless() -> None:
    short_list = [1, "test", False, None]
    assert opack.loads(opack.pack(short_list)) == short_list

    long_list = [f"item-{i}" for i in range(25)]
    packed_list = opack.pack(long_list)
    assert packed_list[0] == 0xDF
    assert packed_list[-1] == 0x03
    assert opack.loads(packed_list) == long_list

    short_dict = {"a": 12, "b": {"nested": True}}
    assert opack.loads(opack.pack(short_dict)) == short_dict

    long_dict = {f"k{i}": i for i in range(20)}
    packed_dict = opack.pack(long_dict)
    assert packed_dict[0] == 0xEF
    assert packed_dict[-1] == 0x03
    assert opack.loads(packed_dict) == long_dict


def test_backreferences_and_large_table() -> None:
    repeated = ["alpha", "beta", "alpha", "beta"]
    packed = opack.pack(repeated)
    assert packed == b"\xd4\x45alpha\x44beta\xa0\xa1"
    assert opack.loads(packed) == repeated

    # Over 40 distinct multi-byte entries to trigger 0xC1 (>32) extended backrefs
    many = [f"str-{i:03d}" for i in range(50)]
    payload = many + many
    assert opack.loads(opack.pack(payload)) == payload


def test_malformed_opack_rejected() -> None:
    with pytest.raises(opack.OPACKError):
        opack.loads(b"")
    with pytest.raises(opack.OPACKError):
        opack.loads(b"\x45abc")  # truncated 5-byte string
    with pytest.raises(opack.OPACKError):
        opack.loads(b"\x01\x02")  # trailing byte
    with pytest.raises(opack.OPACKError):
        opack.loads(b"\xf0")  # invalid tag
