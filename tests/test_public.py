"""Public contract tests for the X3DH prekey exchange."""

from __future__ import annotations

import pytest

from x3dhprekey import (
    bind_ephemeral,
    create_bundle,
    decode_header,
    encode_header,
    finish_exchange,
    open_exchange,
    respond,
    verify_bundle,
    verify_prekeys,
)

MODULUS = 2 ** 127 - 1
IDENTITY_A = 1234567
IDENTITY_B = 2345678
SIGNED_B = 3456789
ONE_TIME_B = 4567890
EPHEMERAL_A = 5678901
SIGNATURE = "a2d9296fbfa0764a28f3fd7a38a9046e32342201cc30dcfbd30b9dd01bff8f1d"
SHARED = bytes.fromhex(
    "75e36be32f4eb1030dd9075b5102e9574478cf60524acfbe4664d8ecc65ded03"
)
AD = bytes.fromhex(
    "8822f5f363174deb8d70ef432c1ab2f84bbdf502c73ead8b367885361d6783ef"
)
ROOT = bytes.fromhex(
    "be34b297b7f16b436af04ab28b615b12b99fcd64471955cd5cfeec38a616a2e2"
)
ROOT_NONE = bytes.fromhex(
    "2985920b34ee3f11ea9176d2ff29b59d9d1ac18bae41a76a96c6bee6b4140b20"
)
HEADER = "x3dh1 ek=52f92fec1c04c0e9e7bbce9155c5dea1 opk=7"


def _bundle(one_time: bool = True):
    if one_time:
        return create_bundle(IDENTITY_B, SIGNED_B, ONE_TIME_B, 7)
    return create_bundle(IDENTITY_B, SIGNED_B)


def _finished(bundle):
    state = open_exchange(IDENTITY_A, bundle)
    state = verify_prekeys(state)
    state = bind_ephemeral(state, EPHEMERAL_A)
    return finish_exchange(state)


def test_public_bundle_signature_and_validation() -> None:
    bundle = _bundle()
    assert bundle["signature"] == SIGNATURE
    assert verify_bundle(bundle) is True
    tampered = dict(bundle)
    tampered["signature"] = "0" * 64
    assert verify_bundle(tampered) is False
    with pytest.raises(ValueError):
        verify_bundle({"identity_public": bundle["identity_public"]})
    with pytest.raises(ValueError):
        create_bundle(IDENTITY_B, SIGNED_B, None, 7)


def test_public_initiator_pipeline_answers() -> None:
    state = open_exchange(IDENTITY_A, _bundle())
    assert state["phase"] == "opened"
    state = verify_prekeys(state)
    assert state["phase"] == "verified"
    state = bind_ephemeral(state, EPHEMERAL_A)
    assert state["phase"] == "bound"
    state = finish_exchange(state)
    assert state["phase"] == "finished"
    assert state["shared"] == SHARED
    assert state["ad"] == AD
    assert state["root"] == ROOT
    assert encode_header(state["header"]) == HEADER


def test_public_responder_agrees() -> None:
    state = _finished(_bundle())
    responder = respond(
        IDENTITY_B,
        SIGNED_B,
        pow(5, IDENTITY_A, MODULUS),
        pow(5, EPHEMERAL_A, MODULUS),
        7,
        ONE_TIME_B,
    )
    assert responder["shared"] == state["shared"] == SHARED
    assert responder["ad"] == state["ad"] == AD
    assert responder["root"] == state["root"] == ROOT
    no_otp = _finished(_bundle(False))
    no_otp_resp = respond(
        IDENTITY_B,
        SIGNED_B,
        pow(5, IDENTITY_A, MODULUS),
        pow(5, EPHEMERAL_A, MODULUS),
        0,
    )
    assert no_otp_resp["root"] == no_otp["root"] == ROOT_NONE


def test_public_header_text_is_canonical() -> None:
    header = decode_header(HEADER)
    assert header["opk_id"] == 7
    assert header["ephemeral_public"] == int(HEADER[9:41], 16)
    assert encode_header(header) == HEADER
    for bad in (
        HEADER.replace("opk=7", "opk=07"),
        HEADER.replace("opk=7", "opk=-1"),
        HEADER.replace("ek=52f9", "EK=52f9"),
        HEADER + " ",
    ):
        with pytest.raises(ValueError):
            decode_header(bad)


def test_public_stages_are_ordered() -> None:
    bundle = _bundle()
    state = open_exchange(IDENTITY_A, bundle)
    with pytest.raises(ValueError):
        bind_ephemeral(state, EPHEMERAL_A)
    with pytest.raises(ValueError):
        finish_exchange(state)
    state = verify_prekeys(state)
    with pytest.raises(ValueError):
        finish_exchange(state)
    forged = dict(state["bundle"])
    forged["signature"] = "f" * 64
    forged_state = dict(state)
    forged_state["bundle"] = forged
    with pytest.raises(ValueError):
        verify_prekeys(forged_state)
    bound = bind_ephemeral(state, EPHEMERAL_A)
    with pytest.raises(ValueError):
        bind_ephemeral(bound, EPHEMERAL_A)