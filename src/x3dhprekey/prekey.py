"""X3DH style prekey bundling, verification and session setup.

A bundle carries an identity key, a signed prekey and an optional one-time
prekey.  The signature binds the signed prekey to the identity, and the
initiator runs four Diffie-Hellman combinations (identity/signed, ephemeral/
identity, ephemeral/signed and ephemeral/one-time) before deriving an
associated data value and a root key.  The staged side is opened -> verified
-> bound -> finished, and a bundle that fails verification cannot be bound.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_MODULUS = 2 ** 127 - 1
_GENERATOR = 5
_KEY_LEN = 16
_MAX_OPK_ID = 2 ** 32 - 1
_BUNDLE_KEYS = frozenset(
    ("identity_public", "signed_prekey_public", "one_time_public", "opk_id", "signature")
)
_HEADER_TEXT = re.compile(r"^x3dh1 ek=([0-9a-f]{32}) opk=(0|[1-9][0-9]*)\Z")


def _digest(data):
    return hashlib.sha256(data).digest()


def _key_bytes(value):
    return value.to_bytes(_KEY_LEN, "big")


def _check_public(value):
    if type(value) is not int:
        raise ValueError("invalid key")
    if not (2 <= value < _MODULUS):
        raise ValueError("invalid key")
    return value


def _signature(identity_public, signed_prekey_public):
    return hmac.new(
        _key_bytes(identity_public),
        b"x3dh-spk|" + _key_bytes(signed_prekey_public),
        hashlib.sha256,
    ).hexdigest()


def create_bundle(identity_private, signed_prekey_private, one_time_private=None, opk_id=None):
    """Build a public bundle and its prekey signature."""
    if type(identity_private) is not int or not (1 <= identity_private < _MODULUS - 1):
        raise ValueError("invalid key")
    if type(signed_prekey_private) is not int or not (1 <= signed_prekey_private < _MODULUS - 1):
        raise ValueError("invalid key")
    identity_public = pow(_GENERATOR, identity_private, _MODULUS)
    signed_public = pow(_GENERATOR, signed_prekey_private, _MODULUS)
    if one_time_private is None:
        if opk_id is not None:
            raise ValueError("invalid one-time prekey")
        one_time_public = None
        stored_id = None
    else:
        if type(one_time_private) is not int or not (1 <= one_time_private < _MODULUS - 1):
            raise ValueError("invalid one-time prekey")
        if type(opk_id) is not int or not (1 <= opk_id <= _MAX_OPK_ID):
            raise ValueError("invalid one-time prekey")
        one_time_public = pow(_GENERATOR, one_time_private, _MODULUS)
        stored_id = opk_id
    return {
        "identity_public": identity_public,
        "signed_prekey_public": signed_public,
        "one_time_public": one_time_public,
        "opk_id": stored_id,
        "signature": _signature(identity_public, signed_public),
    }


def verify_bundle(bundle):
    """Structurally validate a bundle and check its prekey signature."""
    if not isinstance(bundle, dict) or frozenset(bundle) != _BUNDLE_KEYS:
        raise ValueError("invalid bundle")
    identity = _check_public(bundle["identity_public"])
    signed = _check_public(bundle["signed_prekey_public"])
    one_time = bundle["one_time_public"]
    opk_id = bundle["opk_id"]
    if one_time is None:
        if opk_id is not None:
            raise ValueError("invalid bundle")
    else:
        _check_public(one_time)
        if type(opk_id) is not int or not (1 <= opk_id <= _MAX_OPK_ID):
            raise ValueError("invalid bundle")
    signature = bundle["signature"]
    if (
        not isinstance(signature, str)
        or len(signature) != 64
        or any(c not in "0123456789abcdef" for c in signature)
    ):
        raise ValueError("invalid bundle")
    expected = _signature(identity, signed)
    return hmac.compare_digest(signature, expected)


def open_exchange(identity_private, bundle):
    """Stage 1: park a verified request for one bundle."""
    if type(identity_private) is not int or not (1 <= identity_private < _MODULUS - 1):
        raise ValueError("invalid key")
    if not verify_bundle(bundle):
        raise ValueError("invalid bundle")
    return {
        "phase": "opened",
        "identity_private": identity_private,
        "identity_public": pow(_GENERATOR, identity_private, _MODULUS),
        "bundle": dict(bundle),
        "ephemeral_private": None,
        "shared": None,
        "ad": None,
        "header": None,
        "root": None,
    }


def verify_prekeys(state):
    """Stage 2: re-check the parked bundle before any DH happens."""
    if state.get("phase") != "opened":
        raise ValueError("bad phase")
    if not verify_bundle(state["bundle"]):
        raise ValueError("invalid bundle")
    verified = dict(state)
    verified["bundle"] = dict(state["bundle"])
    verified["phase"] = "verified"
    return verified


def bind_ephemeral(state, ephemeral_private):
    """Stage 3: run the DH combinations and build the header."""
    if state.get("phase") != "verified":
        raise ValueError("bad phase")
    if type(ephemeral_private) is not int or not (1 <= ephemeral_private < _MODULUS - 1):
        raise ValueError("invalid key")
    bundle = state["bundle"]
    ephemeral_public = pow(_GENERATOR, ephemeral_private, _MODULUS)
    dh1 = pow(bundle["signed_prekey_public"], state["identity_private"], _MODULUS)
    dh2 = pow(bundle["identity_public"], ephemeral_private, _MODULUS)
    dh3 = pow(bundle["signed_prekey_public"], ephemeral_private, _MODULUS)
    material = b"x3dh-shared|" + _key_bytes(dh1) + _key_bytes(dh2) + _key_bytes(dh3)
    if bundle["one_time_public"] is not None:
        dh4 = pow(bundle["one_time_public"], ephemeral_private, _MODULUS)
        material += _key_bytes(dh4)
    shared = _digest(material)
    ad = _digest(
        b"x3dh-ad|" + _key_bytes(state["identity_public"]) + _key_bytes(bundle["identity_public"])
    )
    bound = dict(state)
    bound["ephemeral_private"] = ephemeral_private
    bound["ephemeral_public"] = ephemeral_public
    bound["shared"] = shared
    bound["ad"] = ad
    bound["header"] = {
        "ephemeral_public": ephemeral_public,
        "opk_id": bundle["opk_id"] if bundle["opk_id"] is not None else 0,
    }
    bound["phase"] = "bound"
    return bound


def finish_exchange(state):
    """Stage 4: derive the root key from shared secret and associated data."""
    if state.get("phase") != "bound":
        raise ValueError("bad phase")
    root = _digest(b"x3dh-root|" + state["shared"] + state["ad"])
    finished = dict(state)
    finished["root"] = root
    finished["phase"] = "finished"
    return finished


def respond(
    identity_private,
    signed_prekey_private,
    peer_identity_public,
    ephemeral_public,
    opk_id,
    one_time_private=None,
):
    """Responder side: rebuild the same shared secret and root key."""
    if type(identity_private) is not int or not (1 <= identity_private < _MODULUS - 1):
        raise ValueError("invalid key")
    if type(signed_prekey_private) is not int or not (1 <= signed_prekey_private < _MODULUS - 1):
        raise ValueError("invalid key")
    peer = _check_public(peer_identity_public)
    ephemeral = _check_public(ephemeral_public)
    if type(opk_id) is not int or not (0 <= opk_id <= _MAX_OPK_ID):
        raise ValueError("invalid header")
    if opk_id == 0:
        if one_time_private is not None:
            raise ValueError("invalid header")
    else:
        if type(one_time_private) is not int or not (
            1 <= one_time_private < _MODULUS - 1
        ):
            raise ValueError("invalid header")
    own_public = pow(_GENERATOR, identity_private, _MODULUS)
    dh1 = pow(peer, signed_prekey_private, _MODULUS)
    dh2 = pow(ephemeral, identity_private, _MODULUS)
    dh3 = pow(ephemeral, signed_prekey_private, _MODULUS)
    material = b"x3dh-shared|" + _key_bytes(dh1) + _key_bytes(dh2) + _key_bytes(dh3)
    if one_time_private is not None:
        dh4 = pow(ephemeral, one_time_private, _MODULUS)
        material += _key_bytes(dh4)
    shared = _digest(material)
    ad = _digest(b"x3dh-ad|" + _key_bytes(peer) + _key_bytes(own_public))
    root = _digest(b"x3dh-root|" + shared + ad)
    return {"shared": shared, "ad": ad, "root": root}


def encode_header(header):
    """Render a header as canonical text."""
    if not isinstance(header, dict) or frozenset(header) != frozenset(
        ("ephemeral_public", "opk_id")
    ):
        raise ValueError("invalid header")
    ephemeral = _check_public(header["ephemeral_public"])
    opk_id = header["opk_id"]
    if type(opk_id) is not int or not (0 <= opk_id <= _MAX_OPK_ID):
        raise ValueError("invalid header")
    return "x3dh1 ek=%s opk=%d" % (_key_bytes(ephemeral).hex(), opk_id)


def decode_header(text):
    """Parse canonical header text."""
    if not isinstance(text, str):
        raise ValueError("invalid header")
    match = _HEADER_TEXT.match(text)
    if match is None:
        raise ValueError("invalid header")
    header = {
        "ephemeral_public": int(match.group(1), 16),
        "opk_id": int(match.group(2)),
    }
    _check_public(header["ephemeral_public"])
    if header["opk_id"] > _MAX_OPK_ID:
        raise ValueError("invalid header")
    return header