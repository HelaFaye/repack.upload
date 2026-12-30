from __future__ import annotations

import base64
import os
import stat

import pytest
from nacl.public import PrivateKey

from repack_upload.control_crypto import (
    ControlEnvelopeError,
    generate_control_keypair,
    load_control_private_key,
    open_request,
    open_response,
    open_response_code,
    seal_request,
    seal_response,
    seal_response_code,
)


def test_sealed_control_request_and_one_time_code_round_trip(tmp_path):
    broker_key_path = tmp_path / "keys" / "broker.key"
    broker_public = generate_control_keypair(broker_key_path)
    if os.name == "posix":
        assert stat.S_IMODE(broker_key_path.stat().st_mode) == 0o600
    broker_private = load_control_private_key(broker_key_path)

    runner_private = PrivateKey.generate()
    request = {
        "payload_id": "fixture-a",
        "request_id": "a" * 32,
        "oidc_token": "signed-oidc-token-placeholder",
        "runner_public_key": base64.b64encode(bytes(runner_private.public_key)).decode("ascii"),
    }
    envelope = seal_request(broker_public, request)
    assert request["oidc_token"] not in envelope
    opened = open_request(broker_private, envelope)
    assert opened == request

    wormhole_code = "123-aardvark-adviser-absurd-adult-amulet-artist-aztec-baboon"
    encrypted_code = seal_response_code(request["runner_public_key"], wormhole_code)
    assert wormhole_code not in encrypted_code
    assert open_response_code(runner_private, encrypted_code) == wormhole_code


def test_control_request_tampering_is_rejected(tmp_path):
    broker_key_path = tmp_path / "broker.key"
    broker_public = generate_control_keypair(broker_key_path)
    broker_private = load_control_private_key(broker_key_path)
    runner_private = PrivateKey.generate()
    request = {
        "payload_id": "fixture-a",
        "request_id": "b" * 32,
        "oidc_token": "signed-oidc-token-placeholder",
        "runner_public_key": base64.b64encode(bytes(runner_private.public_key)).decode("ascii"),
    }
    encrypted = bytearray(base64.b64decode(seal_request(broker_public, request)))
    encrypted[-1] ^= 0x01
    changed = base64.b64encode(encrypted).decode("ascii")

    with pytest.raises(ControlEnvelopeError, match="authenticate"):
        open_request(broker_private, changed)


def test_control_response_cannot_be_opened_by_another_runner(tmp_path):
    broker_public = generate_control_keypair(tmp_path / "broker.key")
    runner_a = PrivateKey.generate()
    runner_b = PrivateKey.generate()
    envelope = seal_response_code(
        base64.b64encode(bytes(runner_a.public_key)).decode("ascii"),
        "123-aardvark-adviser-absurd-adult-amulet-artist-aztec-baboon",
    )
    with pytest.raises(ControlEnvelopeError, match="decrypt"):
        open_response_code(runner_b, envelope)


def test_private_key_loader_rejects_group_readable_file(tmp_path):
    key_path = tmp_path / "broker.key"
    generate_control_keypair(key_path)
    if os.name == "posix":
        key_path.chmod(0o640)
        with pytest.raises(ControlEnvelopeError, match="group or others"):
            load_control_private_key(key_path)


def test_private_key_loader_rejects_symlink(tmp_path):
    key_path = tmp_path / "broker.key"
    generate_control_keypair(key_path)
    symlink = tmp_path / "broker-link.key"
    try:
        symlink.symlink_to(key_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable")
    with pytest.raises(ControlEnvelopeError, match="symlink"):
        load_control_private_key(symlink)



def test_complete_broker_response_hides_code_and_policy_metadata(tmp_path):
    generate_control_keypair(tmp_path / "broker-response.key")
    runner_private = PrivateKey.generate()
    response = {
        "transfer_id": "a" * 32,
        "payload_id": "private-fixture-name",
        "code": "123-aardvark-adviser-absurd-adult-amulet-artist-aztec-baboon",
        "expires_at": 1900000000,
        "transfer_expires_at": 1900003600,
        "max_ciphertext_bytes": 1024 * 1024,
    }
    encrypted = seal_response(
        base64.b64encode(bytes(runner_private.public_key)).decode("ascii"),
        response,
    )

    assert response["payload_id"] not in encrypted
    assert response["code"] not in encrypted
    assert open_response(runner_private, encrypted) == response

    other_runner = PrivateKey.generate()
    with pytest.raises(ControlEnvelopeError, match="authenticate"):
        open_response(other_runner, encrypted)
