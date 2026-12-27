from __future__ import annotations

import hashlib
import json
import os
import time
import zipfile
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from repack_upload.bundle import BundleError, BundleFile, build_bundle
from repack_upload.github_oidc import GitHubOIDCValidator, OIDCError, OIDCPolicy
from repack_upload.registry import PayloadRegistry, RegistryError
from repack_upload.wormhole_transfer import (
    CONTROL_FORMAT,
    WormholeTransferError,
    _decode_control,
    _encode_control,
    _validate_offer,
    new_transfer_id,
)


def test_bundle_streams_files_and_records_digests(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "one.bin").write_bytes(b"first")
    (root / "nested").mkdir()
    (root / "nested" / "two.bin").write_bytes(b"second payload")
    output = tmp_path / "stage" / "bundle.zip"

    result = build_bundle(
        root,
        [
            BundleFile("one.bin", "data/one.bin"),
            BundleFile("nested/two.bin", "data/two.bin"),
        ],
        output,
        payload_id="payload-test",
        transfer_id="a" * 32,
    )

    assert result.size_bytes == output.stat().st_size
    assert result.sha256 == hashlib.sha256(output.read_bytes()).hexdigest()
    assert len(result.files) == 2
    with zipfile.ZipFile(output) as archive:
        assert archive.read("data/one.bin") == b"first"
        assert archive.read("data/two.bin") == b"second payload"
        embedded = json.loads(archive.read("bundle-manifest.json"))
        assert embedded["payload_id"] == "payload-test"
        assert embedded["transfer_id"] == "a" * 32


def test_bundle_rejects_archive_path_traversal(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "one.bin").write_bytes(b"data")
    output = tmp_path / "bundle.zip"

    with pytest.raises(BundleError, match="traversal"):
        build_bundle(
            root,
            [BundleFile("one.bin", "../escape.bin")],
            output,
            payload_id="payload-test",
            transfer_id="a" * 32,
        )
    assert not output.exists()


def test_bundle_rejects_symlink_source(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    real = root / "real.bin"
    real.write_bytes(b"data")
    link = root / "link.bin"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable")
    output = tmp_path / "bundle.zip"

    with pytest.raises(BundleError, match="symlinks"):
        build_bundle(
            root,
            [BundleFile("link.bin", "link.bin")],
            output,
            payload_id="payload-test",
            transfer_id="a" * 32,
        )
    assert not output.exists()


def test_bundle_preserves_existing_destination(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "one.bin").write_bytes(b"data")
    output = tmp_path / "bundle.zip"
    output.write_bytes(b"do not overwrite")

    with pytest.raises(FileExistsError):
        build_bundle(
            root,
            [BundleFile("one.bin", "one.bin")],
            output,
            payload_id="payload-test",
            transfer_id="a" * 32,
        )
    assert output.read_bytes() == b"do not overwrite"


def _registry_file(tmp_path, *, allowed=True):
    root = tmp_path / "source"
    root.mkdir()
    (root / "payload.bin").write_bytes(b"authorized bytes")
    path = tmp_path / "registry.json"
    auth = {
        "approved": True,
        "data_class": "non-synthetic-test-data",
        "purpose": "protected CI validation",
        "approval_reference": "approval-record-42",
        "repository_id": "123456789",
        "workflow_ref": "HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
        "encrypted_transfer_allowed": True,
        "ci_usage_allowed": allowed,
        "retention_seconds": 1800,
    }
    path.write_text(json.dumps({
        "schema_version": 1,
        "source_root": str(root),
        "payloads": {
            "fixture-a": {
                "authorization": auth,
                "files": [{"source": "payload.bin", "archive_path": "payload.bin"}],
                "max_total_bytes": 1024,
                "max_files": 10,
            }
        },
    }), encoding="utf-8")
    return path


def _claims():
    return {
        "repository_id": "123456789",
        "workflow_ref": "HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
    }


def test_registry_requires_explicit_authorization_and_matches_workflow(tmp_path):
    registry = PayloadRegistry(_registry_file(tmp_path))
    spec = registry.authorize("fixture-a", _claims())
    assert spec.data_class == "non-synthetic-test-data"
    assert spec.approval_reference == "approval-record-42"
    assert len(spec.files) == 1

    wrong = dict(_claims(), repository_id="000000000")
    with pytest.raises(RegistryError, match="repository"):
        registry.authorize("fixture-a", wrong)


def test_registry_rejects_transfer_without_ci_authorization(tmp_path):
    registry = PayloadRegistry(_registry_file(tmp_path, allowed=False))
    with pytest.raises(RegistryError, match="encrypted transfer and CI use"):
        registry.authorize("fixture-a", _claims())


def test_registry_rejects_unknown_payload(tmp_path):
    registry = PayloadRegistry(_registry_file(tmp_path))
    with pytest.raises(RegistryError, match="unknown payload"):
        registry.authorize("arbitrary-path", _claims())


@pytest.fixture
def oidc_validator():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    policy = OIDCPolicy(
        audience="repack-upload-broker",
        repository_id="123456789",
        repository_owner_id="987654321",
        workflow_ref="HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
        ref="refs/heads/main",
        event_names=("workflow_dispatch",),
        actor_ids=("1487129",),
        environment="payload-access",
        workflow_shas=("b" * 40,),
    )
    validator = GitHubOIDCValidator(policy, key_resolver=lambda _token: private_key.public_key())
    return private_key, validator


def _oidc_token(private_key, **overrides):
    now = int(time.time())
    claims = {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": "repack-upload-broker",
        "sub": "repo:HelaFaye/repack.upload:environment:payload-access",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "repository": "HelaFaye/repack.upload",
        "repository_id": "123456789",
        "repository_owner_id": "987654321",
        "workflow_ref": "HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
        "workflow_sha": "b" * 40,
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "actor_id": "1487129",
        "run_id": "98765",
        "run_attempt": "1",
        "environment": "payload-access",
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256")


def test_github_oidc_validates_expected_workflow(oidc_validator):
    private_key, validator = oidc_validator
    claims = validator.validate(_oidc_token(private_key))
    assert claims["repository_id"] == "123456789"
    assert claims["environment"] == "payload-access"


@pytest.mark.parametrize(
    "overrides",
    [
        {"repository_id": "000000000"},
        {"repository_owner_id": "000000000"},
        {"workflow_ref": "attacker/repo/.github/workflows/steal.yml@refs/heads/main"},
        {"workflow_sha": "c" * 40},
        {"ref": "refs/heads/attacker"},
        {"event_name": "pull_request"},
        {"actor_id": "42"},
        {"environment": "unprotected"},
    ],
)
def test_github_oidc_rejects_untrusted_claims(oidc_validator, overrides):
    private_key, validator = oidc_validator
    with pytest.raises(OIDCError):
        validator.validate(_oidc_token(private_key, **overrides))


def test_github_oidc_rejects_bad_signature(oidc_validator):
    _, validator = oidc_validator
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(OIDCError):
        validator.validate(_oidc_token(other))


def test_wormhole_control_message_round_trip():
    message = {"type": "offer", "payload_id": "fixture-a"}
    assert _decode_control(_encode_control(message)) == message
    assert _encode_control(message).startswith(b'{"format":"' + CONTROL_FORMAT.encode())


def test_wormhole_offer_is_bound_to_request():
    manifest = {
        "payload_id": "fixture-a",
        "transfer_id": "a" * 32,
        "ciphertext_size": 12345,
        "policy_decision_id": "approval-record",
    }
    offer = {
        "type": "offer",
        "payload_id": "fixture-a",
        "transfer_id": "a" * 32,
        "manifest": manifest,
        "transit_hints": [],
    }
    assert _validate_offer(
        offer,
        expected_payload_id="fixture-a",
        expected_transfer_id="a" * 32,
    ) == manifest
    with pytest.raises(WormholeTransferError, match="payload ID"):
        _validate_offer(
            offer,
            expected_payload_id="another-payload",
            expected_transfer_id="a" * 32,
        )
    with pytest.raises(WormholeTransferError, match="size"):
        changed = dict(offer, manifest=dict(manifest, ciphertext_size=10**20))
        _validate_offer(
            changed,
            expected_payload_id="fixture-a",
            expected_transfer_id="a" * 32,
            max_ciphertext_bytes=100,
        )


def test_transfer_ids_are_random_128_bit_hex():
    first = new_transfer_id()
    second = new_transfer_id()
    assert len(first) == len(second) == 32
    assert first != second
