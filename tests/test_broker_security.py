from __future__ import annotations

import hashlib
import json
import os
import stat
import time
import zipfile
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from nacl.public import PrivateKey

from repack_upload.broker_server import BrokerError, BrokerSettings, LocalBroker
from repack_upload.bundle import BundleError, BundleFile, build_bundle
from repack_upload.github_oidc import GitHubOIDCValidator, OIDCError, OIDCPolicy
from repack_upload.registry import PayloadRegistry, RegistryError
from repack_upload.wormhole_transfer import (
    CONTROL_FORMAT,
    WormholeTransferError,
    _decode_control,
    _encode_control,
    _filter_peer_relay_hints,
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




def test_bundle_rejects_hard_link_source(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    source = root / "one.bin"
    source.write_bytes(b"payload")
    linked = root / "linked.bin"
    try:
        os.link(source, linked)
    except (OSError, NotImplementedError):
        pytest.skip("hard links are unavailable")
    output = tmp_path / "bundle.zip"

    with pytest.raises(BundleError, match="hard-linked"):
        build_bundle(
            root,
            [BundleFile("one.bin", "one.bin")],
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


def _broker_config(tmp_path, **overrides):
    config = {
        "bind_host": "127.0.0.1",
        "bind_port": 8765,
        "registry_path": str(tmp_path / "payload-registry.json"),
        "staging_directory": str(tmp_path / "staging"),
        "control_private_key_path": str(tmp_path / "broker-control.key"),
        "state_path": str(tmp_path / "broker-state.sqlite3"),
        "mailbox_relay": "wss://relay.magic-wormhole.io/v1",
        "transit_relay": "tcp:transit.magic-wormhole.io:4001",
        "oidc": {
            "audience": "repack-upload-broker",
            "repository_id": "123456789",
            "repository_owner_id": "987654321",
            "workflow_ref": "HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
            "workflow_shas": ["b" * 40],
            "ref": "refs/heads/main",
            "event_names": ["workflow_dispatch"],
            "actor_ids": ["1487129"],
            "environment": "payload-access",
        },
    }
    config.update(overrides)
    return config


def test_broker_config_separates_code_lease_from_transfer_timeout(tmp_path):
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(_broker_config(tmp_path)), encoding="utf-8")

    settings = BrokerSettings.load(config_path)

    assert settings.lease_ttl_seconds == 300
    assert settings.transfer_timeout_seconds == 3600
    assert settings.tunnel_public_url is None
    assert settings.tunnel_command == ()
    assert settings.oidc_policy.workflow_shas == ("b" * 40,)


@pytest.mark.parametrize("workflow_shas", [[], ["not-a-sha"], ["b" * 39], ["B" * 40]])
def test_broker_config_rejects_missing_or_invalid_workflow_sha_pins(tmp_path, workflow_shas):
    config = _broker_config(tmp_path)
    config["oidc"]["workflow_shas"] = workflow_shas
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    with pytest.raises(BrokerError, match="workflow_shas"):
        BrokerSettings.load(config_path)


def test_broker_config_accepts_supervised_https_tunnel_command(tmp_path):
    config = _broker_config(tmp_path)
    config["tunnel"] = {
        "public_url": "https://payload.example.test",
        "command": ["cloudflared", "tunnel", "run", "repack-upload"],
        "startup_timeout_seconds": 45,
    }
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    settings = BrokerSettings.load(config_path)

    assert settings.tunnel_public_url == "https://payload.example.test"
    assert settings.tunnel_command == ("cloudflared", "tunnel", "run", "repack-upload")
    assert settings.tunnel_startup_timeout_seconds == 45


@pytest.mark.parametrize(
    "tunnel",
    [
        {"public_url": "http://payload.example.test", "command": ["tunnel-client"]},
        {"public_url": "https://user:password@payload.example.test", "command": ["tunnel-client"]},
        {"public_url": "https://payload.example.test", "command": "tunnel-client"},
        {"public_url": 123, "command": []},
        {"public_url": "https://payload.example.test", "command": ["tunnel-client"], "startup_timeout_seconds": 2},
    ],
)
def test_broker_config_rejects_unsafe_tunnel_settings(tmp_path, tunnel):
    config = _broker_config(tmp_path, tunnel=tunnel)
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    with pytest.raises(BrokerError):
        BrokerSettings.load(config_path)


def test_broker_config_rejects_unbounded_transfer_timeout(tmp_path):
    config = _broker_config(tmp_path, transfer_timeout_seconds=86_400)
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    with pytest.raises(BrokerError, match="transfer_timeout_seconds"):
        BrokerSettings.load(config_path)


def test_broker_config_requires_tunnel_url_when_command_is_configured(tmp_path):
    config = _broker_config(tmp_path, tunnel={"command": ["tunnel-client"]})
    config_path = tmp_path / "broker.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    with pytest.raises(BrokerError, match="public_url"):
        BrokerSettings.load(config_path)


def _broker_settings_for_test(tmp_path):
    policy = OIDCPolicy(
        audience="repack-upload-broker",
        repository_id="123456789",
        repository_owner_id="987654321",
        workflow_ref="HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
        ref="refs/heads/main",
        event_names=("workflow_dispatch",),
        actor_ids=("1487129",),
        environment="payload-access",
    )
    return BrokerSettings(
        bind_host="127.0.0.1",
        bind_port=8765,
        registry_path=tmp_path / "registry.json",
        staging_directory=tmp_path / "staging",
        control_private_key_path=tmp_path / "broker.key",
        state_path=tmp_path / "state.sqlite3",
        mailbox_relay="wss://relay.magic-wormhole.io/v1",
        transit_relay="tcp:transit.magic-wormhole.io:4001",
        lease_ttl_seconds=300,
        transfer_timeout_seconds=3600,
        tunnel_public_url=None,
        tunnel_command=(),
        tunnel_startup_timeout_seconds=60,
        oidc_policy=policy,
    )


def test_broker_replay_guard_persists_across_instances(tmp_path):
    settings = _broker_settings_for_test(tmp_path)
    first = LocalBroker(settings, validator=object(), registry=object(), control_private_key=PrivateKey.generate())
    claims = {
        "repository_id": "123456789",
        "run_id": "98765",
        "run_attempt": "1",
    }
    first._record_request("a" * 32, "fixture-a", claims)

    assert settings.state_path.exists()
    if os.name == "posix":
        assert stat.S_IMODE(settings.state_path.stat().st_mode) == 0o600

    second = LocalBroker(settings, validator=object(), registry=object(), control_private_key=PrivateKey.generate())
    with pytest.raises(BrokerError, match="already requested"):
        second._record_request("b" * 32, "fixture-b", claims)


def test_broker_startup_removes_only_its_own_stale_stage_files(tmp_path):
    settings = _broker_settings_for_test(tmp_path)
    broker = LocalBroker(settings, validator=object(), registry=object(), control_private_key=PrivateKey.generate())
    settings.staging_directory.mkdir()
    stale_bundle = settings.staging_directory / ("." + "a" * 32 + ".bundle.zip")
    stale_cipher = settings.staging_directory / ("." + "b" * 32 + ".payload.enc")
    unrelated = settings.staging_directory / "keep-me.txt"
    stale_bundle.write_bytes(b"old local bundle")
    stale_cipher.write_bytes(b"old local ciphertext")
    unrelated.write_bytes(b"unrelated")

    broker._cleanup_stale_staging()

    assert not stale_bundle.exists()
    assert not stale_cipher.exists()
    assert unrelated.read_bytes() == b"unrelated"


def test_broker_startup_rejects_symlinked_staging_directory(tmp_path):
    settings = _broker_settings_for_test(tmp_path)
    broker = LocalBroker(settings, validator=object(), registry=object(), control_private_key=PrivateKey.generate())
    actual = tmp_path / "actual-staging"
    actual.mkdir()
    settings.staging_directory.symlink_to(actual, target_is_directory=True)

    with pytest.raises(BrokerError, match="not a symlink"):
        broker._cleanup_stale_staging()

def test_broker_caps_transfer_deadlines_to_authorization_expiry(tmp_path, monkeypatch):
    import repack_upload.broker_server as broker_server_module
    from types import SimpleNamespace

    settings = _broker_settings_for_test(tmp_path)
    expiry = int(time.time()) + 1800
    spec = SimpleNamespace(
        source_root=tmp_path,
        files=(),
        max_files=4,
        max_total_bytes=4096,
        retention_seconds=3600,
        approval_reference="approval-123",
        expires_at=expiry,
    )
    broker = LocalBroker(
        settings,
        validator=object(),
        registry=SimpleNamespace(authorize=lambda _payload_id, _claims: spec),
        control_private_key=PrivateKey.generate(),
    )

    class _Pending:
        def addCallbacks(self, callback, errback):
            self.callbacks = (callback, errback)
            return self

    def fake_send_payload(**kwargs):
        kwargs["ready_future"].set_result(
            "123-aardvark-adviser-absurd-adult-amulet-artist-aztec-baboon"
        )
        return _Pending()

    monkeypatch.setattr(broker_server_module, "send_payload", fake_send_payload)
    monkeypatch.setattr(broker_server_module.reactor, "callFromThread", lambda callback: callback())

    result = broker.begin_transfer(
        "fixture-a",
        "a" * 32,
        {"repository_id": "123456789", "run_id": "98765", "run_attempt": "1"},
    )

    assert result["expires_at"] <= expiry
    assert result["transfer_expires_at"] <= expiry
    assert result["max_ciphertext_bytes"] > 0


def test_transfer_failure_callback_consumes_twisted_failure(tmp_path):
    settings = _broker_settings_for_test(tmp_path)
    broker = LocalBroker(
        settings,
        validator=object(),
        registry=object(),
        control_private_key=PrivateKey.generate(),
    )
    active = {"request_id": "a" * 32}
    result = broker._transfer_failed(active, tmp_path / "missing.bundle.zip", RuntimeError("private error"))

    assert result is None
    assert active["status"] == "failed"
    assert broker.status() == {"active": False}


def test_transit_hints_allow_only_the_locally_configured_relay():
    local_hints = [{
        "type": "relay-v1",
        "hints": [{
            "type": "direct-tcp-v1",
            "hostname": "transit.example.test",
            "port": 4001,
            "priority": 0.0,
        }],
    }]
    peer_hints = [
        {"type": "direct-tcp-v1", "hostname": "127.0.0.1", "port": 22},
        {"type": "relay-v1", "hints": [
            {"type": "direct-tcp-v1", "hostname": "169.254.169.254", "port": 80},
            {"type": "direct-tcp-v1", "hostname": "transit.example.test", "port": 4001},
        ]},
    ]

    accepted = _filter_peer_relay_hints(peer_hints, local_hints)

    assert accepted == local_hints


def test_transit_hints_reject_unconfigured_peer_destination():
    local_hints = [{
        "type": "relay-v1",
        "hints": [{
            "type": "direct-tcp-v1",
            "hostname": "transit.example.test",
            "port": 4001,
            "priority": 0.0,
        }],
    }]

    with pytest.raises(WormholeTransferError, match="locally configured Transit relay"):
        _filter_peer_relay_hints(
            [{"type": "direct-tcp-v1", "hostname": "127.0.0.1", "port": 22}],
            local_hints,
        )
