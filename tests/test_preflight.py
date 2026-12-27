from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from nacl.public import PrivateKey

from repack_upload.control_crypto import generate_control_keypair
from repack_upload.preflight import run_preflight


def _deployment(tmp_path, *, approved=True, pinned=True):
    source = tmp_path / "approved-source"
    source.mkdir()
    payload = source / "payload.dat"
    payload.write_bytes(b"approved fixture bytes")

    key_path = tmp_path / "keys" / "broker.key"
    generate_control_keypair(key_path)

    registry_path = tmp_path / "registry.json"
    authorization = {
        "approved": approved,
        "data_class": "approved-test-fixture",
        "purpose": "protected integration test",
        "approval_reference": "approval-record-test-1",
        "repository_id": "123456789",
        "workflow_ref": "HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
        "encrypted_transfer_allowed": True,
        "ci_usage_allowed": True,
        "retention_seconds": 1800,
    }
    registry_path.write_text(json.dumps({
        "schema_version": 1,
        "source_root": str(source),
        "payloads": {
            "fixture-one": {
                "authorization": authorization,
                "files": [{
                    "source": "payload.dat",
                    "archive_path": "payload.dat",
                    "sha256": hashlib.sha256(payload.read_bytes()).hexdigest() if pinned else None,
                }],
                "max_total_bytes": 4096,
                "max_files": 4,
            }
        },
    }), encoding="utf-8")
    if os.name == "posix":
        registry_path.chmod(0o600)

    config_path = tmp_path / "broker.json"
    config = {
        "bind_host": "127.0.0.1",
        "bind_port": 8765,
        "control_private_key_path": str(key_path),
        "state_path": str(tmp_path / "state" / "broker.sqlite3"),
        "registry_path": str(registry_path),
        "staging_directory": str(tmp_path / "stage"),
        "mailbox_relay": "wss://relay.magic-wormhole.io/v1",
        "transit_relay": "tcp:transit.magic-wormhole.io:4001",
        "oidc": {
            "audience": "repack-upload-broker",
            "repository_id": "123456789",
            "repository_owner_id": "987654321",
            "workflow_ref": "HelaFaye/repack.upload/.github/workflows/payload-request.yml@refs/heads/main",
            "workflow_shas": ["a" * 40],
            "ref": "refs/heads/main",
            "event_names": ["workflow_dispatch"],
            "actor_ids": ["1487129"],
            "environment": "payload-access",
        },
    }
    config_path.write_text(json.dumps(config), encoding="utf-8")
    return config_path, registry_path, source, key_path


def test_preflight_passes_registered_private_payload_without_reading_source(tmp_path, monkeypatch):
    config, registry, source, key = _deployment(tmp_path)
    if os.name == "posix":
        registry.chmod(0o600)

    # Make accidental content reads from the payload fail; preflight should
    # inspect only file metadata using an opened descriptor.
    original_open = Path.open

    def guarded_open(self, *args, **kwargs):
        if self == source / "payload.dat":
            raise AssertionError("preflight must not read payload contents")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    checks = run_preflight(config, payload_id="fixture-one")
    assert not [check for check in checks if check.status == "FAIL"]
    assert any(check.name == "payload fixture-one source pins" and check.status == "PASS" for check in checks)


def test_preflight_warns_when_no_payload_is_approved(tmp_path):
    config, _, _, _ = _deployment(tmp_path, approved=False)
    checks = run_preflight(config)
    assert not [check for check in checks if check.status == "FAIL"]
    assert any(check.name == "registered payloads" and check.status == "WARN" for check in checks)


def test_preflight_fails_closed_for_unapproved_selected_payload(tmp_path):
    config, _, _, _ = _deployment(tmp_path, approved=False)
    checks = run_preflight(config, payload_id="fixture-one")
    assert any(check.status == "FAIL" and check.name == "payload fixture-one" for check in checks)


def test_preflight_warns_on_unpinned_source_hash(tmp_path):
    config, _, _, _ = _deployment(tmp_path, pinned=False)
    checks = run_preflight(config, payload_id="fixture-one")
    assert any(check.status == "WARN" and check.name == "payload fixture-one source pins" for check in checks)


def test_preflight_rejects_missing_source_file(tmp_path):
    config, _, source, _ = _deployment(tmp_path)
    (source / "payload.dat").unlink()
    checks = run_preflight(config, payload_id="fixture-one")
    assert any(check.status == "FAIL" and check.name == "payload fixture-one" for check in checks)


def test_preflight_rejects_symlinked_source_root(tmp_path):
    config, _, source, _ = _deployment(tmp_path)
    alias = tmp_path / "source-alias"
    alias.symlink_to(source, target_is_directory=True)
    registry_path = tmp_path / "registry.json"
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    data["source_root"] = str(alias)
    registry_path.write_text(json.dumps(data), encoding="utf-8")
    if os.name == "posix":
        registry_path.chmod(0o600)
    checks = run_preflight(config, payload_id="fixture-one")
    assert any(check.status == "FAIL" and check.name == "payload source root" for check in checks)


def test_preflight_rejects_unavailable_tunnel_command(tmp_path):
    config, registry, source, key = _deployment(tmp_path)
    data = json.loads(config.read_text(encoding="utf-8"))
    data["tunnel"] = {
        "public_url": "https://payload.example.test",
        "command": ["nonexistent-repack-upload-tunnel-command"],
        "startup_timeout_seconds": 30,
    }
    config.write_text(json.dumps(data), encoding="utf-8")
    checks = run_preflight(config)
    assert any(check.status == "FAIL" and check.name == "tunnel executable" for check in checks)


def test_preflight_does_not_follow_key_symlink(tmp_path):
    config, registry, source, key = _deployment(tmp_path)
    alias = tmp_path / "broker-link.key"
    alias.symlink_to(key)
    data = json.loads(config.read_text(encoding="utf-8"))
    data["control_private_key_path"] = str(alias)
    config.write_text(json.dumps(data), encoding="utf-8")
    checks = run_preflight(config)
    assert any(check.status == "FAIL" and check.name == "broker private key" for check in checks)


def test_preflight_rejects_symlinked_key_parent(tmp_path):
    config, _, _, key = _deployment(tmp_path)
    real_parent = key.parent
    alias_parent = tmp_path / "key-directory-alias"
    alias_parent.symlink_to(real_parent, target_is_directory=True)
    data = json.loads(config.read_text(encoding="utf-8"))
    data["control_private_key_path"] = str(alias_parent / key.name)
    config.write_text(json.dumps(data), encoding="utf-8")

    checks = run_preflight(config)

    assert any(check.status == "FAIL" and check.name == "broker private key" for check in checks)


def test_preflight_rejects_symlinked_ancestor_of_source_root(tmp_path):
    config, registry, source, _ = _deployment(tmp_path)
    alias_parent = tmp_path / "source-parent-alias"
    alias_parent.symlink_to(tmp_path, target_is_directory=True)
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["source_root"] = str(alias_parent / source.name)
    registry.write_text(json.dumps(data), encoding="utf-8")
    if os.name == "posix":
        registry.chmod(0o600)

    checks = run_preflight(config, payload_id="fixture-one")

    assert any(check.status == "FAIL" and check.name == "payload source root" for check in checks)
