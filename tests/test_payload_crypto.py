from __future__ import annotations

import hashlib
import os

import pytest

from repack_upload.payload_crypto import (
    DEFAULT_CHUNK_SIZE,
    PayloadCryptoError,
    decrypt_file,
    encrypt_file,
)


KEY = bytes(range(32))


def _encrypt(tmp_path, source: bytes, *, transfer_id="test-transfer"):
    source_path = tmp_path / "source.bin"
    encrypted_path = tmp_path / "source.enc"
    source_path.write_bytes(source)
    manifest = encrypt_file(
        source_path,
        encrypted_path,
        KEY,
        transfer_id=transfer_id,
        payload_id="payload-123",
        policy_decision_id="policy-456",
    )
    return source_path, encrypted_path, manifest


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"small payload",
        b"x" * (DEFAULT_CHUNK_SIZE - 1),
        b"x" * DEFAULT_CHUNK_SIZE,
        b"x" * (DEFAULT_CHUNK_SIZE + 17),
        os.urandom(DEFAULT_CHUNK_SIZE * 2 + 123),
    ],
)
def test_round_trip(tmp_path, payload):
    _, encrypted, manifest = _encrypt(tmp_path, payload)
    plaintext = tmp_path / "restored.bin"

    result = decrypt_file(encrypted, plaintext, KEY, manifest)

    assert plaintext.read_bytes() == payload
    assert result["plaintext_size"] == len(payload)
    assert result["plaintext_sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["ciphertext_size"] == encrypted.stat().st_size
    assert result["ciphertext_sha256"] == manifest["ciphertext_sha256"]


def test_ciphertext_is_not_plaintext(tmp_path):
    payload = b"secret marker " * 1000
    _, encrypted, manifest = _encrypt(tmp_path, payload)

    encrypted_bytes = encrypted.read_bytes()
    assert payload not in encrypted_bytes
    assert len(encrypted_bytes) == manifest["ciphertext_size"]


def test_each_encryption_uses_fresh_nonces(tmp_path):
    source = tmp_path / "same.bin"
    source.write_bytes(b"same payload")
    first_path = tmp_path / "first.enc"
    second_path = tmp_path / "second.enc"
    args = dict(
        transfer_id="different-transfer",
        payload_id="payload-123",
        policy_decision_id="policy-456",
    )

    first = encrypt_file(source, first_path, KEY, **args)
    second = encrypt_file(source, second_path, KEY, **args)

    assert first["nonce_prefix"] != second["nonce_prefix"]
    assert first_path.read_bytes() != second_path.read_bytes()


def test_wrong_key_is_rejected_and_partial_plaintext_removed(tmp_path):
    _, encrypted, manifest = _encrypt(tmp_path, b"sensitive bytes")
    output = tmp_path / "wrong-key-output.bin"

    with pytest.raises(PayloadCryptoError, match="manifest authentication"):
        decrypt_file(encrypted, output, bytes(reversed(KEY)), manifest)

    assert not output.exists()


def test_tampered_header_is_rejected(tmp_path):
    _, encrypted, manifest = _encrypt(tmp_path, b"sensitive bytes")
    changed = dict(manifest)
    changed["payload_id"] = "another-payload"
    output = tmp_path / "header-tamper.bin"

    with pytest.raises(PayloadCryptoError, match="manifest authentication"):
        decrypt_file(encrypted, output, KEY, changed)

    assert not output.exists()


def test_tampered_ciphertext_is_rejected(tmp_path):
    _, encrypted, manifest = _encrypt(tmp_path, b"sensitive bytes" * 100)
    data = bytearray(encrypted.read_bytes())
    data[-1] ^= 0x01
    encrypted.write_bytes(data)
    output = tmp_path / "tampered-output.bin"

    with pytest.raises(PayloadCryptoError):
        decrypt_file(encrypted, output, KEY, manifest)

    assert not output.exists()


def test_truncated_ciphertext_is_rejected(tmp_path):
    _, encrypted, manifest = _encrypt(tmp_path, b"sensitive bytes" * 100)
    encrypted.write_bytes(encrypted.read_bytes()[:-3])
    output = tmp_path / "truncated-output.bin"

    with pytest.raises(PayloadCryptoError, match="truncated"):
        decrypt_file(encrypted, output, KEY, manifest)

    assert not output.exists()


def test_trailing_data_is_rejected(tmp_path):
    _, encrypted, manifest = _encrypt(tmp_path, b"sensitive bytes")
    with encrypted.open("ab") as stream:
        stream.write(b"junk")
    output = tmp_path / "trailing-output.bin"

    with pytest.raises(PayloadCryptoError, match="trailing"):
        decrypt_file(encrypted, output, KEY, manifest)

    assert not output.exists()


def test_invalid_manifest_is_rejected_before_output_creation(tmp_path):
    _, encrypted, manifest = _encrypt(tmp_path, b"payload")
    changed = dict(manifest)
    changed["chunk_count"] = True
    output = tmp_path / "invalid-manifest-output.bin"

    with pytest.raises(PayloadCryptoError):
        decrypt_file(encrypted, output, KEY, changed)

    assert not output.exists()


def test_encryption_refuses_symlink_source(tmp_path):
    original = tmp_path / "original.bin"
    original.write_bytes(b"payload")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(original)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    output = tmp_path / "link.enc"

    with pytest.raises(PayloadCryptoError, match="non-symlink"):
        encrypt_file(
            link,
            output,
            KEY,
            transfer_id="test-transfer",
            payload_id="payload-123",
            policy_decision_id="policy-456",
        )

    assert not output.exists()


def test_encrypted_output_is_created_exclusively(tmp_path):
    source = tmp_path / "source.bin"
    source.write_bytes(b"payload")
    output = tmp_path / "already-there.enc"
    output.write_bytes(b"do not overwrite")

    with pytest.raises(FileExistsError):
        encrypt_file(
            source,
            output,
            KEY,
            transfer_id="test-transfer",
            payload_id="payload-123",
            policy_decision_id="policy-456",
        )

    assert output.read_bytes() == b"do not overwrite"
