"""Chunked, authenticated file encryption for CI payload delivery.

The caller supplies a 32-byte key derived from the established Magic Wormhole
session with a purpose string reserved for this file format. The key is never
serialized or sent to the coordinator. This layer encrypts the complete source
file to a private temporary ciphertext file before that file is handed to the
Magic Wormhole Transit transport.

Only ciphertext records are written to the encrypted file. The manifest is
carried separately inside the already-encrypted Wormhole control channel.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import struct
import tempfile
from pathlib import Path

from .path_policy import has_link_or_reparse_component, is_link_or_reparse_point
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


FORMAT = "repack-upload-payload/1"
AAD_DOMAIN = b"repack-upload/payload/v1\x00"
DEFAULT_CHUNK_SIZE = 1024 * 1024
MIN_CHUNK_SIZE = 64 * 1024
MAX_CHUNK_SIZE = 4 * 1024 * 1024
NONCE_PREFIX_BYTES = 4
TAG_BYTES = 16
MAX_FILENAME_BYTES = 255
MAX_IDENTIFIER_BYTES = 128
MAX_MANIFEST_BYTES = 64 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_HEADER_FIELDS = (
    "format",
    "transfer_id",
    "payload_id",
    "policy_decision_id",
    "filename",
    "plaintext_size",
    "plaintext_sha256",
    "chunk_size",
    "chunk_count",
    "nonce_prefix",
)


class PayloadCryptoError(ValueError):
    """The encrypted payload or its authenticated manifest is invalid."""


class SourceChangedError(PayloadCryptoError):
    """The source file changed between fingerprinting and encryption."""


PAYLOAD_KEY_PURPOSE = "org.helafaye.repack-upload/ci-payload/file-encryption/v1"


def derive_payload_key(wormhole_session, transfer_id: str) -> bytes:
    """Derive a unique file-encryption key from an established Wormhole session.

    Call only after the peer's Wormhole verifier has completed. Including the
    random transfer ID in the purpose gives every payload a distinct key while
    keeping the key out of the control plane and transfer manifest.
    """
    _validate_identifier(transfer_id, "transfer_id")
    key = wormhole_session.derive_key(f"{PAYLOAD_KEY_PURPOSE}/{transfer_id}", 32)
    _validate_key(key)
    return key


def _canonical_json(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise PayloadCryptoError("payload key must be exactly 32 bytes")


def _validate_identifier(value: str, field: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or len(value.encode("utf-8")) > MAX_IDENTIFIER_BYTES
        or any(ord(ch) < 0x20 for ch in value)
    ):
        raise PayloadCryptoError(f"invalid {field}")


def _validate_filename(filename: str) -> None:
    if (
        not isinstance(filename, str)
        or not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or len(filename.encode("utf-8")) > MAX_FILENAME_BYTES
        or any(ord(ch) < 0x20 for ch in filename)
    ):
        raise PayloadCryptoError("filename must be a safe basename")


def _open_regular_source(path: os.PathLike | str) -> tuple[int, os.stat_result]:
    source = os.fspath(path)
    if has_link_or_reparse_component(source):
        raise PayloadCryptoError("source must be a regular, non-symlink, non-reparse-point file")
    before = os.lstat(source)
    if is_link_or_reparse_point(before) or not stat.S_ISREG(before.st_mode):
        raise PayloadCryptoError("source must be a regular file, not a symlink or reparse point")

    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(source, flags)
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or is_link_or_reparse_point(opened)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or has_link_or_reparse_component(source)
        ):
            raise PayloadCryptoError("source changed or resolved through a link/reparse point")
        return fd, opened
    except Exception:
        os.close(fd)
        raise


def _nonce(prefix: bytes, counter: int) -> bytes:
    if len(prefix) != NONCE_PREFIX_BYTES or not 0 <= counter < 2**64:
        raise PayloadCryptoError("invalid nonce parameters")
    return prefix + struct.pack(">Q", counter)


def _header_aad(header: dict) -> bytes:
    return AAD_DOMAIN + b"header\x00" + _canonical_json(header)


def _chunk_aad(header_digest: bytes, counter: int, plaintext_length: int) -> bytes:
    return (
        AAD_DOMAIN
        + b"chunk\x00"
        + header_digest
        + struct.pack(">QI", counter, plaintext_length)
    )


def _hash_and_count(source: BinaryIO) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while True:
        block = source.read(1024 * 1024)
        if not block:
            break
        size += len(block)
        digest.update(block)
    return digest.hexdigest(), size


def _exclusive_output(path: os.PathLike | str) -> tuple[int, str]:
    destination = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(destination))
    if has_link_or_reparse_component(parent):
        raise PayloadCryptoError("destination parent or an ancestor is a link or reparse point")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    if has_link_or_reparse_component(parent):
        raise PayloadCryptoError("destination parent changed to a link or reparse point")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if has_link_or_reparse_component(parent):
        raise PayloadCryptoError("destination parent changed before file creation")
    fd = os.open(destination, flags, 0o600)
    return fd, destination


def encrypt_file(
    source_path: os.PathLike | str,
    ciphertext_path: os.PathLike | str,
    key: bytes,
    *,
    transfer_id: str,
    payload_id: str,
    policy_decision_id: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict:
    """Encrypt a complete file to a new ciphertext-only file.

    The source is read twice: once to establish the authenticated plaintext
    digest and size, then again while encrypting. A digest/size change between
    passes aborts and deletes the incomplete ciphertext output. The returned
    manifest contains no local filesystem paths or key material.
    """
    _validate_key(key)
    _validate_identifier(transfer_id, "transfer_id")
    _validate_identifier(payload_id, "payload_id")
    _validate_identifier(policy_decision_id, "policy_decision_id")
    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE
    ):
        raise PayloadCryptoError(
            f"chunk_size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}"
        )

    source_fd, initial_stat = _open_regular_source(source_path)
    destination = os.fspath(ciphertext_path)
    output_fd = None
    output_created = False
    try:
        with os.fdopen(source_fd, "rb", closefd=True) as source:
            plaintext_sha256, plaintext_size = _hash_and_count(source)
            expected_chunks = (plaintext_size + chunk_size - 1) // chunk_size
            nonce_prefix = os.urandom(NONCE_PREFIX_BYTES)
            filename = os.path.basename(os.fspath(source_path))
            _validate_filename(filename)

            header = {
                "format": FORMAT,
                "transfer_id": transfer_id,
                "payload_id": payload_id,
                "policy_decision_id": policy_decision_id,
                "filename": filename,
                "plaintext_size": plaintext_size,
                "plaintext_sha256": plaintext_sha256,
                "chunk_size": chunk_size,
                "chunk_count": expected_chunks,
                "nonce_prefix": base64.b64encode(nonce_prefix).decode("ascii"),
            }
            header_bytes = _canonical_json(header)
            if len(header_bytes) > MAX_MANIFEST_BYTES:
                raise PayloadCryptoError("authenticated payload header is too large")

            aead = ChaCha20Poly1305(key)
            header_tag = aead.encrypt(_nonce(nonce_prefix, 0), b"", _header_aad(header))
            header_digest = hashlib.sha256(header_bytes).digest()

            output_fd, destination = _exclusive_output(ciphertext_path)
            output_created = True
            ciphertext_hash = hashlib.sha256()
            ciphertext_size = 0
            second_plaintext_hash = hashlib.sha256()
            second_plaintext_size = 0

            with os.fdopen(output_fd, "wb", closefd=True) as encrypted:
                output_fd = None
                source.seek(0)
                counter = 1
                while True:
                    block = source.read(chunk_size)
                    if not block:
                        break
                    second_plaintext_hash.update(block)
                    second_plaintext_size += len(block)
                    sealed = aead.encrypt(
                        _nonce(nonce_prefix, counter),
                        block,
                        _chunk_aad(header_digest, counter, len(block)),
                    )
                    frame = struct.pack(">I", len(block)) + sealed
                    encrypted.write(frame)
                    ciphertext_hash.update(frame)
                    ciphertext_size += len(frame)
                    counter += 1

                encrypted.flush()
                os.fsync(encrypted.fileno())

            final_stat = os.fstat(source.fileno())
            if (
                second_plaintext_size != plaintext_size
                or second_plaintext_hash.hexdigest() != plaintext_sha256
                or (initial_stat.st_dev, initial_stat.st_ino)
                != (final_stat.st_dev, final_stat.st_ino)
            ):
                raise SourceChangedError(
                    "source file changed while its encrypted staging copy was created"
                )

            expected_ciphertext_size = plaintext_size + TAG_BYTES * expected_chunks + 4 * expected_chunks
            if ciphertext_size != expected_ciphertext_size:
                raise PayloadCryptoError("internal ciphertext length mismatch")

            return {
                **header,
                "header_tag": base64.b64encode(header_tag).decode("ascii"),
                "ciphertext_size": ciphertext_size,
                "ciphertext_sha256": ciphertext_hash.hexdigest(),
            }
    except Exception:
        if output_fd is not None:
            os.close(output_fd)
        if output_created:
            try:
                os.unlink(destination)
            except FileNotFoundError:
                pass
        raise


def _parse_manifest(manifest: dict) -> tuple[dict, bytes, bytes]:
    if not isinstance(manifest, dict):
        raise PayloadCryptoError("manifest must be an object")
    if set(manifest) != set(_HEADER_FIELDS) | {
        "header_tag",
        "ciphertext_size",
        "ciphertext_sha256",
    }:
        raise PayloadCryptoError("manifest fields do not match the supported schema")

    header = {field: manifest[field] for field in _HEADER_FIELDS}
    if header["format"] != FORMAT:
        raise PayloadCryptoError("unsupported payload format")
    _validate_identifier(header["transfer_id"], "transfer_id")
    _validate_identifier(header["payload_id"], "payload_id")
    _validate_identifier(header["policy_decision_id"], "policy_decision_id")
    _validate_filename(header["filename"])

    plain_size = header["plaintext_size"]
    chunk_size = header["chunk_size"]
    chunk_count = header["chunk_count"]
    cipher_size = manifest["ciphertext_size"]
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (
        plain_size, chunk_size, chunk_count, cipher_size
    )):
        raise PayloadCryptoError("size and chunk fields must be integers")
    if plain_size < 0 or not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise PayloadCryptoError("invalid plaintext size or chunk size")
    expected_chunks = (plain_size + chunk_size - 1) // chunk_size
    expected_cipher_size = plain_size + TAG_BYTES * expected_chunks + 4 * expected_chunks
    if chunk_count != expected_chunks or cipher_size != expected_cipher_size:
        raise PayloadCryptoError("manifest size and chunk counts are inconsistent")
    if not isinstance(header["plaintext_sha256"], str) or not _SHA256_RE.fullmatch(
        header["plaintext_sha256"]
    ):
        raise PayloadCryptoError("invalid plaintext SHA-256")
    if not isinstance(manifest["ciphertext_sha256"], str) or not _SHA256_RE.fullmatch(
        manifest["ciphertext_sha256"]
    ):
        raise PayloadCryptoError("invalid ciphertext SHA-256")

    try:
        nonce_prefix = base64.b64decode(header["nonce_prefix"], validate=True)
        header_tag = base64.b64decode(manifest["header_tag"], validate=True)
    except (ValueError, TypeError) as exc:
        raise PayloadCryptoError("invalid encoded header authentication fields") from exc
    if len(nonce_prefix) != NONCE_PREFIX_BYTES or len(header_tag) != TAG_BYTES:
        raise PayloadCryptoError("invalid header authentication field length")
    return header, nonce_prefix, header_tag


def decrypt_file(
    ciphertext_path: os.PathLike | str,
    plaintext_path: os.PathLike | str,
    key: bytes,
    manifest: dict,
) -> dict:
    """Decrypt and verify a complete ciphertext file into a new private file.

    The destination is created exclusively with mode 0600 and is removed on
    any error. Callers must not expose it to tests until this function returns.
    """
    _validate_key(key)
    header, nonce_prefix, header_tag = _parse_manifest(manifest)
    ciphertext_source = os.fspath(ciphertext_path)
    if has_link_or_reparse_component(ciphertext_source):
        raise PayloadCryptoError("ciphertext source path contains a symlink or reparse point")
    before = os.lstat(ciphertext_source)
    if is_link_or_reparse_point(before) or not stat.S_ISREG(before.st_mode):
        raise PayloadCryptoError("ciphertext source must be a regular file, not a symlink or reparse point")

    source_flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        source_flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        source_flags |= os.O_NOFOLLOW
    source_fd = os.open(ciphertext_source, source_flags)
    output_fd = None
    output_created = False
    destination = os.fspath(plaintext_path)
    try:
        opened = os.fstat(source_fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or is_link_or_reparse_point(opened)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or has_link_or_reparse_component(ciphertext_source)
        ):
            raise PayloadCryptoError("ciphertext source changed or resolved through a link/reparse point")

        output_fd, destination = _exclusive_output(plaintext_path)
        output_created = True
        aead = ChaCha20Poly1305(key)
        header_bytes = _canonical_json(header)
        if len(header_bytes) > MAX_MANIFEST_BYTES:
            raise PayloadCryptoError("authenticated payload header is too large")
        try:
            aead.decrypt(_nonce(nonce_prefix, 0), header_tag, _header_aad(header))
        except InvalidTag as exc:
            raise PayloadCryptoError("payload manifest authentication failed") from exc
        header_digest = hashlib.sha256(header_bytes).digest()

        ciphertext_hash = hashlib.sha256()
        plaintext_hash = hashlib.sha256()
        plaintext_size = 0
        ciphertext_size = 0
        counter = 1

        with os.fdopen(source_fd, "rb", closefd=True) as encrypted, os.fdopen(
            output_fd, "wb", closefd=True
        ) as plaintext:
            source_fd = -1
            output_fd = None
            for index in range(header["chunk_count"]):
                expected_plain_len = min(
                    header["chunk_size"],
                    header["plaintext_size"] - plaintext_size,
                )
                raw_length = encrypted.read(4)
                if len(raw_length) != 4:
                    raise PayloadCryptoError("ciphertext ended before a complete chunk")
                (plain_len,) = struct.unpack(">I", raw_length)
                if plain_len != expected_plain_len or plain_len <= 0:
                    raise PayloadCryptoError("ciphertext chunk length is invalid")
                sealed = encrypted.read(plain_len + TAG_BYTES)
                if len(sealed) != plain_len + TAG_BYTES:
                    raise PayloadCryptoError("ciphertext chunk is truncated")

                frame = raw_length + sealed
                ciphertext_hash.update(frame)
                ciphertext_size += len(frame)
                try:
                    block = aead.decrypt(
                        _nonce(nonce_prefix, counter),
                        sealed,
                        _chunk_aad(header_digest, counter, plain_len),
                    )
                except InvalidTag as exc:
                    raise PayloadCryptoError(
                        f"payload authentication failed at chunk {index}"
                    ) from exc

                plaintext.write(block)
                plaintext_hash.update(block)
                plaintext_size += len(block)
                counter += 1

            if encrypted.read(1):
                raise PayloadCryptoError("ciphertext contains trailing data")
            plaintext.flush()
            os.fsync(plaintext.fileno())

        if ciphertext_size != manifest["ciphertext_size"]:
            raise PayloadCryptoError("ciphertext size does not match the manifest")
        if ciphertext_hash.hexdigest() != manifest["ciphertext_sha256"]:
            raise PayloadCryptoError("ciphertext SHA-256 does not match the manifest")
        if plaintext_size != header["plaintext_size"]:
            raise PayloadCryptoError("plaintext size does not match the manifest")
        if plaintext_hash.hexdigest() != header["plaintext_sha256"]:
            raise PayloadCryptoError("plaintext SHA-256 does not match the manifest")

        return {
            "filename": header["filename"],
            "plaintext_size": plaintext_size,
            "plaintext_sha256": plaintext_hash.hexdigest(),
            "ciphertext_size": ciphertext_size,
            "ciphertext_sha256": ciphertext_hash.hexdigest(),
            "transfer_id": header["transfer_id"],
            "payload_id": header["payload_id"],
            "policy_decision_id": header["policy_decision_id"],
        }
    except Exception:
        if output_fd is not None:
            os.close(output_fd)
        if source_fd >= 0:
            os.close(source_fd)
        if output_created:
            try:
                os.unlink(destination)
            except FileNotFoundError:
                pass
        raise
