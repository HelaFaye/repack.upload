"""End-to-end encrypted control envelopes for the tunneled broker API."""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox

from .path_policy import has_link_or_reparse_component, is_link_or_reparse_point


class ControlEnvelopeError(ValueError):
    """An encrypted broker control envelope is invalid."""


MAX_ENVELOPE_BYTES = 32 * 1024
_RESPONSE_FIELDS = {
    "transfer_id", "payload_id", "code", "expires_at",
    "transfer_expires_at", "max_ciphertext_bytes",
}


def _decode_key(value: str, expected_length: int, label: str) -> bytes:
    if not isinstance(value, str) or len(value) > 256:
        raise ControlEnvelopeError(f"invalid {label}")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ControlEnvelopeError(f"invalid {label}") from exc
    if len(decoded) != expected_length:
        raise ControlEnvelopeError(f"invalid {label} length")
    return decoded


def generate_control_keypair(private_path: str | Path) -> str:
    """Create a new broker private key; return its base64 public key.

    The private file is exclusive-created with mode 0600 and is never printed.
    The caller must store the returned public key in the protected runner
    configuration (for example, a GitHub Actions repository variable).
    """
    private_path = Path(private_path)
    if has_link_or_reparse_component(private_path.parent):
        raise ControlEnvelopeError("private-key directory or an ancestor is a link or reparse point")
    private_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if has_link_or_reparse_component(private_path.parent):
        raise ControlEnvelopeError("private-key directory changed to a link or reparse point")
    key = PrivateKey.generate()
    encoded_private = base64.b64encode(bytes(key)).decode("ascii") + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(private_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(encoded_private)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            private_path.unlink()
        except FileNotFoundError:
            pass
        raise
    return base64.b64encode(bytes(key.public_key)).decode("ascii")


def load_control_private_key(path: str | Path) -> PrivateKey:
    path = Path(path)
    try:
        if has_link_or_reparse_component(path):
            raise ControlEnvelopeError("broker private key path must not contain a symlink or reparse point")
        info = os.lstat(path)
        if is_link_or_reparse_point(info) or not stat.S_ISREG(info.st_mode):
            raise ControlEnvelopeError("broker private key must be a regular file, not a symlink or reparse point")
        mode = stat.S_IMODE(info.st_mode)
        if os.name == "posix" and mode & 0o077:
            raise ControlEnvelopeError("broker private key must not be accessible to group or others")
        raw = base64.b64decode(path.read_text(encoding="ascii").strip(), validate=True)
        if len(raw) != PrivateKey.SIZE:
            raise ControlEnvelopeError("broker private key has an invalid length")
        return PrivateKey(raw)
    except ControlEnvelopeError:
        raise
    except Exception as exc:
        raise ControlEnvelopeError("cannot load broker private key") from exc


def seal_request(broker_public_key: str, request: dict) -> str:
    try:
        public_key = PublicKey(_decode_key(broker_public_key, PublicKey.SIZE, "broker public key"))
        plaintext = json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(plaintext) > MAX_ENVELOPE_BYTES:
            raise ControlEnvelopeError("broker request is too large")
        encrypted = SealedBox(public_key).encrypt(plaintext)
        return base64.b64encode(encrypted).decode("ascii")
    except ControlEnvelopeError:
        raise
    except Exception as exc:
        raise ControlEnvelopeError("could not encrypt broker request") from exc


def open_request(private_key: PrivateKey, encrypted_request: str) -> dict:
    try:
        ciphertext = base64.b64decode(encrypted_request, validate=True)
        if not ciphertext or len(ciphertext) > MAX_ENVELOPE_BYTES:
            raise ControlEnvelopeError("encrypted request is too large or empty")
        plaintext = SealedBox(private_key).decrypt(ciphertext)
        request = json.loads(plaintext.decode("utf-8"))
    except ControlEnvelopeError:
        raise
    except (CryptoError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlEnvelopeError("could not authenticate encrypted broker request") from exc
    if not isinstance(request, dict):
        raise ControlEnvelopeError("encrypted broker request must contain an object")
    required = {"payload_id", "request_id", "oidc_token", "runner_public_key"}
    if set(request) != required:
        raise ControlEnvelopeError("encrypted broker request has an invalid schema")
    _decode_key(request["runner_public_key"], PublicKey.SIZE, "runner public key")
    if not isinstance(request["oidc_token"], str) or len(request["oidc_token"]) > MAX_ENVELOPE_BYTES:
        raise ControlEnvelopeError("encrypted broker request has an invalid OIDC token")
    return request


def seal_response(runner_public_key: str, response: dict) -> str:
    """Seal the complete broker response so public control URLs reveal no metadata."""
    try:
        if not isinstance(response, dict) or set(response) != _RESPONSE_FIELDS:
            raise ControlEnvelopeError("broker response has an invalid schema")
        public_key = PublicKey(_decode_key(runner_public_key, PublicKey.SIZE, "runner public key"))
        plaintext = json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(plaintext) > MAX_ENVELOPE_BYTES:
            raise ControlEnvelopeError("broker response is too large")
        encrypted = SealedBox(public_key).encrypt(plaintext)
        return base64.b64encode(encrypted).decode("ascii")
    except ControlEnvelopeError:
        raise
    except Exception as exc:
        raise ControlEnvelopeError("could not encrypt broker response") from exc


def open_response(runner_private_key: PrivateKey, encrypted_response: str) -> dict:
    """Authenticate and decode a sealed broker response."""
    try:
        ciphertext = base64.b64decode(encrypted_response, validate=True)
        if not ciphertext or len(ciphertext) > MAX_ENVELOPE_BYTES + 64:
            raise ControlEnvelopeError("encrypted broker response is too large or empty")
        plaintext = SealedBox(runner_private_key).decrypt(ciphertext)
        response = json.loads(plaintext.decode("utf-8"))
    except ControlEnvelopeError:
        raise
    except Exception as exc:
        raise ControlEnvelopeError("could not authenticate encrypted broker response") from exc
    if not isinstance(response, dict) or set(response) != _RESPONSE_FIELDS:
        raise ControlEnvelopeError("encrypted broker response has an invalid schema")
    if not isinstance(response.get("code"), str):
        raise ControlEnvelopeError("encrypted broker response has no Wormhole code")
    return response


def seal_response_code(runner_public_key: str, code: str) -> str:
    public_key = PublicKey(_decode_key(runner_public_key, PublicKey.SIZE, "runner public key"))
    encrypted = SealedBox(public_key).encrypt(code.encode("utf-8"))
    return base64.b64encode(encrypted).decode("ascii")


def open_response_code(runner_private_key: PrivateKey, encrypted_code: str) -> str:
    try:
        ciphertext = base64.b64decode(encrypted_code, validate=True)
        if not ciphertext or len(ciphertext) > 4096:
            raise ControlEnvelopeError("encrypted Wormhole code has invalid size")
        code = SealedBox(runner_private_key).decrypt(ciphertext).decode("utf-8")
    except ControlEnvelopeError:
        raise
    except Exception as exc:
        raise ControlEnvelopeError("could not decrypt broker response") from exc
    if len(code.split("-")) < 9:
        raise ControlEnvelopeError("broker returned a weak or malformed Wormhole code")
    return code
