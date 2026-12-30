"""Magic Wormhole peer adapter with file encryption before Transit.

This module uses the upstream Wormhole API and Transit record-pipe interface.
The transfer format and manifest are owned by repack.upload; no upstream
command-line output is parsed.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import stat
import tempfile
import time
import uuid
from pathlib import Path

from twisted.internet import defer, reactor, threads
from twisted.internet.defer import inlineCallbacks
from twisted.protocols import basic

from wormhole import create
from wormhole.transit import TransitReceiver, TransitSender

from .bundle import build_bundle, BundleFile
from .payload_crypto import decrypt_file, derive_payload_key, encrypt_file
from .path_policy import has_link_or_reparse_component, is_link_or_reparse_point


APP_ID = "org.helafaye.repack-upload/ci-payload/v1"
TRANSIT_KEY_PURPOSE = APP_ID + "/transit-key/v1"
CONTROL_FORMAT = "repack-upload/wormhole-control/1"
CODE_WORDS = 8
MAX_CONTROL_BYTES = 96 * 1024
MAX_CIPHERTEXT_BYTES = 16 * 1024**3
_TRANSFER_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_PAYLOAD_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")


class WormholeTransferError(RuntimeError):
    """A Wormhole payload transfer failed or violated its protocol."""


def new_transfer_id() -> str:
    return uuid.uuid4().hex


def _encode_control(message: dict) -> bytes:
    value = {"format": CONTROL_FORMAT, **message}
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_CONTROL_BYTES:
        raise WormholeTransferError("Wormhole control message exceeds the size limit")
    return encoded


def _decode_control(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > MAX_CONTROL_BYTES:
        raise WormholeTransferError("invalid or oversized Wormhole control message")
    try:
        message = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WormholeTransferError("invalid Wormhole control message") from exc
    if not isinstance(message, dict) or message.pop("format", None) != CONTROL_FORMAT:
        raise WormholeTransferError("unsupported Wormhole control protocol")
    return message


def _validate_transfer_request(payload_id: str, transfer_id: str) -> None:
    if not isinstance(payload_id, str) or not _PAYLOAD_ID_RE.fullmatch(payload_id):
        raise WormholeTransferError("invalid payload ID")
    if not isinstance(transfer_id, str) or not _TRANSFER_ID_RE.fullmatch(transfer_id):
        raise WormholeTransferError("invalid transfer ID")


def _prepare_output_directory(path: str | Path) -> Path:
    """Create a private receiver directory and reject a symlink/non-directory."""
    directory = Path(path)
    try:
        if has_link_or_reparse_component(directory):
            raise WormholeTransferError("receiver output must be a real directory, not a symlink or reparse point")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if has_link_or_reparse_component(directory):
            raise WormholeTransferError("receiver output directory changed to a symlink or reparse point")
        metadata = directory.lstat()
        if is_link_or_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise WormholeTransferError("receiver output must be a real directory, not a symlink or reparse point")
        os.chmod(directory, 0o700)
    except WormholeTransferError:
        raise
    except OSError as exc:
        raise WormholeTransferError("could not prepare private receiver output directory") from exc
    return directory


def _validate_offer(
    message: dict,
    *,
    expected_payload_id: str,
    expected_transfer_id: str,
    max_ciphertext_bytes: int = MAX_CIPHERTEXT_BYTES,
) -> dict:
    if message.get("type") != "offer":
        raise WormholeTransferError("expected a payload offer")
    if message.get("payload_id") != expected_payload_id:
        raise WormholeTransferError("payload ID does not match the request")
    if message.get("transfer_id") != expected_transfer_id:
        raise WormholeTransferError("transfer ID does not match the request")

    manifest = message.get("manifest")
    hints = message.get("transit_hints")
    if not isinstance(manifest, dict) or not isinstance(hints, list):
        raise WormholeTransferError("payload offer is incomplete")
    if manifest.get("payload_id") != expected_payload_id:
        raise WormholeTransferError("manifest payload ID mismatch")
    if manifest.get("transfer_id") != expected_transfer_id:
        raise WormholeTransferError("manifest transfer ID mismatch")
    size = manifest.get("ciphertext_size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= max_ciphertext_bytes:
        raise WormholeTransferError("ciphertext size is outside the configured limit")
    decision_id = manifest.get("policy_decision_id")
    if not isinstance(decision_id, str) or not decision_id or len(decision_id) > 128:
        raise WormholeTransferError("manifest policy decision ID is missing")
    return manifest


def _filter_peer_relay_hints(peer_hints: list, local_hints: list) -> list:
    """Accept only relay endpoints already trusted by local configuration.

    Transit direct-tcp hints are peer-controlled host/port pairs. They are
    deliberately discarded so an authenticated peer cannot make this process
    open arbitrary outbound connections (including to local/private networks).
    """
    if not isinstance(peer_hints, list) or not isinstance(local_hints, list):
        raise WormholeTransferError("invalid Transit connection hints")

    allowed = {}
    for local_hint in local_hints:
        if not isinstance(local_hint, dict) or local_hint.get("type") != "relay-v1":
            continue
        endpoints = local_hint.get("hints")
        if not isinstance(endpoints, list):
            continue
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or endpoint.get("type") != "direct-tcp-v1":
                continue
            hostname = endpoint.get("hostname")
            port = endpoint.get("port")
            if (
                isinstance(hostname, str)
                and hostname.strip()
                and len(hostname) <= 253
                and not isinstance(port, bool)
                and isinstance(port, int)
                and 1 <= port <= 65535
            ):
                key = (hostname.strip().rstrip(".").casefold(), port)
                allowed[key] = dict(endpoint)

    if not allowed:
        raise WormholeTransferError("no locally configured Transit relay is available")

    matched = {}
    for peer_hint in peer_hints:
        if not isinstance(peer_hint, dict) or peer_hint.get("type") != "relay-v1":
            # In particular, do not pass peer-supplied direct-tcp-v1 or tor-tcp-v1 hints.
            continue
        endpoints = peer_hint.get("hints")
        if not isinstance(endpoints, list):
            continue
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or endpoint.get("type") != "direct-tcp-v1":
                continue
            hostname = endpoint.get("hostname")
            port = endpoint.get("port")
            if not isinstance(hostname, str) or isinstance(port, bool) or not isinstance(port, int):
                continue
            key = (hostname.strip().rstrip(".").casefold(), port)
            if key in allowed:
                # Copy the locally configured endpoint, not untrusted peer fields.
                matched[key] = allowed[key]

    if not matched:
        raise WormholeTransferError("peer did not advertise the locally configured Transit relay")
    return [{"type": "relay-v1", "hints": list(matched.values())}]


def _send(w, message: dict) -> None:
    w.send_message(_encode_control(message))


@inlineCallbacks
def send_payload(
    *,
    source_root: str | Path,
    files: tuple[BundleFile, ...],
    bundle_path: str | Path,
    max_files: int,
    max_total_bytes: int,
    payload_id: str,
    transfer_id: str,
    policy_decision_id: str,
    mailbox_relay: str,
    transit_relay: str,
    ready_future,
    code_expires_at: float,
    transfer_expires_at: float,
    update=None,
):
    """Allocate a one-time code, encrypt the bundle, and send it to its peer.

    `ready_future` is a concurrent.futures.Future completed with the code only
    after the upstream mailbox has allocated it. The function then waits for
    the runner to redeem that code and performs the complete transfer.
    """
    _validate_transfer_request(payload_id, transfer_id)
    source_root = Path(source_root)
    bundle_path = Path(bundle_path)
    ciphertext_path = bundle_path.parent / f".{transfer_id}.payload.enc"
    w = None
    pipe = None
    ts = None
    bundle_created = False
    ciphertext_created = False

    try:
        w = create(APP_ID, mailbox_relay, reactor)
        remaining = code_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("code lease expired before mailbox setup")
        yield w.get_welcome().addTimeout(remaining, reactor)
        w.allocate_code(CODE_WORDS)
        remaining = code_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("code lease expired while allocating code")
        code = yield w.get_code().addTimeout(remaining, reactor)
        if not ready_future.done():
            try:
                ready_future.set_result(code)
            except concurrent.futures.InvalidStateError as exc:
                raise WormholeTransferError("broker cancelled the transfer before publishing its code") from exc

        remaining = code_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("Wormhole code expired before runner connected")
        yield w.get_verifier().addTimeout(remaining, reactor)

        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer deadline expired after peer verification")
        if update:
            update("bundling")
        bundle = yield threads.deferToThread(
            build_bundle,
            source_root,
            files,
            bundle_path,
            payload_id=payload_id,
            transfer_id=transfer_id,
            max_files=max_files,
            max_total_bytes=max_total_bytes,
        )
        bundle_created = True

        payload_key = derive_payload_key(w, transfer_id)
        if update:
            update("encrypting")
        manifest = yield threads.deferToThread(
            encrypt_file,
            bundle.path,
            ciphertext_path,
            payload_key,
            transfer_id=transfer_id,
            payload_id=payload_id,
            policy_decision_id=policy_decision_id,
        )
        ciphertext_created = True

        ts = TransitSender(transit_relay, no_listen=True, reactor=reactor)
        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer deadline expired before Transit hints")
        sender_hints = yield ts.get_connection_hints().addTimeout(remaining, reactor)
        _send(w, {
            "type": "offer",
            "payload_id": payload_id,
            "transfer_id": transfer_id,
            "manifest": manifest,
            "transit_hints": sender_hints,
        })

        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer request expired before receiver accepted")
        response = _decode_control(
            (yield w.get_message().addTimeout(remaining, reactor))
        )
        if response.get("type") != "accept":
            raise WormholeTransferError("runner rejected the payload offer")
        receiver_hints = response.get("transit_hints")
        if not isinstance(receiver_hints, list):
            raise WormholeTransferError("runner supplied invalid Transit hints")
        ts.add_connection_hints(_filter_peer_relay_hints(receiver_hints, sender_hints))
        ts.set_transit_key(w.derive_key(TRANSIT_KEY_PURPOSE, ts.TRANSIT_KEY_LENGTH))

        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer request expired before Transit connection")
        pipe = yield ts.connect().addTimeout(remaining, reactor)
        if update:
            update("sending")

        file_size = manifest["ciphertext_size"]
        hasher = hashlib.sha256()
        with ciphertext_path.open("rb") as encrypted:
            sender = basic.FileSender()

            def hash_block(data):
                hasher.update(data)
                return data

            if file_size:
                remaining = transfer_expires_at - time.time()
                if remaining <= 0:
                    raise WormholeTransferError("transfer request expired during upload")
                yield sender.beginFileTransfer(encrypted, pipe, transform=hash_block).addTimeout(
                    remaining, reactor
                )

        if hasher.hexdigest() != manifest["ciphertext_sha256"]:
            raise WormholeTransferError("ciphertext changed during transfer")
        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer request expired waiting for receipt")
        ack = _decode_control(
            (yield pipe.receive_record().addTimeout(remaining, reactor))
        )
        if (
            ack.get("type") != "ack"
            or ack.get("ciphertext_sha256") != manifest["ciphertext_sha256"]
            or ack.get("ciphertext_size") != file_size
        ):
            raise WormholeTransferError("runner did not acknowledge the verified ciphertext")
        pipe.close()
        pipe = None
        if update:
            update("complete")
        return {
            "transfer_id": transfer_id,
            "payload_id": payload_id,
            "ciphertext_size": file_size,
            "ciphertext_sha256": manifest["ciphertext_sha256"],
            "plaintext_sha256": manifest["plaintext_sha256"],
            "status": "complete",
        }
    except Exception as exc:
        if not ready_future.done():
            try:
                ready_future.set_exception(exc)
            except concurrent.futures.InvalidStateError:
                pass
        if update:
            update("failed")
        raise
    finally:
        if pipe is not None:
            try:
                pipe.close()
            except Exception:
                pass
        # no_listen=True means Transit opened no peer-reachable listener.
        if w is not None:
            try:
                yield w.close()
            except Exception:
                pass
        if ciphertext_created:
            try:
                ciphertext_path.unlink()
            except FileNotFoundError:
                pass
        if bundle_created:
            try:
                bundle_path.unlink()
            except FileNotFoundError:
                pass


@inlineCallbacks
def receive_payload(
    *,
    code: str,
    payload_id: str,
    transfer_id: str,
    output_directory: str | Path,
    mailbox_relay: str,
    transit_relay: str,
    code_expires_at: float,
    transfer_expires_at: float,
    max_ciphertext_bytes: int = MAX_CIPHERTEXT_BYTES,
    update=None,
):
    """Receive ciphertext, verify it, decrypt it, and publish the bundle."""
    _validate_transfer_request(payload_id, transfer_id)
    output_directory = _prepare_output_directory(output_directory)
    final_path = output_directory / f"{transfer_id}.zip"
    cipher_fd, cipher_name = tempfile.mkstemp(
        prefix=f".{transfer_id}.", suffix=".ciphertext.part", dir=output_directory
    )
    os.chmod(cipher_name, 0o600)
    ciphertext_path = Path(cipher_name)
    plain_partial = output_directory / f".{transfer_id}.plaintext.part"
    w = None
    tr = None
    pipe = None
    plaintext_published = False
    final_created = False

    try:
        w = create(APP_ID, mailbox_relay, reactor)
        remaining = code_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("Wormhole code lease expired before receiver setup")
        yield w.get_welcome().addTimeout(remaining, reactor)
        w.set_code(code)
        yield w.get_code()
        remaining = code_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("Wormhole code lease expired before peer verification")
        yield w.get_verifier().addTimeout(remaining, reactor)
        payload_key = derive_payload_key(w, transfer_id)

        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer request expired before offer")
        offer = _decode_control((yield w.get_message().addTimeout(remaining, reactor)))
        manifest = _validate_offer(
            offer,
            expected_payload_id=payload_id,
            expected_transfer_id=transfer_id,
            max_ciphertext_bytes=max_ciphertext_bytes,
        )

        tr = TransitReceiver(transit_relay, no_listen=True, reactor=reactor)
        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer deadline expired before receiver Transit hints")
        receiver_hints = yield tr.get_connection_hints().addTimeout(remaining, reactor)
        tr.add_connection_hints(_filter_peer_relay_hints(offer["transit_hints"], receiver_hints))
        tr.set_transit_key(w.derive_key(TRANSIT_KEY_PURPOSE, tr.TRANSIT_KEY_LENGTH))
        _send(w, {"type": "accept", "transit_hints": receiver_hints})

        remaining = transfer_expires_at - time.time()
        if remaining <= 0:
            raise WormholeTransferError("transfer request expired before Transit connection")
        pipe = yield tr.connect().addTimeout(remaining, reactor)
        if update:
            update("receiving")

        ciphertext_hash = hashlib.sha256()
        with os.fdopen(cipher_fd, "wb", closefd=True) as encrypted:
            cipher_fd = -1
            remaining = transfer_expires_at - time.time()
            if remaining <= 0:
                raise WormholeTransferError("transfer request expired during download")
            received = yield pipe.writeToFile(
                encrypted,
                manifest["ciphertext_size"],
                hasher=ciphertext_hash.update,
            ).addTimeout(remaining, reactor)
            encrypted.flush()
            os.fsync(encrypted.fileno())

        if (
            received != manifest["ciphertext_size"]
            or ciphertext_hash.hexdigest() != manifest["ciphertext_sha256"]
            or ciphertext_path.stat().st_size != manifest["ciphertext_size"]
        ):
            raise WormholeTransferError("received ciphertext length or SHA-256 mismatch")

        if update:
            update("decrypting")
        result = yield threads.deferToThread(
            decrypt_file,
            ciphertext_path,
            plain_partial,
            payload_key,
            manifest,
        )
        if result["payload_id"] != payload_id or result["transfer_id"] != transfer_id:
            raise WormholeTransferError("decrypted payload identity mismatch")

        # Publish atomically without overwriting a previous transfer.
        os.link(plain_partial, final_path)
        final_created = True
        plain_partial.unlink()

        yield pipe.send_record(_encode_control({
            "type": "ack",
            "ciphertext_size": manifest["ciphertext_size"],
            "ciphertext_sha256": manifest["ciphertext_sha256"],
        }))
        yield pipe.close()
        pipe = None
        # Keep the published plaintext only after the sender has received the
        # verified-ciphertext acknowledgement and the Transit pipe has closed.
        plaintext_published = True
        if update:
            update("complete")
        return {
            "path": str(final_path),
            "transfer_id": transfer_id,
            "payload_id": payload_id,
            **result,
        }
    except Exception:
        if update:
            update("failed")
        raise
    finally:
        if cipher_fd >= 0:
            os.close(cipher_fd)
        if pipe is not None:
            try:
                pipe.close()
            except Exception:
                pass
        if tr is not None:
            try:
                tr._stop_listening()
            except Exception:
                pass
        if w is not None:
            try:
                yield w.close()
            except Exception:
                pass
        try:
            ciphertext_path.unlink()
        except FileNotFoundError:
            pass
        try:
            plain_partial.unlink()
        except FileNotFoundError:
            pass
        if final_created and not plaintext_published:
            try:
                final_path.unlink()
            except FileNotFoundError:
                pass
