"""GitHub Actions runner client for the local encrypted-payload broker."""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from nacl.public import PrivateKey

from .control_crypto import ControlEnvelopeError, open_response, seal_request


class RunnerError(RuntimeError):
    """The CI runner could not request or receive its payload."""


def _actions_oidc_token(audience: str) -> str:
    request_url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not request_url or not request_token:
        raise RunnerError("GitHub Actions OIDC is unavailable; grant id-token: write to this job")

    parts = urllib.parse.urlsplit(request_url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, value) for key, value in query if key != "audience"]
    query.append(("audience", audience))
    url = urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), parts.fragment)
    )
    request = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {request_token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.loads(response.read(64 * 1024).decode("utf-8"))
    except Exception as exc:
        raise RunnerError("could not obtain GitHub Actions OIDC token") from exc
    token = body.get("value") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise RunnerError("GitHub Actions did not return an OIDC token")
    return token


def _validate_broker_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise RunnerError("broker URL must use HTTPS")
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or parsed.username or parsed.password:
        raise RunnerError("invalid broker URL")
    if parsed.query or parsed.fragment:
        raise RunnerError("broker URL must not contain a query or fragment")
    return value.rstrip("/")


def request_transfer(
    *,
    broker_url: str,
    payload_id: str,
    audience: str = "repack-upload-broker",
    broker_public_key: str | None = None,
) -> dict:
    broker_url = _validate_broker_url(broker_url)
    token = _actions_oidc_token(audience)
    broker_public_key = broker_public_key or os.environ.get("REPACK_UPLOAD_BROKER_PUBLIC_KEY")
    if not broker_public_key:
        raise RunnerError("REPACK_UPLOAD_BROKER_PUBLIC_KEY is not configured")
    runner_private_key = PrivateKey.generate()
    encrypted_request = seal_request(broker_public_key, {
        "payload_id": payload_id,
        "request_id": uuid.uuid4().hex,
        "oidc_token": token,
        "runner_public_key": base64.b64encode(
            bytes(runner_private_key.public_key)
        ).decode("ascii"),
    })
    body = json.dumps({
        "encrypted_request": encrypted_request,
    }, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        broker_url + "/v1/transfers",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Cache-Control": "no-store",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            data = json.loads(response.read(64 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Do not include response bodies or credentials in surfaced errors.
        raise RunnerError(f"broker refused transfer request (HTTP {exc.code})") from exc
    except Exception as exc:
        raise RunnerError("could not contact the local payload broker") from exc

    if not isinstance(data, dict) or set(data) != {"encrypted_response"}:
        raise RunnerError("broker returned an incomplete encrypted transfer response")
    if not isinstance(data["encrypted_response"], str):
        raise RunnerError("broker returned an invalid encrypted response")
    try:
        data = open_response(runner_private_key, data["encrypted_response"])
    except ControlEnvelopeError as exc:
        raise RunnerError("could not decrypt the broker's one-time response") from exc
    required = {
        "transfer_id", "payload_id", "code",
        "expires_at", "transfer_expires_at", "max_ciphertext_bytes",
    }
    if not isinstance(data, dict) or set(data) != required:
        raise RunnerError("broker returned an invalid decrypted transfer response")
    if data["payload_id"] != payload_id:
        raise RunnerError("broker response payload ID mismatch")
    transfer_id = data["transfer_id"]
    if not isinstance(transfer_id, str) or len(transfer_id) != 32:
        raise RunnerError("broker returned an invalid transfer ID")
    code = data["code"]
    if not isinstance(code, str) or len(code.split("-")) < 9:
        raise RunnerError("broker returned an invalid one-time Wormhole code")
    for expiry_field in ("expires_at", "transfer_expires_at"):
        expiry = data[expiry_field]
        if isinstance(expiry, bool) or not isinstance(expiry, int):
            raise RunnerError("broker returned an invalid transfer expiry")
        if expiry <= int(time.time()):
            raise RunnerError("broker returned an expired transfer")
    if data["transfer_expires_at"] < data["expires_at"]:
        raise RunnerError("broker returned an invalid deadline ordering")
    max_ciphertext = data["max_ciphertext_bytes"]
    if isinstance(max_ciphertext, bool) or not isinstance(max_ciphertext, int) or max_ciphertext <= 0:
        raise RunnerError("broker returned an invalid payload size limit")
    return data


def receive_from_broker(
    *,
    broker_url: str,
    payload_id: str,
    output_directory: str | Path,
    audience: str = "repack-upload-broker",
    mailbox_relay: str = "wss://relay.magic-wormhole.io/v1",
    transit_relay: str = "tcp:transit.magic-wormhole.io:4001",
) -> dict:
    from twisted.internet.task import react

    from .wormhole_transfer import receive_payload

    request = request_transfer(
        broker_url=broker_url,
        payload_id=payload_id,
        audience=audience,
    )
    def run(reactor):
        return receive_payload(
            code=request["code"],
            payload_id=payload_id,
            transfer_id=request["transfer_id"],
            output_directory=output_directory,
            mailbox_relay=mailbox_relay,
            transit_relay=transit_relay,
            code_expires_at=float(request["expires_at"]),
            transfer_expires_at=float(request["transfer_expires_at"]),
            max_ciphertext_bytes=request["max_ciphertext_bytes"],
        )

    react(run)
    return {
        "path": str(Path(output_directory) / f"{request['transfer_id']}.zip"),
        "payload_id": payload_id,
        "transfer_id": request["transfer_id"],
    }
