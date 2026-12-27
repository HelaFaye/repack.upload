from __future__ import annotations

import base64
import json
import time

from nacl.public import PrivateKey

import repack_upload.runner as runner
from repack_upload.control_crypto import open_request, seal_response_code


CODE = "123-aardvark-adviser-absurd-adult-amulet-artist-aztec-baboon"


class _Response:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit=-1):
        return self.body


def test_request_transfer_uses_sealed_control_and_opens_one_time_code(monkeypatch):
    broker_private = PrivateKey.generate()
    broker_public = base64.b64encode(bytes(broker_private.public_key)).decode("ascii")
    now = int(time.time())
    captured = {}

    monkeypatch.setattr(runner, "_actions_oidc_token", lambda _audience: "signed-oidc-token")

    def fake_urlopen(request, timeout=45):
        assert timeout == 45
        assert request.full_url == "https://broker.example.test/v1/transfers"
        assert request.get_header("Cache-control") == "no-store"
        body = json.loads(request.data.decode("utf-8"))
        assert set(body) == {"encrypted_request"}
        opened = open_request(broker_private, body["encrypted_request"])
        captured.update(opened)
        response = {
            "transfer_id": "a" * 32,
            "payload_id": "fixture-a",
            "code_envelope": seal_response_code(opened["runner_public_key"], CODE),
            "expires_at": now + 300,
            "transfer_expires_at": now + 1800,
            "max_ciphertext_bytes": 1024 * 1024,
        }
        return _Response(json.dumps(response).encode("utf-8"))

    monkeypatch.setattr(runner.urllib.request, "urlopen", fake_urlopen)

    result = runner.request_transfer(
        broker_url="https://broker.example.test",
        payload_id="fixture-a",
        broker_public_key=broker_public,
    )

    assert captured["payload_id"] == "fixture-a"
    assert captured["oidc_token"] == "signed-oidc-token"
    assert result["code"] == CODE
    assert result["transfer_id"] == "a" * 32
    assert result["max_ciphertext_bytes"] == 1024 * 1024


def test_runner_rejects_plain_http_broker_url(monkeypatch):
    monkeypatch.setattr(runner, "_actions_oidc_token", lambda _audience: "unused")
    try:
        runner.request_transfer(
            broker_url="http://broker.example.test",
            payload_id="fixture-a",
            broker_public_key="unused",
        )
    except runner.RunnerError as exc:
        assert "HTTPS" in str(exc)
    else:
        raise AssertionError("non-loopback HTTP broker URL was accepted")


def test_magic_wormhole_runtime_dependencies_are_imported():
    import repack_upload.wormhole_transfer as transfer

    assert callable(transfer.time.time)
    assert transfer.concurrent.futures.Future
    assert transfer.MAX_CIPHERTEXT_BYTES > 0
