"""Local OIDC-gated HTTP broker for Magic Wormhole payload delivery."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from twisted.internet import reactor

from .bundle import build_bundle
from .control_crypto import ControlEnvelopeError, load_control_private_key, open_request, seal_response_code
from .github_oidc import GitHubOIDCValidator, OIDCPolicy
from .registry import PayloadRegistry, RegistryError
from .wormhole_transfer import send_payload


_LOG = logging.getLogger("repack_upload.broker")
_REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_REQUEST_BODY = 16 * 1024


class BrokerError(RuntimeError):
    """The broker refused a transfer request."""


@dataclass(frozen=True)
class BrokerSettings:
    bind_host: str
    bind_port: int
    registry_path: Path
    staging_directory: Path
    control_private_key_path: Path
    mailbox_relay: str
    transit_relay: str
    lease_ttl_seconds: int
    oidc_policy: OIDCPolicy

    @classmethod
    def load(cls, path: str | Path) -> "BrokerSettings":
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BrokerError("cannot read broker configuration") from exc
        try:
            oidc = raw["oidc"]
            policy = OIDCPolicy(
                audience=oidc["audience"],
                repository_id=str(oidc["repository_id"]),
                repository_owner_id=str(oidc["repository_owner_id"]),
                workflow_ref=oidc["workflow_ref"],
                ref=oidc["ref"],
                event_names=tuple(oidc["event_names"]),
                actor_ids=tuple(str(x) for x in oidc["actor_ids"]),
                environment=oidc["environment"],
                workflow_shas=tuple(oidc.get("workflow_shas", [])),
            )
            ttl = raw.get("lease_ttl_seconds", 600)
            if isinstance(ttl, bool) or not isinstance(ttl, int) or not 60 <= ttl <= 900:
                raise ValueError("lease_ttl_seconds must be between 60 and 900")
            host = raw.get("bind_host", "127.0.0.1")
            if host not in {"127.0.0.1", "::1", "localhost"}:
                raise ValueError("the broker must bind to loopback; expose it through an HTTPS tunnel")
            port = raw.get("bind_port", 8765)
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("invalid bind_port")
            mailbox_relay = raw["mailbox_relay"]
            transit_relay = raw["transit_relay"]
            if not isinstance(mailbox_relay, str) or not mailbox_relay.startswith("wss://"):
                raise ValueError("mailbox_relay must be a WSS URL")
            if not isinstance(transit_relay, str) or not transit_relay.startswith("tcp:"):
                raise ValueError("transit_relay must be a tcp:HOST:PORT hint")
            registry_path = Path(raw["registry_path"])
            staging_directory = Path(raw["staging_directory"])
            control_private_key_path = Path(raw["control_private_key_path"])
            if not registry_path.is_absolute() or not staging_directory.is_absolute() or not control_private_key_path.is_absolute():
                raise ValueError("registry_path, staging_directory, and control_private_key_path must be absolute")
        except (KeyError, TypeError, ValueError) as exc:
            raise BrokerError(f"invalid broker configuration: {exc}") from exc
        return cls(
            bind_host=host,
            bind_port=port,
            registry_path=registry_path,
            staging_directory=staging_directory,
            control_private_key_path=control_private_key_path,
            mailbox_relay=mailbox_relay,
            transit_relay=transit_relay,
            lease_ttl_seconds=ttl,
            oidc_policy=policy,
        )


class LocalBroker:
    def __init__(self, settings: BrokerSettings, *, validator=None, registry=None, control_private_key=None):
        self.settings = settings
        self.validator = validator or GitHubOIDCValidator(settings.oidc_policy)
        self.control_private_key = control_private_key or load_control_private_key(settings.control_private_key_path)
        self.registry = registry or PayloadRegistry(settings.registry_path)
        self._lock = threading.Lock()
        self._active: dict[str, Any] | None = None
        self._seen_requests: set[tuple[str, str, str, str]] = set()\n        self._seen_request_ids: set[str] = set()
        self._server: ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None

    @staticmethod
    def _request_key(payload_id: str, claims: dict) -> tuple[str, str, str, str]:
        return (
            str(claims["repository_id"]),
            str(claims["run_id"]),
            str(claims["run_attempt"]),
            payload_id,
        )

    def begin_transfer(self, payload_id: str, request_id: str, claims: dict) -> dict:
        if not _REQUEST_ID_RE.fullmatch(request_id or ""):
            raise BrokerError("request_id must be a 128-bit lowercase hexadecimal value")
        spec = self.registry.authorize(payload_id, claims)
        key = self._request_key(payload_id, claims)

        with self._lock:
            if self._active is not None:
                raise BrokerError("another payload transfer is already active")
            if key in self._seen_requests or request_id in self._seen_request_ids:
                raise BrokerError("this workflow run has already requested a transfer")
            if len(self._seen_requests) >= 10_000:
                raise BrokerError("local replay cache is full; restart the broker during maintenance")
            self._seen_requests.add(key)
            self._seen_request_ids.add(request_id)
            active = {
                "request_id": request_id,
                "payload_id": payload_id,
                "run_id": str(claims["run_id"]),
                "status": "staging",
                "started_at": time.time(),
            }
            self._active = active

        transfer_id = uuid.uuid4().hex
        self.settings.staging_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.settings.staging_directory, 0o700)
        bundle_path = self.settings.staging_directory / f".{transfer_id}.bundle.zip"
        try:
            bundle = build_bundle(
                spec.source_root,
                spec.files,
                bundle_path,
                payload_id=payload_id,
                transfer_id=transfer_id,
                max_files=spec.max_files,
                max_total_bytes=spec.max_total_bytes,
            )
        except Exception:
            self._finish(active, "staging_failed")
            raise

        expires_at = time.time() + self.settings.lease_ttl_seconds
        code_future: concurrent.futures.Future = concurrent.futures.Future()

        def update(status: str):
            active["status"] = status
            active["updated_at"] = time.time()

        def start_on_reactor():
            d = send_payload(
                source_path=bundle.path,
                payload_id=payload_id,
                transfer_id=transfer_id,
                policy_decision_id=spec.approval_reference,
                mailbox_relay=self.settings.mailbox_relay,
                transit_relay=self.settings.transit_relay,
                ready_future=code_future,
                expires_at=expires_at,
                update=update,
            )
            active["deferred"] = d
            d.addCallbacks(
                lambda result: self._transfer_done(active, bundle.path, result),
                lambda failure: self._transfer_failed(active, bundle.path, failure),
            )

        reactor.callFromThread(start_on_reactor)
        try:
            code = code_future.result(timeout=min(30, self.settings.lease_ttl_seconds))
        except concurrent.futures.TimeoutError as exc:
            code_future.cancel()
            def cancel_source():
                pending = active.get("deferred")
                if pending is not None and not pending.called:
                    pending.cancel()
            reactor.callFromThread(cancel_source)
            raise BrokerError("Magic Wormhole could not allocate a transfer code") from exc
        except Exception as exc:
            raise BrokerError("Magic Wormhole could not start the transfer") from exc

        if not isinstance(code, str) or len(code.split("-")) < 9:
            self._transfer_failed(active, bundle.path, BrokerError("weak or malformed Wormhole code"))
            raise BrokerError("Magic Wormhole returned a code below the configured strength")
        active["status"] = "waiting_for_runner"
        active["transfer_id"] = transfer_id
        active["expires_at"] = expires_at

        return {
            "transfer_id": transfer_id,
            "payload_id": payload_id,
            "code": code,
            "expires_at": int(expires_at),
            "max_ciphertext_bytes": spec.max_total_bytes + 64 * 1024 * 1024,
        }

    def _finish(self, active: dict, status: str):
        active["status"] = status
        active["finished_at"] = time.time()
        with self._lock:
            if self._active is active:
                self._active = None

    def _transfer_done(self, active: dict, bundle_path: Path, result):
        try:
            bundle_path.unlink()
        except FileNotFoundError:
            pass
        self._finish(active, "complete")
        _LOG.info("payload transfer completed id=%s payload=%s", result["transfer_id"], result["payload_id"])
        return result

    def _transfer_failed(self, active: dict, bundle_path: Path, failure):
        try:
            bundle_path.unlink()
        except FileNotFoundError:
            pass
        self._finish(active, "failed")
        # Do not log raw exception strings: they may contain local paths or secrets.
        _LOG.warning("payload transfer failed request=%s", active["request_id"])
        return failure

    def status(self) -> dict:
        with self._lock:
            if self._active is None:
                return {"active": False}
            return {
                "active": True,
                "payload_id": self._active.get("payload_id"),
                "transfer_id": self._active.get("transfer_id"),
                "status": self._active.get("status"),
                "expires_at": self._active.get("expires_at"),
            }

    def start_http(self):
        if self._server is not None:
            raise BrokerError("broker HTTP server is already running")
        broker = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                # Default logging includes request paths and can accidentally
                # leak sensitive query values. The broker has no query routes.
                return

            def _respond(self, status: int, body: dict | None = None):
                raw = b"" if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Pragma", "no-cache")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(raw)))
                if body is not None:
                    self.send_header("Content-Type", "application/json")
                self.end_headers()
                if raw:
                    self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/healthz":
                    self._respond(204)
                else:
                    self._respond(404, {"error": "not_found"})

            def do_POST(self):
                if self.path != "/v1/transfers":
                    self._respond(404, {"error": "not_found"})
                    return
                content_length = self.headers.get("Content-Length")
                if not content_length or not content_length.isdigit():
                    self._respond(411, {"error": "content_length_required"})
                    return
                length = int(content_length)
                if length <= 0 or length > MAX_REQUEST_BODY:
                    self._respond(413, {"error": "request_too_large"})
                    return
                if self.headers.get_content_type() != "application/json":
                    self._respond(415, {"error": "application_json_required"})
                    return
                try:
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(body, dict) or set(body) != {"encrypted_request"}:
                        raise ValueError("invalid request")
                    request = open_request(broker.control_private_key, body["encrypted_request"])
                    claims = broker.validator.validate(request["oidc_token"])
                    result = broker.begin_transfer(request["payload_id"], request["request_id"], claims)
                    encrypted_code = seal_response_code(request["runner_public_key"], result.pop("code"))
                    result["code_envelope"] = encrypted_code
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                    self._respond(400, {"error": "invalid_request"})
                    return
                except ControlEnvelopeError:
                    self._respond(400, {"error": "invalid_encrypted_request"})
                    return
                except RegistryError:
                    self._respond(403, {"error": "payload_not_authorized"})
                    return
                except BrokerError as exc:
                    message = str(exc)
                    self._respond(409 if "already active" in message or "already requested" in message else 503,
                                  {"error": "transfer_unavailable"})
                    return
                except PermissionError:
                    self._respond(403, {"error": "workflow_not_authorized"})
                    return
                except Exception:
                    self._respond(500, {"error": "broker_error"})
                    return
                self._respond(200, result)

        self._server = ThreadingHTTPServer(
            (self.settings.bind_host, self.settings.bind_port), Handler
        )
        self._server.daemon_threads = True
        self._server_thread = threading.Thread(
            target=self._server.serve_forever,
            name="repack-upload-http",
            daemon=True,
        )
        self._server_thread.start()
        _LOG.info(
            "local broker listening on %s:%d",
            self.settings.bind_host,
            self.settings.bind_port,
        )

    def stop_http(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._server_thread is not None:
            self._server_thread.join(timeout=5)
            self._server_thread = None


def run_broker(config_path: str | Path):
    settings = BrokerSettings.load(config_path)
    broker = LocalBroker(settings)

    def start():
        broker.start_http()

    reactor.callWhenRunning(start)
    try:
        reactor.run()
    finally:
        broker.stop_http()
