"""Local OIDC-gated HTTP broker for Magic Wormhole payload delivery."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import re
import sqlite3
import subprocess
import threading
import urllib.error
import urllib.request
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import stat
from typing import Any

from twisted.internet import reactor

from .control_crypto import ControlEnvelopeError, load_control_private_key, open_request, seal_response
from .github_oidc import GitHubOIDCValidator, OIDCPolicy
from .registry import PayloadRegistry, RegistryError
from .path_policy import has_link_or_reparse_component, is_link_or_reparse_point
from .wormhole_transfer import MAX_CIPHERTEXT_BYTES, send_payload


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
    state_path: Path
    mailbox_relay: str
    transit_relay: str
    lease_ttl_seconds: int
    transfer_timeout_seconds: int
    tunnel_public_url: str | None
    tunnel_command: tuple[str, ...]
    tunnel_startup_timeout_seconds: int
    oidc_policy: OIDCPolicy

    @classmethod
    def load(cls, path: str | Path) -> "BrokerSettings":
        try:
            config_path = Path(path)
            if has_link_or_reparse_component(config_path):
                raise OSError("broker config path contains a link or reparse point")
            config_info = config_path.lstat()
            if is_link_or_reparse_point(config_info) or not stat.S_ISREG(config_info.st_mode):
                raise OSError("broker config must be a regular file")
            raw = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BrokerError("cannot read broker configuration") from exc
        try:
            oidc = raw["oidc"]
            workflow_shas = oidc.get("workflow_shas")
            if (
                not isinstance(workflow_shas, list)
                or not workflow_shas
                or any(
                    not isinstance(sha, str)
                    or not re.fullmatch(r"[0-9a-f]{40}", sha)
                    for sha in workflow_shas
                )
            ):
                raise ValueError(
                    "oidc.workflow_shas must contain at least one reviewed 40-character lowercase SHA-1 commit ID"
                )
            policy = OIDCPolicy(
                audience=oidc["audience"],
                repository_id=str(oidc["repository_id"]),
                repository_owner_id=str(oidc["repository_owner_id"]),
                workflow_ref=oidc["workflow_ref"],
                ref=oidc["ref"],
                event_names=tuple(oidc["event_names"]),
                actor_ids=tuple(str(x) for x in oidc["actor_ids"]),
                environment=oidc["environment"],
                workflow_shas=tuple(workflow_shas),
            )
            ttl = raw.get("lease_ttl_seconds", 300)
            if isinstance(ttl, bool) or not isinstance(ttl, int) or not 60 <= ttl <= 600:
                raise ValueError("lease_ttl_seconds must be between 60 and 600")
            transfer_timeout = raw.get("transfer_timeout_seconds", 3600)
            if (
                isinstance(transfer_timeout, bool)
                or not isinstance(transfer_timeout, int)
                or not 60 <= transfer_timeout <= 7200
            ):
                raise ValueError("transfer_timeout_seconds must be between 60 and 7200")
            host = raw.get("bind_host", "127.0.0.1")
            if host not in {"127.0.0.1", "localhost"}:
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
            tunnel = raw.get("tunnel", {})
            if not isinstance(tunnel, dict):
                raise ValueError("tunnel configuration must be an object")
            tunnel_public_url = tunnel.get("public_url")
            tunnel_command = tunnel.get("command", [])
            tunnel_startup_timeout = tunnel.get("startup_timeout_seconds", 60)
            if tunnel_public_url is not None:
                from urllib.parse import urlsplit
                if not isinstance(tunnel_public_url, str):
                    raise ValueError("tunnel.public_url must be a string")
                parsed_tunnel_url = urlsplit(tunnel_public_url)
                if (
                    parsed_tunnel_url.scheme != "https"
                    or not parsed_tunnel_url.netloc
                    or parsed_tunnel_url.username
                    or parsed_tunnel_url.password
                    or parsed_tunnel_url.query
                    or parsed_tunnel_url.fragment
                ):
                    raise ValueError("tunnel.public_url must be a clean HTTPS URL")
                tunnel_public_url = tunnel_public_url.rstrip("/")
            if (
                not isinstance(tunnel_command, list)
                or any(not isinstance(arg, str) or not arg for arg in tunnel_command)
            ):
                raise ValueError("tunnel.command must be an argv array of non-empty strings")
            if tunnel_command and not tunnel_public_url:
                raise ValueError("tunnel.public_url is required when tunnel.command is configured")
            if (
                isinstance(tunnel_startup_timeout, bool)
                or not isinstance(tunnel_startup_timeout, int)
                or not 5 <= tunnel_startup_timeout <= 300
            ):
                raise ValueError("tunnel.startup_timeout_seconds must be between 5 and 300")
            registry_path = Path(raw["registry_path"])
            staging_directory = Path(raw["staging_directory"])
            control_private_key_path = Path(raw["control_private_key_path"])
            state_path = Path(raw["state_path"])
            if not registry_path.is_absolute() or not staging_directory.is_absolute() or not control_private_key_path.is_absolute() or not state_path.is_absolute():
                raise ValueError("registry_path, staging_directory, control_private_key_path, and state_path must be absolute")
        except (KeyError, TypeError, ValueError) as exc:
            raise BrokerError(f"invalid broker configuration: {exc}") from exc
        return cls(
            bind_host=host,
            bind_port=port,
            registry_path=registry_path,
            staging_directory=staging_directory,
            control_private_key_path=control_private_key_path,
            state_path=state_path,
            mailbox_relay=mailbox_relay,
            transit_relay=transit_relay,
            lease_ttl_seconds=ttl,
            transfer_timeout_seconds=transfer_timeout,
            tunnel_public_url=tunnel_public_url,
            tunnel_command=tuple(tunnel_command),
            tunnel_startup_timeout_seconds=tunnel_startup_timeout,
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
        self._server: ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None
        self._tunnel_process: subprocess.Popen | None = None

    def _record_request(self, request_id: str, payload_id: str, claims: dict):
        path = self.settings.state_path
        if has_link_or_reparse_component(path.parent):
            raise BrokerError("broker state directory or an ancestor is a link or reparse point")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if has_link_or_reparse_component(path.parent) or has_link_or_reparse_component(path):
            raise BrokerError("broker state path contains a link or reparse point")
        if path.exists() and not path.is_file():
            raise BrokerError("broker state path must be a regular file")
        if path.exists():
            try:
                os.chmod(path, 0o600)
            except OSError as exc:
                raise BrokerError("broker state database permissions are unsafe") from exc
        old_umask = os.umask(0o077)
        try:
            connection = sqlite3.connect(path, timeout=10)
        finally:
            os.umask(old_umask)
        if has_link_or_reparse_component(path):
            connection.close()
            raise BrokerError("broker state path resolved through a link or reparse point")
        try:
            with connection as db:
                db.execute("PRAGMA busy_timeout=10000")
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS transfer_requests (
                        request_id TEXT PRIMARY KEY,
                        repository_id TEXT NOT NULL,
                        run_id TEXT NOT NULL,
                        run_attempt TEXT NOT NULL,
                        payload_id TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        UNIQUE(repository_id, run_id, run_attempt)
                    )
                    """
                )
                db.execute("DELETE FROM transfer_requests WHERE created_at < ?", (time.time() - 30 * 86400,))
                try:
                    db.execute(
                        "INSERT INTO transfer_requests "
                        "(request_id, repository_id, run_id, run_attempt, payload_id, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            request_id,
                            str(claims["repository_id"]),
                            str(claims["run_id"]),
                            str(claims["run_attempt"]),
                            payload_id,
                            time.time(),
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise BrokerError("this workflow run attempt has already requested a payload") from exc
        finally:
            connection.close()
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            raise BrokerError("could not restrict broker state database permissions") from exc

    def begin_transfer(self, payload_id: str, request_id: str, claims: dict) -> dict:
        if not _REQUEST_ID_RE.fullmatch(request_id or ""):
            raise BrokerError("request_id must be a 128-bit lowercase hexadecimal value")
        spec = self.registry.authorize(payload_id, claims)
        with self._lock:
            if self._active is not None:
                raise BrokerError("another payload transfer is already active")
            self._record_request(request_id, payload_id, claims)
            active = {
                "request_id": request_id,
                "payload_id": payload_id,
                "run_id": str(claims["run_id"]),
                "status": "staging",
                "started_at": time.time(),
            }
            self._active = active

        transfer_id = uuid.uuid4().hex
        try:
            if has_link_or_reparse_component(self.settings.staging_directory):
                raise BrokerError("staging directory must be a real directory, not a symlink or reparse point")
            self.settings.staging_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if has_link_or_reparse_component(self.settings.staging_directory) or not self.settings.staging_directory.is_dir():
                raise BrokerError("staging_directory must be a real directory without symlinks or reparse points")
            os.chmod(self.settings.staging_directory, 0o700)
        except Exception as exc:
            self._finish(active, "failed")
            raise BrokerError("could not prepare the private staging directory") from exc
        bundle_path = self.settings.staging_directory / f".{transfer_id}.bundle.zip"

        now = time.time()
        code_ttl = min(self.settings.lease_ttl_seconds, spec.retention_seconds)
        transfer_ttl = min(self.settings.transfer_timeout_seconds, spec.retention_seconds)
        code_expires_at = now + code_ttl
        transfer_expires_at = now + transfer_ttl
        if spec.expires_at is not None:
            authorization_deadline = float(spec.expires_at)
            code_expires_at = min(code_expires_at, authorization_deadline)
            transfer_expires_at = min(transfer_expires_at, authorization_deadline)
        if code_expires_at <= now or transfer_expires_at <= now:
            self._finish(active, "failed")
            raise RegistryError("payload authorization expires before transfer can start")
        code_future: concurrent.futures.Future = concurrent.futures.Future()

        def update(status: str):
            active["status"] = status
            active["updated_at"] = time.time()

        def start_on_reactor():
            d = send_payload(
                source_root=spec.source_root,
                files=spec.files,
                bundle_path=bundle_path,
                max_files=spec.max_files,
                max_total_bytes=spec.max_total_bytes,
                payload_id=payload_id,
                transfer_id=transfer_id,
                policy_decision_id=spec.approval_reference,
                mailbox_relay=self.settings.mailbox_relay,
                transit_relay=self.settings.transit_relay,
                ready_future=code_future,
                code_expires_at=code_expires_at,
                transfer_expires_at=transfer_expires_at,
                update=update,
            )
            active["deferred"] = d
            d.addCallbacks(
                lambda result: self._transfer_done(active, bundle_path, result),
                lambda failure: self._transfer_failed(active, bundle_path, failure),
            )

        reactor.callFromThread(start_on_reactor)
        try:
            code = code_future.result(timeout=min(30, code_ttl))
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
            def cancel_source():
                pending = active.get("deferred")
                if pending is not None and not pending.called:
                    pending.cancel()
            reactor.callFromThread(cancel_source)
            raise BrokerError("Magic Wormhole returned a code below the configured strength")

        active["status"] = "waiting_for_runner"
        active["transfer_id"] = transfer_id
        active["expires_at"] = int(code_expires_at)
        active["transfer_expires_at"] = int(transfer_expires_at)

        return {
            "transfer_id": transfer_id,
            "payload_id": payload_id,
            "code": code,
            "expires_at": int(code_expires_at),
            "transfer_expires_at": int(transfer_expires_at),
            "max_ciphertext_bytes": min(spec.max_total_bytes + 64 * 1024 * 1024, MAX_CIPHERTEXT_BYTES),
        }

    def _finish(self, active: dict, status: str):
        active["status"] = status
        active["finished_at"] = time.time()
        with self._lock:
            if self._active is active:
                self._active = None

    def _transfer_done(self, active: dict, bundle_path: Path, result):
        cleanup_failed = False
        try:
            bundle_path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            cleanup_failed = True
        self._finish(active, "cleanup_failed" if cleanup_failed else "complete")
        if cleanup_failed:
            _LOG.error("payload transfer completed but local bundle cleanup failed request=%s", active["request_id"])
        else:
            _LOG.info("payload transfer completed id=%s payload=%s", result["transfer_id"], result["payload_id"])
        return result

    def _transfer_failed(self, active: dict, bundle_path: Path, failure):
        cleanup_failed = False
        try:
            bundle_path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            cleanup_failed = True
        self._finish(active, "cleanup_failed" if cleanup_failed else "failed")
        # Do not log raw exception strings: they may contain local paths or secrets.
        if cleanup_failed:
            _LOG.error("payload transfer failed and local bundle cleanup failed request=%s", active["request_id"])
        else:
            _LOG.warning("payload transfer failed request=%s", active["request_id"])
        # Consume the Twisted Failure after recording the terminal state.
        return None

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
                "transfer_expires_at": self._active.get("transfer_expires_at"),
            }

    def _cleanup_stale_staging(self):
        root = self.settings.staging_directory
        if has_link_or_reparse_component(root):
            raise BrokerError("staging directory must be a real directory, not a symlink or reparse point")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if has_link_or_reparse_component(root) or not root.is_dir():
            raise BrokerError("staging_directory must be a real directory without symlinks or reparse points")
        os.chmod(root, 0o700)
        pattern = re.compile(r"^\.[0-9a-f]{32}\.(?:bundle\.zip|payload\.enc)$")
        removed = 0
        for candidate in root.iterdir():
            if not pattern.fullmatch(candidate.name):
                continue
            try:
                info = candidate.lstat()
                if not is_link_or_reparse_point(info) and info.st_mode & 0o170000 == 0o100000:
                    candidate.unlink()
                    removed += 1
            except FileNotFoundError:
                continue
            except OSError:
                _LOG.warning("could not remove a stale broker staging file")
        if removed:
            _LOG.info("removed %d stale broker staging files from a previous run", removed)

    def start_http(self):
        if self._server is not None:
            raise BrokerError("broker HTTP server is already running")
        self._cleanup_stale_staging()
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
                    encrypted_response = seal_response(request["runner_public_key"], result)
                    result = {"encrypted_response": encrypted_response}
                except ControlEnvelopeError:
                    self._respond(400, {"error": "invalid_encrypted_request"})
                    return
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                    self._respond(400, {"error": "invalid_request"})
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

    def start_tunnel(self):
        """Start the configured reverse tunnel and verify public health."""
        if not self.settings.tunnel_command:
            return
        if self._server is None:
            raise BrokerError("start the local HTTP endpoint before the reverse tunnel")
        if self._tunnel_process is not None:
            raise BrokerError("reverse tunnel is already running")

        try:
            self._tunnel_process = subprocess.Popen(
                list(self.settings.tunnel_command),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=os.environ.copy(),
                close_fds=True,
                start_new_session=(os.name == "posix"),
            )
        except OSError as exc:
            raise BrokerError("could not start the configured reverse tunnel") from exc

        health_url = self.settings.tunnel_public_url + "/healthz"
        deadline = time.monotonic() + self.settings.tunnel_startup_timeout_seconds
        while time.monotonic() < deadline:
            if self._tunnel_process.poll() is not None:
                raise BrokerError("reverse tunnel process exited before becoming healthy")
            try:
                request = urllib.request.Request(
                    health_url,
                    headers={"Cache-Control": "no-store", "Accept": "text/plain"},
                )
                with urllib.request.urlopen(request, timeout=2) as response:
                    if response.status == 204:
                        _LOG.info("configured HTTPS tunnel is reachable")
                        return
            except (OSError, urllib.error.URLError, TimeoutError):
                time.sleep(0.5)
        raise BrokerError("reverse tunnel did not become reachable before startup timeout")

    def _stop_tunnel(self):
        process, self._tunnel_process = self._tunnel_process, None
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def stop_http(self):
        self._stop_tunnel()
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
        try:
            broker.start_http()
            broker.start_tunnel()
        except Exception:
            broker.stop_http()
            if reactor.running:
                reactor.stop()
            raise

    reactor.callWhenRunning(start)
    try:
        reactor.run()
    finally:
        broker.stop_http()
