"""Read-only local broker deployment checks.

The preflight never starts the broker, starts a tunnel, hashes payload contents,
or initiates a transfer. It opens registered source files only to inspect file
metadata and closes them immediately.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .broker_server import BrokerError, BrokerSettings
from .bundle import BundleError, _source_fd
from .control_crypto import ControlEnvelopeError, load_control_private_key
from .registry import PayloadRegistry, RegistryError


@dataclass(frozen=True)
class PreflightCheck:
    status: str
    name: str
    detail: str


def _result(checks: list[PreflightCheck], status: str, name: str, detail: str) -> None:
    checks.append(PreflightCheck(status=status, name=name, detail=detail))


def _has_symlink_component(path: Path) -> bool:
    """Return true if any existing component of an absolute path is a symlink."""
    absolute = path.absolute()
    for component in reversed((absolute, *absolute.parents)):
        try:
            if stat.S_ISLNK(component.lstat().st_mode):
                return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


def _private_file(path: Path, label: str, checks: list[PreflightCheck]) -> bool:
    try:
        if _has_symlink_component(path):
            raise OSError("path contains a symlink component")
        info = path.lstat()
    except OSError:
        _result(checks, "FAIL", label, "file is missing or inaccessible")
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _result(checks, "FAIL", label, "must be a regular file, not a symlink")
        return False
    if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
        _result(checks, "FAIL", label, "permissions expose this private file to group or others; use chmod 600")
        return False
    _result(checks, "PASS", label, "private regular file and restrictive permissions")
    return True


def _safe_directory(path: Path, label: str, checks: list[PreflightCheck], *, require_exists: bool) -> bool:
    try:
        if _has_symlink_component(path):
            raise OSError("path contains a symlink component")
        if require_exists:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise OSError("not a real directory")
            _result(checks, "PASS", label, "real directory, not a symlink")
            return True

        candidate = path
        while not candidate.exists() and not candidate.is_symlink():
            parent = candidate.parent
            if parent == candidate:
                break
            candidate = parent
        info = candidate.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise OSError("nearest existing parent is not a real directory")
        if not os.access(candidate, os.W_OK | os.X_OK):
            raise OSError("nearest existing parent is not writable")
        _result(checks, "PASS", label, "target or nearest existing parent is a writable real directory")
        return True
    except OSError:
        _result(checks, "FAIL", label, "target path contains a symlink, is not a directory, or has no writable parent")
        return False


def _valid_relays(settings: BrokerSettings, checks: list[PreflightCheck]) -> None:
    mailbox = urlsplit(settings.mailbox_relay)
    if mailbox.scheme == "wss" and mailbox.hostname and not mailbox.username and not mailbox.password:
        _result(checks, "PASS", "mailbox relay", "valid WSS endpoint")
    else:
        _result(checks, "FAIL", "mailbox relay", "must be a WSS endpoint without embedded credentials")

    match = re.fullmatch(r"tcp:(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})", settings.transit_relay)
    if match and 1 <= int(match.group(3)) <= 65535:
        _result(checks, "PASS", "Transit relay", "valid TCP relay hint; peer-selected destinations remain disabled")
    else:
        _result(checks, "FAIL", "Transit relay", "must be tcp:HOST:PORT or tcp:[IPv6]:PORT")


def _check_source_payload(
    registry: PayloadRegistry,
    payload_id: str,
    settings: BrokerSettings,
    checks: list[PreflightCheck],
) -> None:
    try:
        spec = registry.authorize(
            payload_id,
            {
                "repository_id": settings.oidc_policy.repository_id,
                "workflow_ref": settings.oidc_policy.workflow_ref,
            },
        )
    except RegistryError:
        _result(checks, "FAIL", f"payload {payload_id}", "payload is disabled, incomplete, expired, or bound to a different workflow")
        return

    if spec.allowed_repository_id != settings.oidc_policy.repository_id:
        _result(checks, "FAIL", f"payload {payload_id}", "registry repository binding differs from broker OIDC policy")
        return
    if spec.allowed_workflow_ref != settings.oidc_policy.workflow_ref:
        _result(checks, "FAIL", f"payload {payload_id}", "registry workflow binding differs from broker OIDC policy")
        return

    root = spec.source_root
    try:
        root_info = root.lstat()
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise OSError("source root must be a real directory")
    except OSError:
        _result(checks, "FAIL", f"payload {payload_id}", "source root is missing or is not a real directory")
        return

    if len(spec.files) > spec.max_files:
        _result(checks, "FAIL", f"payload {payload_id}", "registered file count exceeds its configured limit")
        return

    total_bytes = 0
    unpinned = 0
    for item in spec.files:
        if item.sha256 is None:
            unpinned += 1
        elif not isinstance(item.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", item.sha256):
            _result(checks, "FAIL", f"payload {payload_id}", "a registered source SHA-256 is malformed")
            return
        fd = None
        try:
            fd, metadata = _source_fd(root, item.source)
            total_bytes += metadata.st_size
        except (OSError, BundleError):
            _result(checks, "FAIL", f"payload {payload_id}", "a registered source is missing or violates path/link policy")
            return
        finally:
            if fd is not None:
                os.close(fd)

    if total_bytes > spec.max_total_bytes:
        _result(checks, "FAIL", f"payload {payload_id}", "registered source bytes exceed the configured limit")
        return

    _result(
        checks,
        "PASS",
        f"payload {payload_id}",
        f"{len(spec.files)} registered regular file(s), {total_bytes} source bytes; paths and link policy validated without reading file contents",
    )
    if unpinned:
        _result(
            checks,
            "WARN",
            f"payload {payload_id} source pins",
            f"{unpinned} file(s) have no expected SHA-256; bundle-time hashes will be recorded but source identity is not pinned to the registry",
        )
    else:
        _result(checks, "PASS", f"payload {payload_id} source pins", "all registered files have expected SHA-256 values")


def run_preflight(
    config_path: str | Path,
    *,
    payload_id: str | None = None,
    check_tunnel: bool = False,
) -> list[PreflightCheck]:
    """Validate the local broker setup without transferring or reading payload data."""
    checks: list[PreflightCheck] = []
    config_path = Path(config_path)

    try:
        info = config_path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        _result(checks, "PASS", "broker config", "regular configuration file")
    except OSError:
        _result(checks, "FAIL", "broker config", "configuration file is missing or is a symlink")
        return checks

    try:
        settings = BrokerSettings.load(config_path)
    except BrokerError:
        _result(checks, "FAIL", "broker config", "configuration is invalid; check required fields and the exact workflow SHA allowlist")
        return checks

    _result(
        checks,
        "PASS",
        "workflow revision pins",
        f"{len(settings.oidc_policy.workflow_shas)} exact reviewed workflow SHA(s) configured",
    )

    key_path = settings.control_private_key_path
    if _private_file(key_path, "broker private key", checks):
        try:
            load_control_private_key(key_path)
            _result(checks, "PASS", "broker private key format", "valid Curve25519 private key")
        except ControlEnvelopeError:
            _result(checks, "FAIL", "broker private key format", "key could not be loaded securely")

    registry_path = settings.registry_path
    registry_ok = _private_file(registry_path, "payload registry", checks)
    registry = None
    if registry_ok:
        try:
            registry = PayloadRegistry(registry_path)
            _result(checks, "PASS", "payload registry schema", "supported schema and registry object")
        except RegistryError:
            _result(checks, "FAIL", "payload registry schema", "registry schema or contents are invalid")

    if registry is not None:
        _safe_directory(registry.source_root, "payload source root", checks, require_exists=True)
        if payload_id is not None:
            if payload_id not in registry.payloads:
                _result(checks, "FAIL", f"payload {payload_id}", "ID is not registered")
            else:
                _check_source_payload(registry, payload_id, settings, checks)
        else:
            approved = [
                key for key, value in registry.payloads.items()
                if isinstance(value, dict)
                and isinstance(value.get("authorization"), dict)
                and value["authorization"].get("approved") is True
            ]
            if not approved:
                _result(checks, "WARN", "registered payloads", "no payload is currently approved; this is safe and fail-closed")
            for key in approved:
                _check_source_payload(registry, key, settings, checks)

    _safe_directory(settings.staging_directory, "staging directory parent", checks, require_exists=False)
    _safe_directory(settings.state_path.parent, "broker state directory parent", checks, require_exists=False)

    _valid_relays(settings, checks)

    if settings.tunnel_command:
        executable = settings.tunnel_command[0]
        resolved = executable if os.path.isabs(executable) else shutil.which(executable)
        if resolved and Path(resolved).is_file() and os.access(resolved, os.X_OK):
            _result(checks, "PASS", "tunnel executable", "configured tunnel command is available")
        else:
            _result(checks, "FAIL", "tunnel executable", "first argument of configured tunnel command is not an executable on this host")
    elif settings.tunnel_public_url:
        _result(checks, "WARN", "tunnel process", "tunnel is externally managed; broker will not start or stop it")
    else:
        _result(checks, "WARN", "tunnel process", "no public tunnel URL is configured")

    if check_tunnel:
        if not settings.tunnel_public_url:
            _result(checks, "FAIL", "tunnel health", "--check-tunnel requires tunnel.public_url")
        else:
            try:
                request = urllib.request.Request(
                    settings.tunnel_public_url + "/healthz",
                    headers={"Cache-Control": "no-store", "Accept": "text/plain"},
                )
                with urllib.request.urlopen(request, timeout=5) as response:
                    if response.status == 204:
                        _result(checks, "PASS", "tunnel health", "HTTPS /healthz returned 204")
                    else:
                        _result(checks, "FAIL", "tunnel health", "HTTPS /healthz returned an unexpected status")
            except (OSError, urllib.error.URLError, TimeoutError):
                _result(checks, "FAIL", "tunnel health", "HTTPS /healthz is not reachable")
    else:
        _result(checks, "WARN", "tunnel health", "not probed; use --check-tunnel only after the tunnel is running")

    _result(checks, "PASS", "transfer policy", "preflight is read-only; no payload bytes, tokens, codes, or keys are transferred")
    return checks
