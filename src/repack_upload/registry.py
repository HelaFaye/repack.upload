"""Local allowlisted payload registry and per-request authorization."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
import stat

from .path_policy import has_link_or_reparse_component, is_link_or_reparse_point

from .bundle import BundleFile


class RegistryError(PermissionError):
    """A payload request is not authorized by the local registry."""


@dataclass(frozen=True)
class PayloadSpec:
    payload_id: str
    source_root: Path
    files: tuple[BundleFile, ...]
    data_class: str
    purpose: str
    approval_reference: str
    max_total_bytes: int
    max_files: int
    retention_seconds: int
    allowed_repository_id: str
    allowed_workflow_ref: str
    expires_at: int | None


class PayloadRegistry:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        try:
            if has_link_or_reparse_component(self.path):
                raise OSError("registry path contains a link or reparse point")
            info = self.path.lstat()
            if is_link_or_reparse_point(info) or not stat.S_ISREG(info.st_mode):
                raise OSError("registry must be a regular file")
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistryError("cannot read payload registry") from exc
        if not isinstance(raw, dict) or raw.get("schema_version") != 1:
            raise RegistryError("unsupported payload registry schema")
        self.source_root = Path(raw.get("source_root", ""))
        if not self.source_root.is_absolute():
            raise RegistryError("registry source_root must be an absolute path")
        self.payloads = raw.get("payloads")
        if not isinstance(self.payloads, dict):
            raise RegistryError("registry payloads must be an object")

    def authorize(self, payload_id: str, claims: dict) -> PayloadSpec:
        if not isinstance(payload_id, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", payload_id):
            raise RegistryError("invalid payload ID")
        raw = self.payloads.get(payload_id)
        if not isinstance(raw, dict):
            raise RegistryError("unknown payload ID")

        auth = raw.get("authorization")
        if not isinstance(auth, dict) or auth.get("approved") is not True:
            raise RegistryError("payload lacks an explicit authorization decision")

        required = ("data_class", "purpose", "approval_reference", "repository_id", "workflow_ref")
        if any(not isinstance(auth.get(field), str) or not auth[field].strip() for field in required):
            raise RegistryError("payload authorization record is incomplete")
        if auth.get("encrypted_transfer_allowed") is not True or auth.get("ci_usage_allowed") is not True:
            raise RegistryError("authorization must explicitly permit encrypted transfer and CI use")
        retention = auth.get("retention_seconds")
        if isinstance(retention, bool) or not isinstance(retention, int) or not 1 <= retention <= 86_400:
            raise RegistryError("authorization must specify a retention period no longer than 24 hours")
        if str(claims.get("repository_id")) != auth["repository_id"]:
            raise RegistryError("workflow repository is not authorized for this payload")
        if claims.get("workflow_ref") != auth["workflow_ref"]:
            raise RegistryError("workflow identity is not authorized for this payload")

        expires_at = auth.get("expires_at")
        if expires_at is not None:
            if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= int(time.time()):
                raise RegistryError("payload authorization has expired")

        entries = raw.get("files")
        if not isinstance(entries, list) or not entries:
            raise RegistryError("payload registry entry has no files")
        files = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise RegistryError("invalid file entry in payload registry")
            source = entry.get("source")
            archive_path = entry.get("archive_path", source)
            sha = entry.get("sha256")
            if not isinstance(source, str) or not source or not isinstance(archive_path, str):
                raise RegistryError("invalid file entry in payload registry")
            if sha is not None and not isinstance(sha, str):
                raise RegistryError("invalid file SHA-256 in payload registry")
            files.append(BundleFile(source=source, archive_path=archive_path, sha256=sha))

        max_total_bytes = raw.get("max_total_bytes", 8 * 1024**3)
        max_files = raw.get("max_files", 256)
        if (
            isinstance(max_total_bytes, bool)
            or not isinstance(max_total_bytes, int)
            or max_total_bytes <= 0
            or isinstance(max_files, bool)
            or not isinstance(max_files, int)
            or max_files < 1
        ):
            raise RegistryError("invalid payload limits in registry")

        return PayloadSpec(
            payload_id=payload_id,
            source_root=self.source_root,
            files=tuple(files),
            data_class=auth["data_class"],
            purpose=auth["purpose"],
            approval_reference=auth["approval_reference"],
            max_total_bytes=max_total_bytes,
            max_files=max_files,
            retention_seconds=retention,
            allowed_repository_id=auth["repository_id"],
            allowed_workflow_ref=auth["workflow_ref"],
            expires_at=expires_at,
        )
