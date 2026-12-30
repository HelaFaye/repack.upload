"""Policy-controlled, deterministic bundle creation for the local broker."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .path_policy import has_link_or_reparse_component, is_link_or_reparse_point
from typing import Iterable


class BundleError(ValueError):
    """A requested bundle cannot be safely created."""


@dataclass(frozen=True)
class BundleFile:
    source: str
    archive_path: str
    sha256: str | None = None


@dataclass(frozen=True)
class BundleResult:
    path: Path
    size_bytes: int
    sha256: str
    files: tuple[dict, ...]


def _safe_archive_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise BundleError("archive_path must be a non-empty POSIX relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise BundleError("archive_path must not be absolute or contain traversal")
    if len(value.encode("utf-8")) > 512 or any(ord(ch) < 0x20 for ch in value):
        raise BundleError("archive_path is too long or contains control characters")
    return path.as_posix()


def _source_fd(root: Path, relative: str) -> tuple[int, os.stat_result]:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise BundleError("source must be a non-empty POSIX relative path")
    candidate = PurePosixPath(relative)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise BundleError("source must be a safe relative path")

    flags = os.O_RDONLY
    directory_flags = flags | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    nofollow = flags | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
        directory_flags |= os.O_BINARY
        nofollow |= os.O_BINARY

    if has_link_or_reparse_component(root):
        raise BundleError("source_root or an ancestor is a link or reparse point")

    # On POSIX, walk each component relative to an already-open directory
    # descriptor. O_NOFOLLOW on every component closes the parent-symlink
    # race left by checking path strings before a normal open().
    if os.name == "posix" and os.open in getattr(os, "supports_dir_fd", set()) and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        try:
            root_fd = os.open(root, directory_flags)
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                raise BundleError("source_root must be a real directory, not a symlink or reparse point") from exc
            raise
        current_fd = root_fd
        try:
            for part in candidate.parts[:-1]:
                try:
                    next_fd = os.open(part, directory_flags, dir_fd=current_fd)
                except OSError as exc:
                    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                        raise BundleError(f"symlinks or reparse points are not permitted in source path: {relative}") from exc
                    raise
                if current_fd != root_fd:
                    os.close(current_fd)
                current_fd = next_fd
            try:
                fd = os.open(candidate.parts[-1], nofollow, dir_fd=current_fd)
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                    raise BundleError(f"symlinks or reparse points are not permitted in source path: {relative}") from exc
                raise
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                os.close(fd)
                raise BundleError(f"source must be a regular file: {relative}")
            if getattr(opened, "st_nlink", 1) > 1:
                os.close(fd)
                raise BundleError(f"hard-linked source files are not permitted: {relative}")
            return fd, opened
        finally:
            # Keep the returned file descriptor open; directory descriptors
            # are independent and can be closed immediately.
            if current_fd != root_fd:
                os.close(current_fd)
            os.close(root_fd)

    # Conservative fallback for platforms without dir_fd/O_NOFOLLOW support.
    root_stat = os.lstat(root)
    if is_link_or_reparse_point(root_stat) or not stat.S_ISDIR(root_stat.st_mode):
        raise BundleError("source_root must be a real directory, not a symlink or reparse point")
    current = root
    for part in candidate.parts:
        current = current / part
        item = os.lstat(current)
        if is_link_or_reparse_point(item):
            raise BundleError(f"symlinks or reparse points are not permitted in source path: {relative}")
    before = os.lstat(current)
    if not stat.S_ISREG(before.st_mode):
        raise BundleError(f"source must be a regular file: {relative}")
    fd = os.open(current, flags)
    opened = os.fstat(fd)
    if (
        not stat.S_ISREG(opened.st_mode)
        or is_link_or_reparse_point(opened)
        or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        or has_link_or_reparse_component(current)
    ):
        os.close(fd)
        raise BundleError(f"source changed or resolved through a link/reparse point: {relative}")
    if getattr(opened, "st_nlink", 1) > 1:
        os.close(fd)
        raise BundleError(f"hard-linked source files are not permitted: {relative}")
    return fd, opened


def build_bundle(
    source_root: os.PathLike | str,
    files: Iterable[BundleFile],
    destination: os.PathLike | str,
    *,
    payload_id: str,
    transfer_id: str,
    max_files: int = 256,
    max_total_bytes: int = 8 * 1024**3,
) -> BundleResult:
    """Create an exclusive ZIP bundle from explicitly registered files.

    The registry supplies source paths and archive names. No request-supplied
    path is ever opened. Each source is checked for symlinks, hard links, and
    races; optional configured SHA-256 values are enforced while streaming.
    """
    root = Path(source_root)
    items = tuple(files)
    if not items:
        raise BundleError("payload must contain at least one file")
    if len(items) > max_files:
        raise BundleError("payload exceeds configured file-count limit")
    if not isinstance(payload_id, str) or not payload_id or not isinstance(transfer_id, str) or not transfer_id:
        raise BundleError("payload and transfer IDs are required")

    normalized = []
    seen_paths = set()
    for item in items:
        archive_path = _safe_archive_path(item.archive_path)
        folded_path = archive_path.casefold()
        if folded_path in seen_paths or folded_path == "bundle-manifest.json":
            raise BundleError("duplicate or reserved archive path")
        seen_paths.add(folded_path)
        if item.sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", item.sha256):
            raise BundleError(f"invalid configured SHA-256 for {archive_path}")
        normalized.append((item, archive_path))

    destination = Path(destination)
    if has_link_or_reparse_component(destination.parent):
        raise BundleError("destination parent or an ancestor is a link or reparse point")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if has_link_or_reparse_component(destination.parent):
        raise BundleError("destination parent changed to a link or reparse point")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if has_link_or_reparse_component(destination.parent):
        raise BundleError("destination parent changed before bundle creation")
    out_fd = os.open(destination, flags, 0o600)
    created = True

    file_records = []
    total_bytes = 0
    try:
        with os.fdopen(out_fd, "w+b", closefd=True) as raw:
            with zipfile.ZipFile(
                raw, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
            ) as archive:
                for item, archive_path in normalized:
                    source_fd, before = _source_fd(root, item.source)
                    file_hash = hashlib.sha256()
                    file_size = 0
                    info = zipfile.ZipInfo(archive_path, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (stat.S_IFREG | 0o600) << 16
                    info.create_system = 3

                    with os.fdopen(source_fd, "rb", closefd=True) as source:
                        with archive.open(info, "w", force_zip64=True) as packed:
                            while True:
                                block = source.read(1024 * 1024)
                                if not block:
                                    break
                                file_size += len(block)
                                total_bytes += len(block)
                                if total_bytes > max_total_bytes:
                                    raise BundleError("payload exceeds configured byte limit")
                                file_hash.update(block)
                                packed.write(block)
                        after = os.fstat(source.fileno())

                    digest = file_hash.hexdigest()
                    if item.sha256 is not None and digest != item.sha256:
                        raise BundleError(f"source SHA-256 mismatch: {archive_path}")
                    if (
                        (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                        or before.st_size != after.st_size
                        or before.st_mtime_ns != after.st_mtime_ns
                        or before.st_ctime_ns != after.st_ctime_ns
                        or getattr(before, "st_nlink", 1) != getattr(after, "st_nlink", 1)
                        or file_size != before.st_size
                    ):
                        raise BundleError(f"source changed while bundling: {archive_path}")
                    file_records.append({
                        "path": archive_path,
                        "size_bytes": file_size,
                        "sha256": digest,
                    })

                embedded_manifest = {
                    "format": "repack-upload-bundle/1",
                    "payload_id": payload_id,
                    "transfer_id": transfer_id,
                    "files": file_records,
                    "total_source_bytes": total_bytes,
                }
                archive.writestr(
                    "bundle-manifest.json",
                    json.dumps(embedded_manifest, sort_keys=True, separators=(",", ":")),
                )
            raw.flush()
            os.fsync(raw.fileno())

        bundle_hash = hashlib.sha256()
        bundle_size = 0
        with destination.open("rb") as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                bundle_size += len(block)
                bundle_hash.update(block)
        return BundleResult(
            path=destination,
            size_bytes=bundle_size,
            sha256=bundle_hash.hexdigest(),
            files=tuple(file_records),
        )
    except Exception:
        if created:
            try:
                destination.unlink()
            except FileNotFoundError:
                pass
        raise
