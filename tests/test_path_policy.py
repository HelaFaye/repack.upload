from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from repack_upload.bundle import BundleError, _source_fd
from repack_upload.path_policy import (
    has_link_or_reparse_component,
    is_link_or_reparse_point,
)
from repack_upload.wormhole_transfer import WormholeTransferError, _prepare_output_directory


def _fake_reparse_directory():
    # A junction is still a directory (not necessarily S_ISLNK), but Windows
    # marks it with FILE_ATTRIBUTE_REPARSE_POINT.
    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0x0400)


def test_reparse_attribute_is_rejected_even_when_mode_is_directory():
    info = _fake_reparse_directory()
    assert stat.S_ISDIR(info.st_mode)
    assert not stat.S_ISLNK(info.st_mode)
    assert is_link_or_reparse_point(info)


def test_normal_file_metadata_is_not_a_reparse_point(tmp_path):
    path = tmp_path / "regular"
    path.write_bytes(b"regular")
    assert not is_link_or_reparse_point(path.lstat())


def test_reparse_point_in_an_ancestor_is_detected(tmp_path, monkeypatch):
    reparse = tmp_path / "directory-junction"
    reparse.mkdir()
    real_lstat = Path.lstat

    def fake_lstat(path):
        if path == reparse:
            return _fake_reparse_directory()
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    assert has_link_or_reparse_component(reparse / "nested" / "payload.bin")


def test_bundle_source_root_rejects_reparse_ancestor(tmp_path, monkeypatch):
    reparse = tmp_path / "directory-junction"
    reparse.mkdir()
    real_lstat = Path.lstat

    def fake_lstat(path):
        if path == reparse:
            return _fake_reparse_directory()
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    with pytest.raises(BundleError, match="reparse point"):
        _source_fd(reparse, "payload.bin")


def test_receiver_output_rejects_reparse_ancestor(tmp_path, monkeypatch):
    reparse = tmp_path / "directory-junction"
    reparse.mkdir()
    real_lstat = Path.lstat

    def fake_lstat(path):
        if path == reparse:
            return _fake_reparse_directory()
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    with pytest.raises(WormholeTransferError, match="reparse point"):
        _prepare_output_directory(reparse / "receive")


@pytest.mark.skipif(os.name != "nt", reason="Windows junction integration test")
def test_real_windows_junction_is_rejected_as_source_root(tmp_path):
    target = tmp_path / "junction-target"
    target.mkdir()
    (target / "payload.bin").write_bytes(b"test")
    junction = tmp_path / "junction"
    completed = subprocess.run(
        ["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        pytest.skip(f"could not create a test junction: {completed.stderr.strip()}")

    try:
        with pytest.raises(BundleError, match="reparse point"):
            _source_fd(junction, "payload.bin")
    finally:
        junction.rmdir()


@pytest.mark.skipif(os.name != "nt", reason="Windows junction integration test")
def test_real_windows_junction_is_rejected_inside_source_root(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "payload.bin").write_bytes(b"test")
    junction = root / "linked"
    completed = subprocess.run(
        ["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        pytest.skip(f"could not create a test junction: {completed.stderr.strip()}")

    try:
        with pytest.raises(BundleError, match="reparse point"):
            _source_fd(root, "linked/payload.bin")
    finally:
        junction.rmdir()
