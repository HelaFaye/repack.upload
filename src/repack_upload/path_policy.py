"""Fail-closed rejection of links and Windows reparse points in trusted paths."""

from __future__ import annotations

import os
import stat
from pathlib import Path


# Win32 FILE_ATTRIBUTE_REPARSE_POINT. Python exposes this through
# stat_result.st_file_attributes on Windows, including directory junctions.
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def is_link_or_reparse_point(info: os.stat_result) -> bool:
    """Return true for POSIX symlinks and any Windows reparse-point entry."""
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return isinstance(attributes, int) and bool(
        attributes & _FILE_ATTRIBUTE_REPARSE_POINT
    )


def has_link_or_reparse_component(path: str | os.PathLike) -> bool:
    """Reject any existing symlink/reparse-point component in an absolute path.

    Missing tail components are allowed so callers can validate the nearest
    existing parent before creating a new private file or directory. An
    inaccessible component fails closed.
    """
    try:
        absolute = Path(os.path.abspath(os.fsdecode(os.fspath(path))))
        for component in reversed((absolute, *absolute.parents)):
            try:
                info = component.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                return True
            if is_link_or_reparse_point(info):
                return True
    except (OSError, TypeError, ValueError):
        return True
    return False
