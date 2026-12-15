"""Expand directory arguments into the HWP files under them, without parsing anything."""

from __future__ import annotations

import os

from .sniff import CFB_MAGIC, HWP3_MAGIC, ZIP_MAGIC

MAX_DIR_FILES = 10_000  # files looked at under one directory argument
HWP_EXTENSIONS = (".hwp", ".hwpx", ".hwt")
SNIFF_BYTES = 1024 * 1024
# The HWP5 FileHeader stream name as it appears in an OLE directory entry (UTF-16LE).
_FILEHEADER_UTF16 = "FileHeader".encode("utf-16-le")
_HWPX_MIMETYPE = b"application/hwp+zip"


class TooManyFiles(Exception):
    pass


def looks_like_hwp(path: str) -> bool:
    """HWP extension, or content that is plainly HWP: HWP 3 header, HWPX mimetype entry, or an
    OLE file with a FileHeader stream in its first MiB. Only bytes are compared here; parsing
    happens later in the isolated child process."""
    if path.lower().endswith(HWP_EXTENSIONS):
        return True
    try:
        with open(path, "rb") as fh:
            head = fh.read(SNIFF_BYTES)
    except OSError:
        return False
    if head.startswith(HWP3_MAGIC):
        return True
    if head.startswith(ZIP_MAGIC):
        return _HWPX_MIMETYPE in head[:200]
    if head.startswith(CFB_MAGIC):
        return _FILEHEADER_UTF16 in head
    return False


def expand(paths: list[str]) -> tuple[list[str], list[str], int]:
    """Return (files, from_directories, skipped). Files given directly are kept as they are;
    directories are walked (symlinks are not followed) and only HWP-looking files are kept."""
    files: list[str] = []
    from_dirs: list[str] = []
    skipped = 0
    for p in paths:
        if not os.path.isdir(p):
            files.append(p)
            continue
        seen = 0
        for top, dirs, names in os.walk(p, followlinks=False):
            dirs.sort()
            for name in sorted(names):
                full = os.path.join(top, name)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                seen += 1
                if seen > MAX_DIR_FILES:
                    raise TooManyFiles(f"{p}: more than {MAX_DIR_FILES} files")
                if looks_like_hwp(full):
                    files.append(full)
                    from_dirs.append(full)
                else:
                    skipped += 1
    return files, from_dirs, skipped
