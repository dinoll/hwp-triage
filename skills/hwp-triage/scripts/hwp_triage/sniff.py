"""Identify the container format from magic bytes and check the extension."""

from __future__ import annotations

import os
import struct

CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = b"PK\x03\x04"
HWP3_MAGIC = b"HWP Document File V3"
HWP5_SIGNATURE = b"HWP Document File"
EPS_BINARY_MAGIC = b"\xc5\xd0\xd3\xc6"
LNK_MAGIC = (
    b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
)


def container(head: bytes) -> str:
    """Return ole | zip | pe | hwp3 | empty | unknown."""
    if not head:
        return "empty"
    if head.startswith(CFB_MAGIC):
        return "ole"
    if head.startswith(ZIP_MAGIC):
        return "zip"
    if head.startswith(HWP3_MAGIC):
        return "hwp3"
    if is_pe(head):
        return "pe"
    return "unknown"


def is_pe(data: bytes, offset: int = 0) -> bool:
    """MZ header whose e_lfanew points at a PE signature inside the buffer."""
    if data[offset : offset + 2] != b"MZ" or len(data) < offset + 0x40:
        return False
    (lfanew,) = struct.unpack_from("<I", data, offset + 0x3C)
    if lfanew < 0x40 or lfanew > 0x10000:
        return False
    pos = offset + lfanew
    return data[pos : pos + 4] == b"PE\x00\x00"


def is_eps(data: bytes) -> bool:
    return data.startswith(b"%!PS") or data.startswith(EPS_BINARY_MAGIC)


def is_lnk(data: bytes) -> bool:
    return data.startswith(LNK_MAGIC)


def extension(path: str) -> str:
    return os.path.splitext(path)[1].lower().lstrip(".")


def extension_mismatch(path: str, fmt: str) -> str | None:
    """Return a short reason when the extension does not match the content.

    Only containers that can be confused with HWP (OLE, ZIP) and PE executables
    count; unknown or empty content is reported as an unsupported format instead.
    """
    ext = extension(path)
    if fmt == "pe":
        return f".{ext or '(none)'} file is a Windows executable (PE)"
    if ext == "hwp" and fmt in ("hwpx", "zip", "ole"):
        return f".hwp file is actually {fmt}"
    if ext == "hwpx" and fmt in ("hwp5", "hwp3", "ole", "zip"):
        return f".hwpx file is actually {fmt}"
    return None
