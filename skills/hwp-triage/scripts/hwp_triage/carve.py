"""Identify what is inside BinData: PE, scripts, EPS, nested OLE and Ole10Native."""

from __future__ import annotations

import io
import re
import struct

import olefile

from . import sniff
from .context import Context
from .ioc import basename, clip, defang_url, find_urls, strings
from .limits import LimitExceeded
from .rules import SIDELOAD_NAMES

SCRIPT_EXTS = {"bat", "cmd", "ps1", "vbs", "js", "hta", "lnk"}
CFB_SEARCH_WINDOW = 64
MAX_PE_CANDIDATES = 10_000
MAX_PE_HITS = 5


def find_cfb(data: bytes) -> int:
    """Offset of a compound file inside a STORAGE BinData blob, or -1.

    HWP stores OLE objects with a short prefix before the compound file
    (commonly a 4-byte length), so the first few bytes are searched.
    """
    return data.find(sniff.CFB_MAGIC, 0, CFB_SEARCH_WINDOW + len(sniff.CFB_MAGIC))


def find_pe(data: bytes) -> list[int]:
    hits = []
    for n, m in enumerate(re.finditer(b"MZ", data)):
        if n >= MAX_PE_CANDIDATES or len(hits) >= MAX_PE_HITS:
            break
        if sniff.is_pe(data, m.start()):
            hits.append(m.start())
    return hits


def _cstr(data: bytes, pos: int, end: int) -> tuple[str, int]:
    nul = data.find(b"\x00", pos, end)
    if nul < 0:
        raise ValueError("unterminated string")
    return data[pos:nul].decode("cp1252", errors="replace"), nul + 1


def parse_ole10native(data: bytes) -> dict | None:
    """Parse an OLE Packager (\\x01Ole10Native) stream.

    Layout: u32 total size, u16 flags, label\\0, source path\\0, u32 unknown,
    u32 temp path length, temp path, u32 payload size, payload.
    """
    try:
        if len(data) < 10:
            return None
        (total,) = struct.unpack_from("<I", data, 0)
        end = min(len(data), 4 + total) if total else len(data)
        pos = 6
        label, pos = _cstr(data, pos, end)
        src, pos = _cstr(data, pos, end)
        _unknown, tlen = struct.unpack_from("<II", data, pos)
        pos += 8
        if tlen > end - pos:
            raise ValueError("temp path length out of range")
        temp = data[pos : pos + tlen].split(b"\x00", 1)[0].decode("cp1252", errors="replace")
        pos += tlen
        (size,) = struct.unpack_from("<I", data, pos)
        pos += 4
        payload = data[pos : pos + size]
        return {
            "label": label,
            "source_path": src,
            "temp_path": temp,
            "declared_size": size,
            "payload": payload,
            "truncated": len(payload) < size,
        }
    except (struct.error, ValueError):
        return None


def script_name(*names: str) -> str | None:
    for n in names:
        b = basename(n)
        if "." in b and b.rsplit(".", 1)[1].lower() in SCRIPT_EXTS:
            return b
    return None


def open_ole(data: bytes, ctx: Context, location: str):
    """Open a compound file from memory with entry-count limits. None on failure."""
    if len(data) < 512 + 512:
        ctx.error(f"{location}: compound file too small")
        return None
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception as exc:  # olefile raises many types on malformed input
        ctx.error(f"{location}: cannot open compound file ({type(exc).__name__}: {exc})")
        return None
    if len(ole.direntries) > ctx.limits.max_entries:
        ctx.limit(LimitExceeded("entries", location,
                                f"more than {ctx.limits.max_entries} directory entries"))
        ole.close()
        return None
    return ole


def read_stream(ole, path: list[str], ctx: Context, location: str) -> bytes | None:
    try:
        size = ole.get_size(path)
        if size > ctx.limits.max_stream_decompressed:
            raise LimitExceeded("stream_size", location, f"{size} bytes")
        data = ole.openstream(path).read()
        ctx.budget.consume(len(data), location)
        return data
    except LimitExceeded as exc:
        ctx.limit(exc)
    except Exception as exc:
        ctx.error(f"{location}: cannot read stream ({type(exc).__name__}: {exc})")
    return None


def analyze_payload(data: bytes, ctx: Context, location: str, fmt: str,
                    name: str = "", extra: dict | None = None,
                    object_size: int = 0) -> None:
    """Classify one embedded file (Ole10Native payload or raw OLE stream)."""
    extra = extra or {}
    pe_rule = "H5-001" if fmt == "hwp5" else "HX-001"
    script_rule = "H5-002" if fmt == "hwp5" else "HX-001"

    pe_hits = find_pe(data)
    if pe_hits:
        h = ctx.iocs.add_hash(data, name, "pe")
        ctx.keep_payload(data, h["sha256"])
        ev = {"magic": "MZ", "size": len(data), "sha256": h["sha256"], "offset": pe_hits[0]}
        if name:
            ev["embedded_name"] = clip(name)
        ev.update(extra)
        ctx.add(pe_rule, location, ev, key=("pe", h["sha256"]))

    sname = script_name(name, extra.get("source_path", ""), extra.get("temp_path", ""))
    if sname or sniff.is_lnk(data):
        h = ctx.iocs.add_hash(data, name, "script")
        ctx.keep_payload(data, h["sha256"])
        ev = {"embedded_name": clip(sname or name), "size": len(data), "sha256": h["sha256"]}
        if sniff.is_lnk(data):
            ev["magic"] = "LNK"
        ev.update(extra)
        ctx.add(script_rule, location, ev, severity="high", key=("script", h["sha256"]))

    if sniff.is_eps(data):
        h = ctx.iocs.add_hash(data, name, "eps")
        ctx.keep_payload(data, h["sha256"])
        rule = "H5-004" if fmt == "hwp5" else "HX-002"
        ctx.add(rule, location, {"size": len(data), "sha256": h["sha256"]},
                key=("eps", h["sha256"]))

    urls = find_urls(strings(data))
    for u in urls:
        ctx.iocs.add_url(u)
    if urls and fmt == "hwp5":
        ctx.add("H5-006", location,
                {"urls": [defang_url(clip(u)) for u in urls[:20]], "object_size": object_size},
                key=("url", tuple(urls[:20])))


def analyze_ole_object(blob: bytes, ctx: Context, location: str, fmt: str) -> bool:
    """Analyse an embedded OLE object. Returns False if blob is not a compound file."""
    off = find_cfb(blob)
    if off < 0:
        return False
    ole = open_ole(blob[off:], ctx, location)
    if ole is None:
        return True
    object_size = len(blob)
    try:
        streams = ole.listdir(streams=True, storages=False)
        for path in streams:
            sub = location + "/" + "/".join(p.replace("\x01", "\\x01") for p in path)
            data = read_stream(ole, path, ctx, sub)
            if data is None:
                continue
            if path[-1] == "\x01Ole10Native":
                native = parse_ole10native(data)
                if native is None:
                    ctx.error(f"{sub}: malformed Ole10Native stream")
                    analyze_payload(data, ctx, sub, fmt, object_size=object_size)
                    continue
                label, src, temp = native["label"], native["source_path"], native["temp_path"]
                payload = native["payload"]
                name = basename(label) or basename(src) or basename(temp)
                for n in {basename(label), basename(src), basename(temp)} - {""}:
                    ctx.iocs.add_name(n)
                for p in (src, temp):
                    ctx.iocs.add_path(p)
                extra = {"source_path": clip(src), "temp_path": clip(temp)}
                if fmt == "hwp5":
                    ctx.add("H5-008", sub, {
                        "embedded_name": clip(name), "source_path": clip(src),
                        "temp_path": clip(temp), "size": len(payload),
                        "truncated": native["truncated"],
                    }, key=("native", name, src, temp))
                    side = sorted({basename(x).lower() for x in (label, src, temp)}
                                  & SIDELOAD_NAMES)
                    for s in side:
                        ctx.add("H5-007", sub, {"embedded_name": s}, key=("side", s))
                analyze_payload(payload, ctx, sub, fmt, name=name, extra=extra,
                                object_size=object_size)
            else:
                analyze_payload(data, ctx, sub, fmt, object_size=object_size)
    finally:
        ole.close()
    return True
