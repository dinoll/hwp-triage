"""HWP5 (OLE compound file) analysis.

Layout per Hancom's published HWP 5.0 format document: FileHeader (256 bytes),
DocInfo and BodyText/SectionN record streams, BinData/*, Scripts/*,
\\x05HwpSummaryInformation. Compressed streams use raw deflate.
"""

from __future__ import annotations

import re
import struct
import zlib

from . import carve, sniff
from .context import Context
from .ioc import (
    EXEC_PATH_RE,
    TEMP_RE,
    clip,
    defang_url,
    find_unc,
    find_urls,
    sha256,
    strings,
)
from .limits import LimitExceeded, inflate

HWPTAG_BEGIN = 0x10
HWPTAG_BIN_DATA = HWPTAG_BEGIN + 2
BINDATA_TYPES = {0: "LINK", 1: "EMBEDDING", 2: "STORAGE"}
MAX_RECORDS = 200_000
SUMMARY_STREAM = "\x05HwpSummaryInformation"
PID_AUTHOR = 4
PID_LAST_SAVED_BY = 8

FLAG_BITS = {
    "compressed": 0,
    "password": 1,
    "distribution": 2,
    "scripts": 3,
    "drm": 4,
    "signature": 7,
    "cert_encrypted": 8,
    "cert_drm": 10,
}

_BIN_NAME = re.compile(r"^BIN([0-9A-Fa-f]{4})(?:\.(\w{1,8}))?$")


def parse_file_header(data: bytes) -> dict | None:
    if len(data) < 40 or not data.startswith(sniff.HWP5_SIGNATURE):
        return None
    version, props = struct.unpack_from("<II", data, 32)
    flags = {name: bool(props >> bit & 1) for name, bit in FLAG_BITS.items()}
    v = f"{version >> 24 & 0xFF}.{version >> 16 & 0xFF}.{version >> 8 & 0xFF}.{version & 0xFF}"
    return {"version": v, "properties": props, "flags": flags}


def parse_records(data: bytes):
    pos, n = 0, 0
    while pos + 4 <= len(data) and n < MAX_RECORDS:
        (hdr,) = struct.unpack_from("<I", data, pos)
        tag, level, size = hdr & 0x3FF, hdr >> 10 & 0x3FF, hdr >> 20 & 0xFFF
        pos += 4
        if size == 0xFFF:
            if pos + 4 > len(data):
                return
            (size,) = struct.unpack_from("<I", data, pos)
            pos += 4
        if pos + size > len(data):
            return
        yield tag, level, data[pos : pos + size]
        pos += size
        n += 1


def _wstr(data: bytes, pos: int) -> tuple[str, int]:
    (n,) = struct.unpack_from("<H", data, pos)
    pos += 2
    raw = data[pos : pos + 2 * n]
    return raw.decode("utf-16-le", errors="replace"), pos + 2 * n


def parse_bindata_record(payload: bytes) -> dict | None:
    try:
        (attr,) = struct.unpack_from("<H", payload, 0)
        item = {
            "type": BINDATA_TYPES.get(attr & 0xF, f"UNKNOWN({attr & 0xF})"),
            "compression": attr >> 4 & 0x3,  # 0 doc default, 1 compress, 2 store
            "id": None, "extension": "", "link_abs": "", "link_rel": "",
        }
        pos = 2
        if attr & 0xF == 0:
            item["link_abs"], pos = _wstr(payload, pos)
            item["link_rel"], pos = _wstr(payload, pos)
        else:
            (item["id"],) = struct.unpack_from("<H", payload, pos)
            pos += 2
            if pos + 2 <= len(payload):
                item["extension"], pos = _wstr(payload, pos)
        return item
    except struct.error:
        return None


def parse_property_set(data: bytes) -> dict[int, str]:
    """Minimal OLE property set reader for string properties (VT_LPSTR / VT_LPWSTR)."""
    out: dict[int, str] = {}
    try:
        if len(data) < 48 or data[:2] != b"\xfe\xff":
            return out
        (off,) = struct.unpack_from("<I", data, 44)
        _size, count = struct.unpack_from("<II", data, off)
        for i in range(min(count, 256)):
            pid, poff = struct.unpack_from("<II", data, off + 8 + 8 * i)
            p = off + poff
            vtype, n = struct.unpack_from("<II", data, p)
            n = min(n, 4096)
            if vtype == 0x1F:
                out[pid] = data[p + 8 : p + 8 + 2 * n].decode("utf-16-le", "replace").rstrip("\x00")
            elif vtype == 0x1E:
                out[pid] = data[p + 8 : p + 8 + n].decode("cp949", "replace").rstrip("\x00")
    except struct.error:
        pass
    return out


def _decode(raw: bytes, compressed: bool, ctx: Context, location: str) -> bytes | None:
    if not compressed:
        return raw
    for wbits in (-15, 15):
        try:
            return inflate(raw, wbits, ctx.limits, ctx.budget, location)
        except zlib.error:
            continue
        except LimitExceeded as exc:
            ctx.limit(exc)
            return None
    ctx.error(f"{location}: not valid deflate data, analysed as stored")
    return raw


def _path(p: list[str]) -> str:
    return "/".join(x.replace("\x05", "\\x05").replace("\x01", "\\x01") for x in p)


def detect(ole) -> dict | None:
    if not ole.exists("FileHeader"):
        return None
    try:
        return parse_file_header(ole.openstream("FileHeader").read(256))
    except Exception:
        return None


def analyze(data: bytes, ctx: Context) -> str:
    """Analyse an OLE file. Returns the detected format: hwp5 or ole."""
    ole = carve.open_ole(data, ctx, "file")
    if ole is None:
        return "ole"
    ctx.container_ok = True
    try:
        header = detect(ole)
        if header is None:
            return "ole"
        ctx.parsed = True
        flags = header["flags"]
        ctx.flags = {
            "compressed": flags["compressed"],
            "password": flags["password"] or flags["cert_encrypted"],
            "distribution": flags["distribution"],
            "scripts": flags["scripts"],
            "drm": flags["drm"] or flags["cert_drm"],
        }
        encrypted = ctx.flags["password"] or ctx.flags["drm"]
        if encrypted or ctx.flags["distribution"]:
            ctx.complete = False
            ctx.add("H5-011", "FileHeader", {
                "password": ctx.flags["password"],
                "distribution": ctx.flags["distribution"],
                "drm": ctx.flags["drm"],
            })

        streams = ole.listdir(streams=True, storages=False)
        compressed = flags["compressed"]

        items = {} if encrypted else _docinfo(ole, compressed, ctx)
        _bindata(ole, streams, items, compressed, ctx)
        _scripts(ole, streams, flags, compressed, encrypted, ctx)
        if not encrypted:
            _body(ole, streams, compressed, ctx)
        _summary(ole, ctx)
        return "hwp5"
    finally:
        ole.close()


def _docinfo(ole, compressed: bool, ctx: Context) -> dict:
    items: dict[int, dict] = {}
    if not ole.exists("DocInfo"):
        ctx.error("DocInfo stream missing")
        return items
    raw = carve.read_stream(ole, ["DocInfo"], ctx, "DocInfo")
    if raw is None:
        return items
    data = _decode(raw, compressed, ctx, "DocInfo")
    if data is None:
        return items
    for tag, _level, payload in parse_records(data):
        if tag != HWPTAG_BIN_DATA:
            continue
        item = parse_bindata_record(payload)
        if item is None:
            continue
        if item["type"] == "LINK":
            for p in (item["link_abs"], item["link_rel"]):
                ctx.iocs.add_path(p)
        elif item["id"] is not None:
            items[item["id"]] = item
    return items


def _bindata(ole, streams, items: dict, doc_compressed: bool, ctx: Context) -> None:
    for path in streams:
        if len(path) != 2 or path[0] != "BinData":
            continue
        loc = _path(path)
        m = _BIN_NAME.match(path[1])
        item = items.get(int(m.group(1), 16)) if m else None
        name_ext = (m.group(2) or "").lower() if m else path[1].rsplit(".", 1)[-1].lower()
        ext = (item["extension"].lower() if item and item["extension"] else name_ext)
        if item is None or item["compression"] == 0:
            want = doc_compressed
        else:
            want = item["compression"] == 1
        raw = carve.read_stream(ole, path, ctx, loc)
        if raw is None:
            continue
        blob = _decode(raw, want, ctx, loc)
        if blob is None:
            continue
        sha = sha256(blob)
        ctx.keep_payload(blob, sha)
        btype = item["type"] if item else ("STORAGE" if ext == "ole" else None)
        ctx.objects.append({
            "location": loc, "bindata_type": btype, "extension": ext,
            "compressed": blob is not raw, "stored_size": len(raw),
            "size": len(blob), "sha256": sha,
        })
        is_ole = carve.analyze_ole_object(blob, ctx, loc, "hwp5")
        if btype == "STORAGE" and not is_ole:
            ctx.error(f"{loc}: STORAGE item without a compound file")
        if not is_ole:
            carve.analyze_payload(blob, ctx, loc, "hwp5", name=path[1], object_size=len(blob))
            if ext in ("eps", "ps") and not sniff.is_eps(blob):
                ctx.add("H5-004", loc, {"extension": ext, "size": len(blob), "sha256": sha},
                        key=("eps", sha))


def _scripts(ole, streams, flags: dict, compressed: bool, encrypted: bool,
             ctx: Context) -> None:
    script_streams = [p for p in streams if p and p[0] == "Scripts"]
    if not script_streams and not flags["scripts"]:
        return
    ev: dict = {"streams": [_path(p) for p in script_streams][:20],
                "flag_set": flags["scripts"]}
    if ["Scripts", "DefaultJScript"] in script_streams and not encrypted:
        raw = carve.read_stream(ole, ["Scripts", "DefaultJScript"], ctx, "Scripts/DefaultJScript")
        if raw is not None:
            data = _decode(raw, compressed, ctx, "Scripts/DefaultJScript")
            if data is not None:
                ev["size"] = len(data)
                urls = find_urls(strings(data))
                for u in urls:
                    ctx.iocs.add_url(u)
                if urls:
                    ev["urls"] = [defang_url(clip(u)) for u in urls[:20]]
    ctx.add("H5-005", "Scripts", ev)


def _text_paths(texts: list[str]) -> list[str]:
    found: dict[str, None] = {}
    for t in texts:
        hits = [m.group().strip() for m in EXEC_PATH_RE.finditer(t)]
        for h in hits:
            found.setdefault(clip(h), None)
        if not hits and TEMP_RE.search(t):
            found.setdefault(clip(t.strip()), None)
    return list(found)


def _body(ole, streams, compressed: bool, ctx: Context) -> None:
    for path in streams:
        is_body = path[0] == "BodyText" or path == ["DocOptions", "_LinkDoc"]
        if not is_body:
            continue
        loc = _path(path)
        raw = carve.read_stream(ole, path, ctx, loc)
        if raw is None:
            continue
        data = _decode(raw, compressed and path[0] == "BodyText", ctx, loc)
        if data is None:
            continue
        texts = strings(data)
        for p in _text_paths(texts):
            ctx.iocs.add_path(p)
            ctx.add("H5-003", loc, {"path": p, "temp_path": bool(TEMP_RE.search(p))},
                    key=("path", p))
        _indicators(texts, loc, ctx)


def _indicators(texts: list[str], loc: str, ctx: Context) -> None:
    urls = find_urls(texts)
    unc = find_unc(texts)
    for u in urls:
        ctx.iocs.add_url(u)
    for p in unc:
        ctx.iocs.add_path(p)
    if urls or unc:
        ctx.add("H5-009", loc, {
            "urls": [defang_url(clip(u)) for u in urls[:20]],
            "unc_paths": [clip(p) for p in unc[:20]],
        }, key="ind")


def _summary(ole, ctx: Context) -> None:
    if not ole.exists(SUMMARY_STREAM):
        return
    loc = "\\x05HwpSummaryInformation"
    raw = carve.read_stream(ole, [SUMMARY_STREAM], ctx, loc)
    if raw is None:
        return
    props = parse_property_set(raw)
    author = clip(props.get(PID_AUTHOR, ""))
    last = clip(props.get(PID_LAST_SAVED_BY, ""))
    ctx.iocs.metadata = {"author": author, "last_saved_by": last}
    if author or last:
        ctx.add("H5-010", loc, {"author": author, "last_saved_by": last})
    _indicators([v for v in props.values() if v], loc, ctx)


def info(data: bytes, ctx: Context) -> dict:
    ole = carve.open_ole(data, ctx, "file")
    if ole is None:
        return {}
    try:
        header = detect(ole)
        out: dict = {"file_header": header, "streams": [], "bindata": []}
        for path in ole.listdir(streams=True, storages=False)[: ctx.limits.max_entries]:
            out["streams"].append({"path": _path(path), "size": ole.get_size(path)})
        if header:
            items = {} if (header["flags"]["password"] or header["flags"]["drm"]) else \
                _docinfo(ole, header["flags"]["compressed"], ctx)
            for i, item in sorted(items.items()):
                out["bindata"].append({
                    "id": i, "type": item["type"], "extension": item["extension"],
                    "compression": ("document default", "compressed", "stored", "?")[
                        item["compression"]],
                })
        return out
    finally:
        ole.close()
