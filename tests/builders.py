"""Build synthetic HWP5 (OLE) and HWPX (ZIP) files for tests.

Nothing here is malware. "Executables" are a fake MZ/PE header followed by
filler text; they are not runnable programs. Files are generated at test time
and never committed.

olefile cannot create compound files, so this module has a small CFB v3 writer
(512-byte sectors, 64-byte mini sectors, up to 109 FAT sectors, about 6.8 MB).
"""

from __future__ import annotations

import io
import struct
import uuid
import zipfile
import zlib

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
SECTOR = 512
MINI = 64
CUTOFF = 4096
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


# --------------------------------------------------------------------------
# compound file writer


class _Node:
    def __init__(self, name: str, kind: str, data: bytes = b""):
        self.name, self.kind, self.data = name, kind, data
        self.children: dict[str, _Node] = {}
        self.id = 0
        self.start = ENDOFCHAIN
        self.left = self.right = self.child = NOSTREAM


def _sectors(n: int, size: int = SECTOR) -> int:
    return (n + size - 1) // size


def _tree(nodes: list[_Node]) -> int:
    if not nodes:
        return NOSTREAM
    mid = len(nodes) // 2
    n = nodes[mid]
    n.left = _tree(nodes[:mid])
    n.right = _tree(nodes[mid + 1 :])
    return n.id


def build_cfb(streams: dict[str, bytes]) -> bytes:
    root = _Node("Root Entry", "root")
    for path, data in streams.items():
        parts = path.split("/")
        cur = root
        for p in parts[:-1]:
            cur = cur.children.setdefault(p, _Node(p, "storage"))
        cur.children[parts[-1]] = _Node(parts[-1], "stream", data)

    nodes = [root]
    i = 0
    while i < len(nodes):
        nodes.extend(nodes[i].children.values())
        i += 1
    for idx, n in enumerate(nodes):
        n.id = idx
    for n in nodes:
        kids = sorted(n.children.values(), key=lambda c: (len(c.name), c.name.upper()))
        n.child = _tree(kids)

    ministream = bytearray()
    minifat: list[int] = []
    big: list[_Node] = []
    for n in nodes:
        if n.kind != "stream":
            continue
        if len(n.data) >= CUTOFF:
            big.append(n)
            continue
        cnt = _sectors(len(n.data), MINI)
        first = len(ministream) // MINI
        ministream += n.data + b"\x00" * (cnt * MINI - len(n.data))
        minifat += [first + k + 1 for k in range(cnt - 1)] + [ENDOFCHAIN]
        n.start = first

    ndir = _sectors(len(nodes) * 128)
    nmf = _sectors(len(minifat) * 4)
    nms = _sectors(len(ministream))
    nbig = [_sectors(len(n.data)) for n in big]
    data_secs = ndir + nmf + nms + sum(nbig)
    nfat = 1
    while nfat * 128 < data_secs + nfat:
        nfat += 1
    if nfat > 109:
        raise ValueError("test file too large for this writer")

    fat = [FATSECT] * nfat
    pos = nfat

    def chain(count: int) -> int:
        nonlocal pos
        if count == 0:
            return ENDOFCHAIN
        first = pos
        for k in range(count):
            fat.append(pos + 1 if k < count - 1 else ENDOFCHAIN)
            pos += 1
        return first

    first_dir = chain(ndir)
    first_mf = chain(nmf)
    first_ms = chain(nms)
    for n, cnt in zip(big, nbig):
        n.start = chain(cnt)
    fat += [FREESECT] * (nfat * 128 - len(fat))

    root.start = first_ms if ministream else ENDOFCHAIN

    def entry(n: _Node | None) -> bytes:
        if n is None:
            return struct.pack("<64sHBBIII16sIQQIQ", b"", 0, 0, 0, NOSTREAM, NOSTREAM,
                               NOSTREAM, b"", 0, 0, 0, 0, 0)
        name = n.name.encode("utf-16-le") + b"\x00\x00"
        kind = {"root": 5, "storage": 1, "stream": 2}[n.kind]
        size = len(ministream) if n.kind == "root" else len(n.data)
        start = n.start if n.kind != "storage" else 0
        return struct.pack("<64sHBBIII16sIQQIQ", name, len(name), kind, 1, n.left, n.right,
                           n.child, b"", 0, 0, 0, start, size)

    dirbytes = b"".join(entry(n) for n in nodes)
    dirbytes += entry(None) * (ndir * 4 - len(nodes))

    header = struct.pack(
        "<8s16sHHHHH6sIIIIIIIII",
        CFB_MAGIC, b"", 0x3E, 3, 0xFFFE, 9, 6, b"", 0, nfat, first_dir, 0, CUTOFF,
        first_mf, nmf, ENDOFCHAIN, 0,
    )
    difat = list(range(nfat)) + [FREESECT] * (109 - nfat)
    header += struct.pack("<109I", *difat)

    def pad(b: bytes, n: int) -> bytes:
        return b + b"\x00" * (n * SECTOR - len(b))

    body = struct.pack(f"<{len(fat)}I", *fat)
    body += pad(dirbytes, ndir)
    body += pad(struct.pack(f"<{len(minifat)}I", *minifat), nmf)
    body += pad(bytes(ministream), nms)
    for n, cnt in zip(big, nbig):
        body += pad(n.data, cnt)
    return header + body


# --------------------------------------------------------------------------
# payload helpers


def fake_pe(size: int = 2048) -> bytes:
    """MZ + PE signature header followed by filler text. Not a runnable program."""
    b = bytearray(b"SYNTHETIC TEST DATA, NOT A PROGRAM. " * (size // 36 + 1))[:size]
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", b, 0x84, 0x14C)
    return bytes(b)


LNK_HEADER = (
    b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
)


def ole10native(label: str, src: str, temp: str, payload: bytes) -> bytes:
    body = struct.pack("<H", 2)
    body += label.encode("cp1252") + b"\x00" + src.encode("cp1252") + b"\x00"
    t = temp.encode("cp1252") + b"\x00"
    body += struct.pack("<II", 0x00030000, len(t)) + t
    body += struct.pack("<I", len(payload)) + payload
    return struct.pack("<I", len(body)) + body


def ole_object(streams: dict[str, bytes]) -> bytes:
    """Contents of a STORAGE BinData item: 4-byte length + compound file."""
    cfb = build_cfb(streams)
    return struct.pack("<I", len(cfb)) + cfb


def packaged_file(label: str, payload: bytes, src: str | None = None,
                  temp: str | None = None, extra: dict[str, bytes] | None = None) -> bytes:
    src = src or "C:\\Users\\test\\Desktop\\" + label
    temp = temp or "C:\\Users\\test\\AppData\\Local\\Temp\\" + label
    streams = {"\x01Ole10Native": ole10native(label, src, temp, payload),
               "\x01CompObj": b"\x01\x00\xfe\xff" + b"\x00" * 60}
    streams.update(extra or {})
    return ole_object(streams)


def deflate_raw(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


# --------------------------------------------------------------------------
# HWP5


def record(tag: int, payload: bytes, level: int = 0) -> bytes:
    if len(payload) >= 0xFFF:
        return struct.pack("<II", tag | level << 10 | 0xFFF << 20, len(payload)) + payload
    return struct.pack("<I", tag | level << 10 | len(payload) << 20) + payload


def _wstr(s: str) -> bytes:
    return struct.pack("<H", len(s)) + s.encode("utf-16-le")


def bindata_record(kind: str, bid: int = 0, ext: str = "", link: str = "",
                   compression: int = 0) -> bytes:
    t = {"LINK": 0, "EMBEDDING": 1, "STORAGE": 2}[kind]
    attr = t | compression << 4
    if kind == "LINK":
        payload = struct.pack("<H", attr) + _wstr(link) + _wstr(link)
    else:
        payload = struct.pack("<HH", attr, bid) + _wstr(ext)
    return record(0x12, payload, 1)


def summary_info(props: dict[int, str]) -> bytes:
    fmtid = uuid.UUID("9FA2B660-1061-11D4-B4C6-006097C09D8C").bytes_le
    values = b""
    index = b""
    off = 8 + 8 * len(props)
    for pid, val in props.items():
        s = val.encode("utf-16-le") + b"\x00\x00"
        v = struct.pack("<II", 0x1F, len(s) // 2) + s
        v += b"\x00" * (-len(v) % 4)
        index += struct.pack("<II", pid, off + len(values))
        values += v
    section = struct.pack("<II", 8 + len(index) + len(values), len(props)) + index + values
    head = struct.pack("<HHI16sI", 0xFFFE, 0, 0x00020006, b"", 1) + fmtid + struct.pack("<I", 48)
    return head + section


FLAG_COMPRESSED = 1 << 0
FLAG_PASSWORD = 1 << 1
FLAG_DISTRIBUTION = 1 << 2
FLAG_SCRIPTS = 1 << 3
FLAG_DRM = 1 << 4


def hwp5(flags: int = FLAG_COMPRESSED, bindata: list[dict] | None = None,
         body: list[str] | None = None, scripts: str | None = None,
         summary: dict[int, str] | None = None, extra: dict[str, bytes] | None = None) -> bytes:
    """bindata items: {"kind", "id", "ext", "data", "link", "compression"}."""
    compressed = bool(flags & FLAG_COMPRESSED)

    def enc(b: bytes) -> bytes:
        return deflate_raw(b) if compressed else b

    header = b"HWP Document File".ljust(32, b"\x00") + struct.pack("<II", 0x05000300, flags)
    header = header.ljust(256, b"\x00")

    docinfo = record(0x10, b"\x00" * 26)  # DOCUMENT_PROPERTIES placeholder
    streams = {"FileHeader": header}
    for item in bindata or []:
        docinfo += bindata_record(item["kind"], item.get("id", 0), item.get("ext", ""),
                                  item.get("link", ""), item.get("compression", 0))
        if item["kind"] == "LINK":
            continue
        name = f"BinData/BIN{item['id']:04X}.{item.get('ext', 'bin')}"
        comp = item.get("compression", 0)
        do_compress = compressed if comp == 0 else comp == 1
        streams[name] = deflate_raw(item["data"]) if do_compress else item["data"]
    streams["DocInfo"] = enc(docinfo)

    paras = b"".join(record(0x43, t.encode("utf-16-le"), 1) for t in (body or ["Hello"]))
    streams["BodyText/Section0"] = enc(record(0x42, b"\x00" * 22) + paras)
    if scripts is not None:
        streams["Scripts/DefaultJScript"] = enc(scripts.encode("utf-16-le"))
        streams["Scripts/JScriptVersion"] = enc(b"\x01\x00\x00\x00")
    if summary:
        streams["\x05HwpSummaryInformation"] = summary_info(summary)
    streams.update(extra or {})
    return build_cfb(streams)


# --------------------------------------------------------------------------
# HWPX


HWPX_MIMETYPE = b"application/hwp+zip"
SECTION_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section">'
    b"<hp:p><hp:run><hp:t>Hello</hp:t></hp:run></hp:p></hs:sec>"
)


def hwpx(entries: dict[str, bytes] | None = None, mimetype: bytes | None = HWPX_MIMETYPE,
         raw_entries: list[tuple[zipfile.ZipInfo, bytes]] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        if mimetype is not None:
            zf.writestr(zipfile.ZipInfo("mimetype"), mimetype, compress_type=zipfile.ZIP_STORED)
        base = {
            "version.xml": b'<?xml version="1.0"?><hv:HCFVersion/>',
            "Contents/content.hpf": b'<?xml version="1.0"?><opf:package/>',
            "Contents/header.xml": b'<?xml version="1.0"?><hh:head/>',
            "Contents/section0.xml": SECTION_XML,
        }
        base.update(entries or {})
        for name, data in base.items():
            zf.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
        for info, data in raw_entries or []:
            zf.writestr(info, data)
    return buf.getvalue()


def set_zip_flag(data: bytes, name: str, bit: int = 0x1) -> bytes:
    """Set a general-purpose flag bit on one entry, in both the local header and
    the central directory. zipfile clears flag bits when writing, so tests patch
    the bytes afterwards (bit 0x1 = "encrypted")."""
    out = bytearray(data)
    raw = name.encode()
    for sig, flag_off, name_off in ((b"PK\x03\x04", 6, 30), (b"PK\x01\x02", 8, 46)):
        pos = 0
        while (pos := out.find(sig, pos)) != -1:
            if out[pos + name_off : pos + name_off + len(raw)] == raw:
                out[pos + flag_off] |= bit
            pos += 4
    return bytes(out)
