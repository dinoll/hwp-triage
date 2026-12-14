"""HWPX (ZIP + XML) analysis.

Container checks run before any entry is read. XML is never parsed in v0.1:
entries are only searched for URLs, and an entry with a DOCTYPE is not searched.
"""

from __future__ import annotations

import io
import posixpath
import re
import warnings
import zipfile

from . import carve, sniff
from .context import Context
from .ioc import clip, find_urls, sha256
from .limits import LimitExceeded

HWPX_MIMETYPE = b"application/hwp+zip"
TEXT_EXTS = (".xml", ".hpf", ".rdf", ".txt")
CHUNK = 1024 * 1024


def is_hwpx(zf: zipfile.ZipFile) -> bool:
    names = zf.namelist()
    if any(n.startswith("Contents/") for n in names[:10_000]):
        return True
    if "mimetype" in names:
        try:
            info = zf.getinfo("mimetype")
            if info.file_size <= 256:
                return zf.read(info).strip() == HWPX_MIMETYPE
        except Exception:
            return False
    return False


# XML namespace declarations (xmlns="http://www.hancom.co.kr/...") are identifiers,
# not links, so they are removed before URLs are collected.
XMLNS_RE = re.compile(r"""\bxmlns(?::[\w.-]+)?\s*=\s*(?:"[^"]*"|'[^']*')""")


def open_zip(data: bytes, ctx: Context):
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:  # BadZipFile, NotImplementedError (version), struct errors

        ctx.error(f"cannot open ZIP container ({type(exc).__name__}: {exc})")
        return None


def read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, ctx: Context) -> bytes | None:
    cap = ctx.limits.max_stream_decompressed
    loc = info.filename
    try:
        if info.file_size > cap:
            raise LimitExceeded("stream_decompressed", loc, f"declared size {info.file_size}")
        out = bytearray()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with zf.open(info) as fh:
                while True:
                    part = fh.read(CHUNK)
                    if not part:
                        break
                    out += part
                    ctx.budget.consume(len(part), loc)
                    if len(out) > cap:
                        raise LimitExceeded("stream_decompressed", loc, f"more than {cap} bytes")
        for w in caught:  # e.g. "Overlapped entries" on crafted archives
            ctx.error(f"{loc}: zipfile warning: {clip(str(w.message), 200)}")
        return bytes(out)
    except LimitExceeded as exc:
        ctx.limit(exc)
    except Exception as exc:  # bad CRC, unsupported method, truncated data
        ctx.error(f"{loc}: cannot read entry ({type(exc).__name__}: {exc})")
    return None


def _anomalies(zf: zipfile.ZipFile, infos, ctx: Context) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}

    def note(kind: str, name: str) -> None:
        lst = found.setdefault(kind, [])
        if len(lst) < 20:
            lst.append(clip(name, 200))

    seen: set[str] = set()
    for info in infos:
        name = info.filename
        norm = name.replace("\\", "/")
        if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
            note("absolute_path", name)
        if ".." in norm.split("/"):
            note("path_traversal", name)
        if norm in seen:
            note("duplicate_entry", name)
        seen.add(norm)
        if info.flag_bits & 0x1:
            note("encrypted_entry", name)
        ratio = info.file_size / max(info.compress_size, 1)
        if info.file_size > ctx.limits.ratio_min_size and ratio > ctx.limits.max_ratio:
            note("compression_ratio", f"{name} ({ratio:.0f}x)")

    first = infos[0].filename if infos else ""
    if first != "mimetype":
        note("mimetype_mismatch", f"first entry is {first!r}, expected 'mimetype'")
    else:
        data = read_entry(zf, infos[0], ctx) if infos[0].file_size <= 256 else None
        if data is None or data.strip() != HWPX_MIMETYPE:
            note("mimetype_mismatch", "mimetype content is not application/hwp+zip")
    return found


def analyze(data: bytes, ctx: Context) -> str:
    """Analyse a ZIP file. Returns the detected format: hwpx or zip."""
    zf = open_zip(data, ctx)
    if zf is None:
        return "zip"
    ctx.container_ok = True
    with zf:
        infos = zf.infolist()
        if len(infos) > ctx.limits.max_entries:
            ctx.limit(LimitExceeded("entries", "zip", f"{len(infos)} entries"))
            infos = infos[: ctx.limits.max_entries]
        if not is_hwpx(zf):
            return "zip"
        ctx.parsed = True
        ctx.flags = {"compressed": None, "password": None, "distribution": None,
                     "scripts": None, "drm": None}

        anomalies = _anomalies(zf, infos, ctx)

        for info in infos:
            # Not info.is_dir(): on Python 3.10 it indexes filename[-1] and raises
            # IndexError on an entry with an empty name.
            if info.filename.endswith("/") or info.flag_bits & 0x1:
                continue
            name = info.filename
            low = name.lower()
            if low.startswith("bindata/"):
                blob = read_entry(zf, info, ctx)
                if blob is not None:
                    _bindata(name, info, blob, ctx)
            elif low.endswith(TEXT_EXTS):
                blob = read_entry(zf, info, ctx)
                if blob is None:
                    continue
                if b"<!doctype" in blob.lower():
                    lst = anomalies.setdefault("doctype", [])
                    if len(lst) < 20:
                        lst.append(clip(name, 200))
                    continue
                text = XMLNS_RE.sub("", blob.decode("utf-8", errors="replace"))
                for u in find_urls([text]):
                    ctx.iocs.add_url(u)

        for kind, names in anomalies.items():
            ctx.add("HX-003", "zip", {"anomaly": kind, "entries": names}, key=kind)
        return "hwpx"


def _bindata(name: str, info: zipfile.ZipInfo, blob: bytes, ctx: Context) -> None:
    sha = sha256(blob)
    ctx.keep_payload(blob, sha)
    ext = posixpath.splitext(name)[1].lower().lstrip(".")
    ctx.objects.append({
        "location": name, "bindata_type": None, "extension": ext,
        "compressed": info.compress_type != zipfile.ZIP_STORED,
        "stored_size": info.compress_size, "size": len(blob), "sha256": sha,
    })
    if carve.analyze_ole_object(blob, ctx, name, "hwpx"):
        return
    hits = carve.find_pe(blob)
    if hits:
        h = ctx.iocs.add_hash(blob, posixpath.basename(name), "pe")
        ctx.add("HX-001", name, {"magic": "MZ", "size": len(blob), "sha256": h["sha256"],
                                 "offset": hits[0]}, key=("pe", sha))
    if sniff.is_eps(blob) or ext in ("eps", "ps"):
        ctx.iocs.add_hash(blob, posixpath.basename(name), "eps")
        ctx.add("HX-002", name, {"extension": ext, "size": len(blob), "sha256": sha},
                key=("eps", sha))


def info(data: bytes, ctx: Context) -> dict:
    zf = open_zip(data, ctx)
    if zf is None:
        return {}
    with zf:
        out = {"hwpx": is_hwpx(zf), "entries": []}
        for i in zf.infolist()[: ctx.limits.max_entries]:
            out["entries"].append({
                "name": clip(i.filename, 200), "size": i.file_size,
                "compressed_size": i.compress_size,
                "method": "stored" if i.compress_type == zipfile.ZIP_STORED else
                          "deflated" if i.compress_type == zipfile.ZIP_DEFLATED else
                          str(i.compress_type),
                "encrypted": bool(i.flag_bits & 0x1),
            })
        return out
