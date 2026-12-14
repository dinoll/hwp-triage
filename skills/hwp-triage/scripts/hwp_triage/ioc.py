"""IOC helpers: hashes, string extraction, URL / path patterns, defanging."""

from __future__ import annotations

import hashlib
import ntpath
import re
from urllib.parse import urlsplit

MAX_STR = 300  # longest string kept in evidence or IOC lists

EXEC_EXTS = (
    "exe", "dll", "scr", "com", "pif", "cpl", "msi", "sys",
    "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
)

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>\x00-\x1f\\^`{|}]{3,2048}")
UNC_RE = re.compile(r"\\\\[A-Za-z0-9._$\-]{1,255}\\[^\s\"<>|*?\x00-\x1f]{1,260}")
EXEC_PATH_RE = re.compile(
    r"(?i)(?:(?<![a-z0-9])[a-z]:[\\/](?![\\/])|%[a-z0-9_]{1,32}%[\\/]|(?:\.\.[\\/])+|\\\\[^\\\s]{1,255}\\|file:/{2,3})"
    r"[^\x00-\x1f\"<>|*?;]{0,260}?\.(?:" + "|".join(EXEC_EXTS) + r")(?![a-z0-9])"
)
TEMP_RE = re.compile(r"(?i)%te?mp%|\\appdata\\local\\temp\\|\\windows\\temp\\")


def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strings(data: bytes, limit: int = 20000) -> list[str]:
    """ASCII and UTF-16LE (ASCII range) strings of length >= 6, both alignments."""
    out: list[str] = []
    for m in _ASCII_RUN.finditer(data):
        out.append(m.group().decode("ascii"))
        if len(out) >= limit:
            return out
    for start in (0, 1):
        for m in _UTF16_RUN.finditer(data, start):
            if (m.start() - start) % 2:
                continue
            out.append(m.group().decode("utf-16-le"))
            if len(out) >= limit:
                return out
    return out


def utf16_text(data: bytes) -> str:
    """Decode UTF-16LE body text, keeping every printable character."""
    return data.decode("utf-16-le", errors="ignore")


def _trim_url(u: str) -> str:
    return u.rstrip(").,;:'\"]>")[:MAX_STR]


def find_urls(texts) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        for m in URL_RE.finditer(t):
            seen.setdefault(_trim_url(m.group()), None)
    return list(seen)


def find_unc(texts) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        for m in UNC_RE.finditer(t):
            seen.setdefault(m.group()[:MAX_STR], None)
    return list(seen)


def find_exec_paths(texts) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        for m in EXEC_PATH_RE.finditer(t):
            seen.setdefault(m.group().strip()[:MAX_STR], None)
    return list(seen)


def is_temp_path(p: str) -> bool:
    return bool(TEMP_RE.search(p))


def basename(p: str) -> str:
    p = p.replace("/", "\\")
    if p.lower().startswith("file:\\\\"):
        p = p[7:]
    return ntpath.basename(p.rstrip("\\"))


def defang_url(url: str) -> str:
    scheme, sep, rest = url.partition("://")
    if not sep:
        return url.replace(".", "[.]")
    low = scheme.lower()
    scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(low, scheme)
    try:
        host = urlsplit(url).netloc
    except ValueError:
        host = rest.split("/", 1)[0]
    if host and rest.startswith(host):
        rest = host.replace(".", "[.]") + rest[len(host):]
    return f"{scheme}://{rest}"


def clip(s: str, n: int = MAX_STR) -> str:
    s = "".join(ch if ch.isprintable() else "?" for ch in s)
    return s if len(s) <= n else s[: n - 3] + "..."


class IocSet:
    def __init__(self) -> None:
        self._hashes: dict[str, dict] = {}
        self._urls: dict[str, None] = {}
        self._names: dict[str, None] = {}
        self._paths: dict[str, None] = {}
        self.metadata: dict[str, str] = {"author": "", "last_saved_by": ""}

    def add_hash(self, data: bytes, name: str = "", kind: str = "") -> dict:
        h = hashes(data)
        entry = self._hashes.get(h["sha256"])
        if entry is None:
            entry = {**h, "name": clip(name), "kind": kind, "size": len(data)}
            self._hashes[h["sha256"]] = entry
        elif name and not entry["name"]:
            entry["name"] = clip(name)
        return entry

    def add_url(self, url: str) -> None:
        self._urls.setdefault(defang_url(clip(url)), None)

    def add_name(self, name: str) -> None:
        if name:
            self._names.setdefault(clip(name), None)

    def add_path(self, path: str) -> None:
        if path:
            self._paths.setdefault(clip(path), None)

    def to_dict(self) -> dict:
        return {
            "hashes": list(self._hashes.values()),
            "urls": list(self._urls),
            "file_names": list(self._names),
            "paths": list(self._paths),
            "metadata": dict(self.metadata),
        }
