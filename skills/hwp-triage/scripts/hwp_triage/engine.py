"""Run one file through the analysers and assemble the report."""

from __future__ import annotations

import hashlib
import os
import time

from . import __version__, hwp5, hwpx, sniff
from .context import Context
from .ioc import clip
from .limits import LimitExceeded, Limits, run_isolated
from .rules import apply_combinations, max_severity, verdict

SCHEMA_VERSION = "1.0"


def _read(path: str, limits: Limits) -> bytes:
    size = os.path.getsize(path)
    if size > limits.max_file_size:
        raise LimitExceeded("file_size", "file", f"{size} bytes > {limits.max_file_size}")
    with open(path, "rb") as fh:
        return fh.read(limits.max_file_size + 1)


def file_info(path: str) -> dict:
    # MD5 and SHA-1 are IOC identifiers here, not a security control.
    h = {
        "md5": hashlib.md5(usedforsecurity=False),
        "sha1": hashlib.sha1(usedforsecurity=False),
        "sha256": hashlib.sha256(),
    }
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            for x in h.values():
                x.update(chunk)
    return {
        "name": clip(os.path.basename(path), 255),
        "size": size,
        **{k: v.hexdigest() for k, v in h.items()},
        "format": "unknown",
        "extension_mismatch": False,
    }


def analyze_path(path: str, limits: Limits, extract: bool = False) -> dict:
    """Analyse one file in the current process. Never raises on bad input."""
    started = time.monotonic()
    ctx = Context(limits, extract)
    fmt = "unknown"
    try:
        data = _read(path, limits)
        kind = sniff.container(data[:0x10010])
        if kind == "ole":
            fmt = hwp5.analyze(data, ctx)
        elif kind == "zip":
            fmt = hwpx.analyze(data, ctx)
        else:
            fmt = kind
    except LimitExceeded as exc:
        ctx.limit(exc)
    except MemoryError:
        ctx.limit(LimitExceeded("memory", "file", "out of memory"))
    except Exception as exc:  # parser bug on hostile input: report, don't crash
        ctx.error(f"internal error: {type(exc).__name__}: {exc}")

    if fmt not in ("hwp5", "hwpx") and not ctx.limits_hit:
        ctx.error(f"unsupported format: {fmt}")

    # A container that failed to open is a parse error, not proof of a mismatch.
    opened = fmt not in ("ole", "zip") or ctx.container_ok
    mismatch = sniff.extension_mismatch(path, fmt) if opened else None
    if mismatch:
        ctx.add("HX-004", "file", {"extension": sniff.extension(path), "format": fmt,
                                   "reason": mismatch})
    return {
        "format": fmt,
        "extension_mismatch": bool(mismatch),
        "ctx": _ctx_dict(ctx),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "payloads": ctx.payloads if extract else {},
    }


def _ctx_dict(ctx: Context) -> dict:
    return {
        "findings": ctx.findings, "objects": ctx.objects, "limits_hit": ctx.limits_hit,
        "errors": ctx.errors, "complete": ctx.complete, "parsed": ctx.parsed,
        "flags": ctx.flags, "iocs": ctx.iocs.to_dict(),
    }


def info_path(path: str, limits: Limits) -> dict:
    ctx = Context(limits)
    out: dict = {"container": "unknown"}
    try:
        data = _read(path, limits)
        out["container"] = sniff.container(data[:0x10010])
        if out["container"] == "ole":
            out.update(hwp5.info(data, ctx))
        elif out["container"] == "zip":
            out.update(hwpx.info(data, ctx))
    except LimitExceeded as exc:
        ctx.limit(exc)
    except Exception as exc:
        ctx.error(f"internal error: {type(exc).__name__}: {exc}")
    out["errors"] = ctx.errors
    out["limits_hit"] = ctx.limits_hit
    return out


def scan(path: str, limits: Limits, extract: bool = False, isolate: bool = True):
    """Scan one file. Returns (report, payloads)."""
    finfo = file_info(path)
    started = time.monotonic()
    if finfo["size"] > limits.max_file_size:
        raw = _failed(LimitExceeded("file_size", "file",
                                    f"{finfo['size']} bytes > {limits.max_file_size}"))
    elif isolate:
        res = run_isolated(analyze_path, (path, limits, extract), limits)
        if res[0] == "ok":
            raw = res[1]
        elif res[0] == "limit":
            raw = _failed(LimitExceeded(res[1], res[2] or "file", _limit_detail(res[1], limits)))
        else:
            raw = _failed(None, f"analyser failed: {res[1]}")
    else:
        raw = analyze_path(path, limits, extract)

    c = raw["ctx"]
    findings = c["findings"]
    apply_combinations(findings)
    finfo["format"] = raw["format"]
    finfo["extension_mismatch"] = raw["extension_mismatch"]
    report = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "hwp-triage", "version": __version__},
        "file": finfo,
        "verdict": verdict(findings, c["complete"], c["parsed"]),
        "max_severity": max_severity(findings),
        "analysis": {
            "complete": bool(c["complete"] and c["parsed"]),
            "limits_hit": c["limits_hit"],
            "errors": c["errors"],
            "flags": c["flags"],
            "duration_ms": raw.get("duration_ms") or int((time.monotonic() - started) * 1000),
        },
        "findings": findings,
        "iocs": c["iocs"],
        "objects": c["objects"],
    }
    return report, raw.get("payloads", {})


def _limit_detail(kind: str, limits: Limits) -> str:
    if kind == "timeout":
        return f"analysis took longer than {limits.timeout:g}s"
    if kind == "memory":
        return f"analysis used more than {limits.max_memory} bytes of memory"
    if kind == "cpu":
        return "CPU time limit reached"
    return ""


def _failed(exc: LimitExceeded | None, error: str = "") -> dict:
    ctx = Context(Limits())
    if exc is not None:
        ctx.limit(exc)
    if error:
        ctx.error(error)
    ctx.complete = False
    return {"format": "unknown", "extension_mismatch": False, "ctx": _ctx_dict(ctx),
            "duration_ms": 0, "payloads": {}}
