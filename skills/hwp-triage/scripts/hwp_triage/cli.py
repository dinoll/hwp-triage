"""Command-line interface: scan, info, iocs, rules."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import replace

from . import NOTICE_EN, NOTICE_KO, __version__, report
from .engine import info_path, scan
from .limits import MB, Limits, run_isolated
from .rules import EXIT_LIMIT, EXIT_PARSE_ERROR, RANK, exit_code

_SIZE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmg]?i?b?)?\s*$", re.I)
_UNITS = {"": 1, "b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def parse_size(text: str) -> int:
    m = _SIZE.match(text)
    if not m:
        raise argparse.ArgumentTypeError(f"bad size: {text!r} (examples: 100MB, 512KB)")
    unit = (m.group(2) or "").lower()[:1]
    return int(float(m.group(1)) * _UNITS[unit])


def _positive(text: str) -> float:
    v = float(text)
    if v <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return v


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hwp-triage",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Static triage of HWP5/HWPX documents. Nothing is executed.",
    )
    p.add_argument("--version", action="version",
                   version=f"hwp-triage {__version__}\n{NOTICE_KO}\n{NOTICE_EN}")
    sub = p.add_subparsers(dest="command", required=True)

    def limits_args(sp):
        sp.add_argument("--max-size", type=parse_size, default=100 * MB,
                        help="refuse files larger than this (default 100MB)")
        sp.add_argument("--timeout", type=_positive, default=30.0,
                        help="seconds per file before analysis is stopped (default 30)")
        sp.add_argument("--no-isolate", action="store_true",
                        help="analyse in this process (debugging only; no time or memory limit)")

    s = sub.add_parser("scan", help="analyse files and print a verdict")
    s.add_argument("paths", nargs="+")
    s.add_argument("--format", choices=("json", "text", "md"), default="text")
    s.add_argument("--out", help="write the report to this file")
    s.add_argument("--extract", metavar="DIR",
                   help="write embedded objects to a new directory as read-only .bin files")
    s.add_argument("--fail-on", choices=("suspicious", "malicious"),
                   help="exit 1 when any file reaches this verdict, else 0")
    limits_args(s)

    i = sub.add_parser("info", help="list streams / entries, header flags and BinData types")
    i.add_argument("path")
    i.add_argument("--format", choices=("json", "text"), default="text")
    limits_args(i)

    c = sub.add_parser("iocs", help="print only IOCs")
    c.add_argument("paths", nargs="+")
    c.add_argument("--format", choices=("txt", "csv", "json"), default="txt")
    limits_args(c)

    r = sub.add_parser("rules", help="list rule IDs, severities and sources")
    r.add_argument("--format", choices=("text", "json"), default="text")
    return p


def _limits(args) -> Limits:
    return replace(Limits(), max_file_size=args.max_size, timeout=args.timeout)


def _emit(text: str, out: str | None) -> None:
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _prepare_extract_dir(path: str) -> None:
    if os.path.exists(path):
        if not os.path.isdir(path) or os.listdir(path):
            raise SystemExit(f"hwp-triage: --extract needs a new or empty directory: {path}")
    else:
        os.makedirs(path, mode=0o700)


def _write_payloads(directory: str, payloads: dict[str, bytes]) -> list[str]:
    written = []
    for sha, data in payloads.items():
        target = os.path.join(directory, sha[:16] + ".bin")
        if os.path.exists(target):
            continue
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(target, 0o444)
        written.append(target)
    return written


def _missing(paths: list[str]) -> list[str]:
    return [p for p in paths if not os.path.isfile(p)]


def _scan_all(args, extract_dir: str | None = None):
    limits = _limits(args)
    reports = []
    for path in args.paths:
        rep, payloads = scan(path, limits, extract=bool(extract_dir),
                             isolate=not args.no_isolate)
        if extract_dir and payloads:
            files = _write_payloads(extract_dir, payloads)
            rep["analysis"]["extracted"] = [os.path.basename(f) for f in files]
        reports.append(rep)
    return reports


_PRIORITY = {2: 5, 1: 4, EXIT_LIMIT: 3, EXIT_PARSE_ERROR: 2, 0: 1}


def overall_exit(reports: list[dict], fail_on: str | None) -> int:
    codes = [exit_code(r) for r in reports]
    if fail_on:
        threshold = RANK["critical"] if fail_on == "malicious" else RANK["medium"]
        for r in reports:
            if r["max_severity"] and RANK[r["max_severity"]] >= threshold:
                return 1
        codes = [c for c in codes if c in (EXIT_LIMIT, EXIT_PARSE_ERROR)] or [0]
    return max(codes, key=_PRIORITY.__getitem__)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        _emit(report.rules_table(args.format), None)
        return 0

    paths = args.paths if hasattr(args, "paths") else [args.path]
    missing = _missing(paths)
    if missing:
        print("hwp-triage: not a file: " + ", ".join(missing), file=sys.stderr)
        return EXIT_PARSE_ERROR

    if args.command == "info":
        limits = _limits(args)
        if args.no_isolate:
            data = info_path(args.path, limits)
        else:
            res = run_isolated(info_path, (args.path, limits), limits)
            if res[0] != "ok":
                print(f"hwp-triage: info failed: {res[1:]}", file=sys.stderr)
                return EXIT_LIMIT if res[0] == "limit" else EXIT_PARSE_ERROR
            data = res[1]
        if args.format == "json":
            _emit(json.dumps(data, ensure_ascii=False, indent=2), None)
        else:
            _emit(report.info_text(args.path, data), None)
        return EXIT_LIMIT if data.get("limits_hit") else 0

    if args.command == "iocs":
        reports = _scan_all(args)
        _emit(report.iocs(reports, args.format), None)
        return overall_exit(reports, None)

    # scan
    if args.extract:
        _prepare_extract_dir(args.extract)
    reports = _scan_all(args, args.extract)
    render = {"json": report.to_json, "text": report.to_text, "md": report.to_markdown}
    _emit(render[args.format](reports), args.out)
    return overall_exit(reports, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
