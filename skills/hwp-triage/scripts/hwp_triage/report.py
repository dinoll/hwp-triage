"""Render reports as JSON, plain text or Markdown, and IOC lists."""

from __future__ import annotations

import csv
import io
import json

from .rules import COMBOS, REFERENCES, RULES

MAX_EVIDENCE_ITEMS = 5


def to_json(reports: list[dict]) -> str:
    body = reports[0] if len(reports) == 1 else reports
    return json.dumps(body, ensure_ascii=False, indent=2)


def _ev(evidence: dict) -> str:
    parts = []
    for k, v in evidence.items():
        if isinstance(v, list):
            if not v:
                continue
            shown = ", ".join(json.dumps(x, ensure_ascii=False) for x in v[:MAX_EVIDENCE_ITEMS])
            more = f" (+{len(v) - MAX_EVIDENCE_ITEMS})" if len(v) > MAX_EVIDENCE_ITEMS else ""
            parts.append(f"{k}=[{shown}{more}]")
        else:
            parts.append(f"{k}={json.dumps(v, ensure_ascii=False)}")
    return "; ".join(parts)


def _status(r: dict) -> str:
    a = r["analysis"]
    s = "complete" if a["complete"] else "PARTIAL"
    if a["limits_hit"]:
        s += " (limit: " + ", ".join(x["kind"] for x in a["limits_hit"]) + ")"
    return s


def to_text(reports: list[dict]) -> str:
    out = []
    for r in reports:
        f = r["file"]
        out.append(f"{f.get('path') or f['name']}: {r['verdict'].upper()} "
                   f"(max severity: {r['max_severity'] or 'none'}, analysis {_status(r)})")
        out.append(f"  format={f['format']} size={f['size']} sha256={f['sha256']}")
        for x in r["findings"]:
            combos = f" [{', '.join(x['combos'])}]" if x.get("combos") else ""
            out.append(f"  [{x['severity'].upper():8}] {x['id']} {x['title']}{combos}")
            out.append(f"             at {x['location']}")
            if x["evidence"]:
                out.append(f"             {_ev(x['evidence'])}")
        for e in r["analysis"]["errors"]:
            out.append(f"  note: {e}")
        i = r["iocs"]
        if i["urls"]:
            out.append("  urls: " + ", ".join(i["urls"][:10]))
        if i["file_names"]:
            out.append("  file names: " + ", ".join(i["file_names"][:10]))
        if i["paths"]:
            out.append("  paths: " + ", ".join(i["paths"][:10]))
        if i["hashes"]:
            out.append("  payload sha256: " + ", ".join(h["sha256"] for h in i["hashes"][:10]))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _md_cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(reports: list[dict]) -> str:
    out = []
    for r in reports:
        f = r["file"]
        out.append(f"## {_md_cell(f.get('path') or f['name'])}: {r['verdict']}")
        out.append("")
        out.append(f"- Max severity: {r['max_severity'] or 'none'}")
        out.append(f"- Analysis: {_status(r)}")
        out.append(f"- Format: {f['format']}, size {f['size']}")
        out.append(f"- SHA-256: `{f['sha256']}`")
        out.append("")
        if r["findings"]:
            out.append("| Severity | Rule | Title | Location | Evidence |")
            out.append("| --- | --- | --- | --- | --- |")
            for x in r["findings"]:
                out.append(f"| {x['severity']} | {x['id']} | {_md_cell(x['title'])} | "
                           f"`{_md_cell(x['location'])}` | {_md_cell(_ev(x['evidence']))} |")
            out.append("")
        i = r["iocs"]
        if i["hashes"] or i["urls"] or i["paths"]:
            out.append("### IOCs")
            out.append("")
            for h in i["hashes"]:
                out.append(f"- `{h['sha256']}` {_md_cell(h['name'])} ({h['kind']})")
            for u in i["urls"]:
                out.append(f"- `{u}`")
            for p in i["paths"]:
                out.append(f"- `{_md_cell(p)}`")
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def iocs(reports: list[dict], fmt: str) -> str:
    rows = []
    for r in reports:
        name = r["file"]["name"]
        i = r["iocs"]
        rows.append(("file_sha256", r["file"]["sha256"], name))
        for h in i["hashes"]:
            rows.append(("sha256", h["sha256"], h["name"]))
            rows.append(("md5", h["md5"], h["name"]))
        for u in i["urls"]:
            rows.append(("url", u, ""))
        for n in i["file_names"]:
            rows.append(("file_name", n, ""))
        for p in i["paths"]:
            rows.append(("path", p, ""))
        for k, v in i["metadata"].items():
            if v:
                rows.append((k, v, ""))
    if fmt == "json":
        body = [r["iocs"] | {"file_sha256": r["file"]["sha256"]} for r in reports]
        return json.dumps(body[0] if len(body) == 1 else body, ensure_ascii=False, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["type", "value", "context"])
        for row in rows:
            w.writerow([_csv_safe(c) for c in row])
        return buf.getvalue()
    return "\n".join(f"{t}\t{v}" for t, v, _ in rows) + "\n"


def _csv_safe(v: str) -> str:
    # keep spreadsheet apps from treating document-controlled text as a formula
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def rules_table(fmt: str) -> str:
    if fmt == "json":
        return json.dumps({
            "rules": [{"id": r.id, "title": r.title, "severity": r.severity,
                       "references": [REFERENCES[x][1] for x in r.references],
                       "description": r.description} for r in RULES.values()],
            "combinations": COMBOS,
        }, ensure_ascii=False, indent=2)
    out = []
    for r in RULES.values():
        out.append(f"{r.id}  {r.severity:8}  {r.title}")
        for ref in r.references:
            out.append(f"          {REFERENCES[ref][1]}")
    out.append("")
    for k, v in COMBOS.items():
        out.append(f"{k}  {v}")
    return "\n".join(out) + "\n"


def info_text(path: str, data: dict) -> str:
    out = [f"{path}: container={data.get('container')}"]
    fh = data.get("file_header")
    if fh:
        flags = ", ".join(k for k, v in fh["flags"].items() if v) or "none"
        out.append(f"  HWP {fh['version']}  flags: {flags}")
    for s in data.get("streams", []):
        out.append(f"  stream {s['path']}  {s['size']}")
    for b in data.get("bindata", []):
        out.append(f"  bindata id={b['id']} type={b['type']} ext={b['extension']} "
                   f"({b['compression']})")
    for e in data.get("entries", []):
        enc = " encrypted" if e["encrypted"] else ""
        out.append(f"  entry {e['name']}  {e['size']} ({e['method']}, "
                   f"{e['compressed_size']}){enc}")
    for e in data.get("errors", []):
        out.append(f"  note: {e}")
    return "\n".join(out) + "\n"
