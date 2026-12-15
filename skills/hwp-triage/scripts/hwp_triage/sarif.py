"""Render reports as SARIF 2.1.0, for GitHub code scanning and other SARIF viewers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .report import _ev
from .rules import REFERENCES, RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/dinoll/hwp-triage"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning ranks security alerts by this property (0.0 to 10.0).
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0",
                     "info": "0.0"}


def artifact_uri(path: str) -> str:
    """Relative POSIX path when the file is under the current directory, else a file: URI."""
    absolute = Path(os.path.abspath(path))
    try:
        rel = absolute.relative_to(Path.cwd())
    except ValueError:
        return absolute.as_uri()
    return quote(rel.as_posix())


def _rule(rule_id: str) -> dict:
    r = RULES[rule_id]
    refs = [REFERENCES[x][1] for x in r.references]
    out = {
        "id": r.id,
        "name": r.id.replace("-", ""),
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.description},
        "defaultConfiguration": {"level": LEVEL[r.severity]},
        "properties": {"tags": ["security", "malware"],
                       "security-severity": SECURITY_SEVERITY[r.severity]},
    }
    if refs:
        out["helpUri"] = refs[0]
        out["help"] = {"text": r.description + "\nSources: " + ", ".join(refs)}
    return out


def to_sarif(items: list[tuple[str, dict]]) -> str:
    """items: (path as scanned, report) pairs."""
    rule_ids = list(RULES)
    results = []
    notes = []
    for path, r in items:
        uri = artifact_uri(path)
        for x in r["findings"]:
            message = x["title"]
            if x.get("combos"):
                message += f" [{', '.join(x['combos'])}]"
            if x["evidence"]:
                message += f". Evidence (untrusted text from the file): {_ev(x['evidence'])}"
            result = {
                "ruleId": x["id"],
                "level": LEVEL[x["severity"]],
                "message": {"text": message},
                "locations": [{
                    "physicalLocation": {"artifactLocation": {"uri": uri}},
                    "logicalLocations": [{"name": x["location"], "kind": "member"}],
                }],
                "properties": {"severity": x["severity"], "verdict": r["verdict"],
                               "sha256": r["file"]["sha256"],
                               "security-severity": SECURITY_SEVERITY[x["severity"]]},
            }
            if x["id"] in RULES:
                result["ruleIndex"] = rule_ids.index(x["id"])
            results.append(result)
        a = r["analysis"]
        if not a["complete"] or a["errors"]:
            detail = "; ".join([*(f"limit {x['kind']}" for x in a["limits_hit"]), *a["errors"]])
            notes.append({
                "level": "warning",
                "message": {"text": f"{uri}: analysis "
                                    f"{'complete' if a['complete'] else 'partial'}"
                                    f" ({detail or 'no detail'})"},
            })
    run = {
        "tool": {"driver": {"name": "hwp-triage", "version": __version__,
                            "informationUri": INFO_URI,
                            "rules": [_rule(i) for i in rule_ids]}},
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notes}],
        "results": results,
    }
    return json.dumps({"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]},
                      ensure_ascii=False, indent=2)
