"""Per-file analysis state shared by the format analysers."""

from __future__ import annotations

from .ioc import IocSet, clip
from .limits import Budget, LimitExceeded, Limits
from .rules import RULES

MAX_FINDINGS = 500


class Context:
    def __init__(self, limits: Limits, extract: bool = False):
        self.limits = limits
        self.budget = Budget(limits)
        self.extract = extract
        self.findings: list[dict] = []
        self.objects: list[dict] = []
        self.limits_hit: list[dict] = []
        self.errors: list[str] = []
        self.complete = True
        self.parsed = False
        self.container_ok = False  # the OLE/ZIP container itself opened
        self.flags: dict = {}
        self.iocs = IocSet()
        self.payloads: dict[str, bytes] = {}
        self._seen: set = set()

    def add(self, rule_id: str, location: str, evidence: dict | None = None,
            severity: str | None = None, key=None) -> dict | None:
        """Add a finding. key de-duplicates repeats of the same fact."""
        dedupe = (rule_id, location, key)
        if key is not None and dedupe in self._seen:
            return None
        self._seen.add(dedupe)
        if len(self.findings) >= MAX_FINDINGS:
            self.limit(LimitExceeded("findings", location, f"more than {MAX_FINDINGS} findings"))
            return None
        rule = RULES[rule_id]
        f = {
            "id": rule_id,
            "title": rule.title,
            "severity": severity or rule.severity,
            "location": clip(location),
            "evidence": evidence or {},
            "references": list(rule.references),
        }
        self.findings.append(f)
        return f

    def limit(self, exc: LimitExceeded) -> None:
        self.complete = False
        entry = {"kind": exc.kind, "location": clip(exc.location), "detail": clip(exc.detail)}
        if entry not in self.limits_hit:
            self.limits_hit.append(entry)

    def error(self, msg: str) -> None:
        self.errors.append(clip(msg, 500))

    def keep_payload(self, data: bytes, sha: str) -> None:
        if self.extract and sha not in self.payloads:
            self.payloads[sha] = data
