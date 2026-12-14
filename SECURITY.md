# Security policy

hwp-triage parses files written by attackers, so the parser itself is part of the attack surface.

## Reporting a vulnerability

Please report parser crashes, hangs, limit bypasses or anything that makes the tool write,
run or fetch something it should not, through GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability"). Do not open a public issue.

Please send a **synthetic** file or a script that builds one (see `tests/builders.py`).
Do not attach real malware. If a real sample is involved, send its SHA-256 and the public
report it came from.

## Scope

In scope: the scanner (`skills/hwp-triage/scripts/hwp_triage`), the skill instructions and the
plugin manifests. Out of scope: false negatives on new attack techniques. Please open a normal
issue with a rule proposal and a source report for those.

## Supported versions

Only the latest release gets fixes.
