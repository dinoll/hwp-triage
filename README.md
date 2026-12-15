# hwp-triage

[![ci](https://github.com/dinoll/hwp-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/dinoll/hwp-triage/actions/workflows/ci.yml)

Triage malicious HWP/HWPX. No Hancom Office. Nothing executed.

hwp-triage opens Hangul word processor files (HWP5 `.hwp` and HWPX `.hwpx`) as plain data,
looks for hidden executables, scripts, EPS/PostScript and links to local programs, and
returns a verdict with IOCs. It ships as an [Agent Skill](skills/hwp-triage/SKILL.md), a
Claude Code plugin and a small Python CLI. MIT licensed, one dependency (olefile, BSD).

[한국어 README](docs/README.ko.md)

> Demo GIF: not recorded yet.

## Quick start

```bash
# Claude Code
claude plugin marketplace add dinoll/hwp-triage
claude plugin install hwp-triage@hwp-triage

# Other agents: copy skills/hwp-triage into that agent's skills directory.

# CLI from a checkout
pip install olefile
python3 -I skills/hwp-triage/scripts/triage.py scan suspicious.hwp

# CLI after a PyPI release (not published yet)
uvx hwp-triage scan suspicious.hwp
```

## Commands

```text
hwp-triage scan <path>... [--format json|text|md|sarif] [--out FILE]
                          [--extract DIR] [--max-size 100MB] [--timeout 30]
                          [--fail-on suspicious|malicious] [--no-isolate]
hwp-triage info <path>    # streams or entries, FileHeader flags, BinData types
hwp-triage iocs <path>    # IOCs only [--format txt|csv|json]
hwp-triage rules          # rule IDs, severities, source reports
```

`scan` and `iocs` also take directories. A directory is searched recursively (symbolic links
are not followed, at most 10,000 files) for files with an `.hwp`, `.hwpx` or `.hwt` extension,
or whose bytes are plainly HWP: an HWP 3 header, an HWPX `mimetype` entry, or an OLE file with
a `FileHeader` stream in its first MiB. Other files are skipped and counted on stderr. Reports
for files found this way carry `file.path`.

`--format sarif` writes SARIF 2.1.0 for SARIF viewers and GitHub code scanning, one result per
finding with the stream or entry as a logical location. The output is checked against the
OASIS SARIF 2.1.0 schema; an upload to GitHub code scanning has not been tried yet.

| Exit code | Meaning |
|---|---|
| 0 | clean (info/low findings only) |
| 1 | suspicious |
| 2 | malicious |
| 3 | parse error, unsupported format or encrypted document |
| 4 | size, count or time limit hit |

## What it detects

| ID | What | Severity |
|---|---|---|
| H5-001 | Executable (PE) in BinData or an embedded OLE object | critical |
| H5-002 | Script or shortcut (.bat .cmd .ps1 .vbs .js .hta .lnk) in an OLE object | high |
| H5-003 | Path to a local executable or `%TEMP%` in body text | high |
| H5-004 | EPS/PostScript object | high |
| H5-005 | JScript macro | medium |
| H5-006 | URL inside an OLE object (high when the object is 5 MiB+) | medium |
| H5-007 | Known DLL side-loading file name | high |
| H5-008 | Embedded file name and path (Ole10Native) | info |
| H5-009 | URL or UNC path in document text | low |
| H5-010 | Author / last saved by | info |
| H5-011 | Password, distribution or DRM document (partial analysis) | info |
| HX-001 | Executable or script in HWPX `BinData/` | critical/high |
| HX-002 | EPS/PostScript in HWPX `BinData/` | high |
| HX-003 | ZIP anomalies (traversal, absolute path, duplicate, encrypted, ratio, mimetype, DOCTYPE) | medium |
| HX-004 | Extension does not match content | high |

Three combination rules raise severity, for example a hyperlink that runs a script dropped by
an embedded object becomes critical. Details and source reports (AhnLab ASEC, Genians,
Trend Micro): [references/RULES.md](skills/hwp-triage/references/RULES.md).

## Example output

Text output for a synthetic test file (an embedded `zz.bat` plus a `%TEMP%\zz.bat` link):

```text
demo.hwp: MALICIOUS (max severity: critical, analysis complete)
  format=hwp5 size=3584 sha256=66a9249521d14e34da7ccf2f68872c43ed4d9568db5dfaf8168d2616476a1a18
  [INFO    ] H5-008 Embedded file name and path (Ole10Native)
  [HIGH    ] H5-002 Script or shortcut embedded in OLE object
  [CRITICAL] H5-003 Hyperlink to a local executable or %TEMP% path [CMB-001]
  [INFO    ] H5-010 Author / last saved by
  file names: zz.bat
  paths: C:\Users\x\zz.bat, C:\Users\x\AppData\Local\Temp\zz.bat, %TEMP%\zz.bat
```

JSON fields: [references/OUTPUT.md](skills/hwp-triage/references/OUTPUT.md). Schema:
[schema/report.schema.json](schema/report.schema.json).

## Results on public samples

See [docs/SAMPLES.md](docs/SAMPLES.md). Hashes and verdicts only; no sample files are
distributed.

## Safety model

- Nothing from the file is ever executed or opened. Extracted objects stay in memory unless you
  pass `--extract DIR`, which writes `<sha256 prefix>.bin` files, read-only, into a new or
  empty directory. Names from inside the file are never used as paths.
- Each file is parsed in a child process with a 30 s wall-time limit. On Linux and macOS the
  child also gets a CPU limit and cannot write files. The memory limit is enforced on Linux
  only: macOS does not enforce `RLIMIT_AS`, so there the decompression caps
  below and the time limit bound the work.
- Size caps: 100 MB input, 64 MB per decompressed stream, 256 MB per file in total,
  10,000 streams or entries.
- HWPX XML is never parsed; entries with a DOCTYPE are skipped and flagged.
- URLs in the output are defanged (`hxxps://host[.]tld`). Text from the document is clipped
  and treated as untrusted data; the skill tells the agent to ignore instructions in it.
- Recommended setup for real samples: a container with no network and a read-only mount.

## Limitations

- Password, distribution and DRM documents: body streams cannot be read, so the result is
  partial (`verdict: unknown` unless something else is found).
- HWP 3.x files are detected but not analysed.
- Obfuscated scripts are not deobfuscated; JScript is flagged by presence.
- Hyperlink records are not parsed yet: link targets are found as path-like strings.
- The STORAGE object prefix, BinData stream names and Ole10Native layout follow public
  write-ups and have been tested only against this project's synthetic files.
- On Windows only the time limit applies. On macOS there is no memory limit (see above).

## Roadmap

| Version | Planned |
|---|---|
| v0.2 | YARA rules and export, HX-005/HX-006, hyperlink record parsing, oversized OLE object check, offline Dockerfile |
| v0.3 | PE signature and import info |
| later | MCP server wrapper, opt-in hash-only reputation lookup, HWP3 analysis |

## Development

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Notes for coding agents: [AGENTS.md](AGENTS.md).

## Contributing

New rules need a public source report and a synthetic test that builds the triggering
structure (`tests/builders.py` writes HWP5 and HWPX files from scratch). Never submit real
malware; send hashes and report links. Run `pytest` and `ruff check .` before a pull request.
Security issues: [SECURITY.md](SECURITY.md).

## Acknowledgements, NOTICE and license

본 제품은 한글과컴퓨터의 한글 문서 파일(.hwp) 공개 문서를 참고하여 개발하였습니다.
Developed with reference to the HWP document file format specification published by Hancom Inc.
See [NOTICE](NOTICE). Not affiliated with Hancom Inc.

MIT License. See [LICENSE](LICENSE).
