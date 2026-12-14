# Detection rules (v0.1)

The verdict is the highest severity found, after the combination rules below. There is no
score. Run `triage.py rules` for the same list from the code.

| Verdict | Condition |
|---|---|
| malicious | at least one critical finding |
| suspicious | at least one high or medium finding |
| clean | only info/low findings and the analysis is complete |
| unknown | parse error, unsupported format, or incomplete analysis (password, distribution, DRM, limit hit) with no medium+ finding |

## HWP5 (.hwp, OLE compound file)

| ID | What it looks for | Severity | Source |
|---|---|---|---|
| H5-001 | PE file (MZ header with a valid `PE\0\0` signature) in BinData or in an embedded OLE object | critical | ASEC 2025-07-21 (ShellRunas.exe, credui.dll embedded as OLE); Genians 2025-12-22 (version.dll dropped from BinData OLE) |
| H5-002 | Script or shortcut in an OLE object: `.bat .cmd .ps1 .vbs .js .hta .lnk`, or a Windows shortcut header | high | ASEC 2023-10-27 (zz.bat and oz.txt created in %TEMP% on open) |
| H5-003 | Body text or `DocOptions/_LinkDoc` holds a path to a local executable or script, or a `%TEMP%` path | high | ASEC 2025-07-21 (link to %TEMP%\ShellRunas.exe); ASEC 2023-10-27 (link runs zz.bat) |
| H5-004 | EPS/PostScript BinData (eps/ps extension, `%!PS` or binary EPS header) | high | Trend Micro 2017-09-14; ASEC 2023-02-14 (CVE-2017-8291) |
| H5-005 | JScript macro: `Scripts/DefaultJScript` stream or FileHeader bit 3 | medium | Hancom HWP 5.0 format document. No recent abuse report confirmed yet. |
| H5-006 | URL inside an embedded OLE object | medium | ASEC 2023-10-27 Type 1 (5 MB+ dummy data plus a malicious URL) |
| H5-007 | Embedded file name matches a known side-loading pair | high | ASEC 2025-07-21; Genians 2025-12-22 |
| H5-008 | Original file name, source path and temp path from `\x01Ole10Native` | info (IOC) | dropped file names in the reports above |
| H5-009 | URLs or UNC paths in body text or summary information | low | general indicator |
| H5-010 | Author and last-saved-by from `\x05HwpSummaryInformation` | info (IOC) | Genians 2025-12-22 (author Hazard, last saved by Artemis) |
| H5-011 | Password, distribution-document or DRM flag | info, marks the analysis partial | Hancom HWP 5.0 format document |

Side-loading names checked by H5-007: ShellRunas.exe, credui.dll, accessenum.exe, mpr.dll,
hhc.exe, hha.dll, VolumeId.exe, VolumeId64.exe, version.dll. The VolumeId host names are an
assumption based on the Genians report's "VolumeId family" wording.

ASEC 2023-02-14 says Hancom later removed the third-party EPS module (Ghostscript). The EPS
rule stays because older Hangul installs are still in use.

## HWPX (.hwpx, ZIP)

| ID | What it looks for | Severity | Status |
|---|---|---|---|
| HX-001 | PE in `BinData/` (critical), or PE/script inside an OLE binary there (critical/high) | critical, high | v0.1 |
| HX-002 | EPS/PostScript in `BinData/` | high | v0.1 |
| HX-003 | ZIP anomaly: `../` path, absolute path, duplicate entry, encrypted entry, compression ratio over 100x on an entry over 1 MiB, mimetype missing or not `application/hwp+zip`, DOCTYPE in XML | medium | v0.1 |
| HX-004 | Extension does not match content: `.hwp` that is ZIP/HWPX, `.hwpx` that is OLE/HWP5, any PE (also applies to HWP5) | high | v0.1 |
| HX-005 | `.js` entries under `Scripts/` | medium | v0.2 (not implemented) |
| HX-006 | Local executable paths and URLs in `section*.xml` hyperlinks | high | v0.2 (not implemented) |

In v0.1, URLs found in HWPX XML are collected as IOCs only, with XML namespace URIs removed.
They raise no finding until HX-006 lands.

## Combination rules

1. **CMB-001** H5-002 + an H5-003 path whose file name matches the dropped script's name or
   temp path: the H5-003 finding becomes critical (drop-then-link, ASEC 2023-10-27).
2. **CMB-002** H5-001 + H5-007: stays critical and the finding gets `"combos": ["CMB-002"]`
   (side-loading chain).
3. **CMB-003** H5-006 on an object of 5 MiB or more: raised to high (URL plus dummy padding).

A raised finding keeps its original level in `base_severity`.

## Adding a rule

1. Add the rule to `RULES` in `scripts/hwp_triage/rules.py` with a source report.
2. Emit it with `ctx.add(...)` from the parser that sees the evidence.
3. Add a synthetic test in `tests/` that builds the triggering structure. Never add a real sample.
