"""Rule definitions, severities, combination rules and the verdict."""

from __future__ import annotations

from dataclasses import dataclass

from .ioc import basename

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

REFERENCES = {
    "asec-2025-07-21": (
        "ASEC, RokRAT Malware Using Malicious Hangul (.HWP) Documents, 2025-07-21",
        "https://asec.ahnlab.com/en/89130/",
    ),
    "asec-2023-10-27": (
        "ASEC, Warning Against HWP Documents Embedded with Malicious OLE Objects, 2023-10-27",
        "https://asec.ahnlab.com/en/58335/",
    ),
    "asec-2023-02-14": (
        "ASEC, HWP Malware Using the Steganography Technique: RedEyes, 2023-02-14",
        "https://asec.ahnlab.com/en/48063/",
    ),
    "genians-2025-12-22": (
        "Genians, RoKRAT HWP OLE / DLL side-loading report, 2025-12-22",
        "https://www.genians.co.kr/en/blog/threat_intelligence/dll",
    ),
    "trendmicro-2017-09-14": (
        "Trend Micro, Hangul Word Processor and PostScript Abused, 2017-09-14",
        "https://www.trendmicro.com/en_us/research/17/i/"
        "hangul-word-processor-postscript-abused-malicious-attachments.html",
    ),
    "hancom-hwp5-spec": (
        "Hancom, HWP document file format 5.0 (revision 1.3)",
        "https://cdn.hancom.com/link/docs/"
        "%ED%95%9C%EA%B8%80%EB%AC%B8%EC%84%9C%ED%8C%8C%EC%9D%BC%ED%98%95%EC%8B%9D_5.0_revision1.3.pdf",
    ),
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    references: tuple[str, ...]
    description: str


_RULES = [
    Rule("H5-001", "Executable embedded in BinData / OLE object", "critical",
         ("asec-2025-07-21", "genians-2025-12-22"),
         "A PE file (MZ header with a valid PE signature) inside a BinData stream or an "
         "embedded OLE object."),
    Rule("H5-002", "Script or shortcut embedded in OLE object", "high",
         ("asec-2023-10-27",),
         "An embedded file named .bat .cmd .ps1 .vbs .js .hta or .lnk, or with a "
         "Windows shortcut header."),
    Rule("H5-003", "Hyperlink to a local executable or %TEMP% path", "high",
         ("asec-2025-07-21", "asec-2023-10-27"),
         "Body text holds a path to an executable or script, or a %TEMP% path, as used "
         "by hyperlinks that run a dropped file."),
    Rule("H5-004", "EPS / PostScript object", "high",
         ("trendmicro-2017-09-14", "asec-2023-02-14"),
         "BinData with an eps/ps extension or a PostScript / EPS signature."),
    Rule("H5-005", "JScript macro", "medium", ("hancom-hwp5-spec",),
         "Scripts/DefaultJScript stream present or the 'script stored' FileHeader flag set."),
    Rule("H5-006", "External URL inside OLE object", "medium", ("asec-2023-10-27",),
         "An embedded OLE object contains a URL. Raised to high when the object is 5 MiB "
         "or larger (dummy padding)."),
    Rule("H5-007", "Known DLL side-loading file name", "high",
         ("asec-2025-07-21", "genians-2025-12-22"),
         "An embedded file name matches a host/DLL pair seen in side-loading attacks."),
    Rule("H5-008", "Embedded file name and path (Ole10Native)", "info",
         ("asec-2025-07-21", "asec-2023-10-27"),
         "Original file name, source path and temp path recorded by the OLE packager."),
    Rule("H5-009", "URL or UNC path in document text", "low", (),
         "URLs or UNC paths in body text or summary information."),
    Rule("H5-010", "Author / last saved by", "info", ("genians-2025-12-22",),
         "Author and last-saved-by values from HwpSummaryInformation."),
    Rule("H5-011", "Encrypted, distribution or DRM document", "info", ("hancom-hwp5-spec",),
         "Password, distribution-document or DRM flag set. Body streams cannot be read, "
         "so the analysis is partial."),
    Rule("HX-001", "Executable or script in HWPX BinData", "critical",
         ("asec-2025-07-21", "genians-2025-12-22"),
         "A PE file in BinData/, or a PE (critical) or script (high) inside an OLE "
         "object stored in BinData/."),
    Rule("HX-002", "EPS / PostScript in HWPX BinData", "high",
         ("trendmicro-2017-09-14", "asec-2023-02-14"),
         "BinData/ entry with an eps/ps extension or a PostScript / EPS signature."),
    Rule("HX-003", "ZIP container anomaly", "medium", (),
         "Path traversal, absolute path, duplicate entry, excessive compression ratio, "
         "encrypted entry, mimetype mismatch, or an XML DOCTYPE."),
    Rule("HX-004", "File extension does not match content", "high", (),
         "A .hwp that is a ZIP, a .hwpx that is OLE, or any file that is a PE executable."),
]

RULES = {r.id: r for r in _RULES}

COMBOS = {
    "CMB-001": "H5-002 + H5-003: hyperlink runs a script dropped by an embedded OLE object "
               "(drop-then-link, ASEC 2023-10-27). The H5-003 finding becomes critical.",
    "CMB-002": "H5-001 + H5-007: embedded executable plus a known side-loading name "
               "(side-loading chain). Stays critical; the chain is noted.",
    "CMB-003": "H5-006 with an object of 5 MiB or more: URL plus dummy padding. "
               "Raised to high.",
}

SIDELOAD_NAMES = {
    # ASEC 2025-07-21
    "shellrunas.exe", "credui.dll",
    "accessenum.exe", "mpr.dll",
    "hhc.exe", "hha.dll",
    # Genians 2025-12-22 (VolumeId family host + version.dll)
    "volumeid.exe", "volumeid64.exe", "version.dll",
}

LARGE_OBJECT = 5 * 1024 * 1024


def _escalate(f: dict, to: str, combo: str) -> None:
    f.setdefault("combos", [])
    if combo not in f["combos"]:
        f["combos"].append(combo)
    if RANK[to] > RANK[f["severity"]]:
        f.setdefault("base_severity", f["severity"])
        f["severity"] = to


def apply_combinations(findings: list[dict]) -> None:
    by_id: dict[str, list[dict]] = {}
    for f in findings:
        by_id.setdefault(f["id"], []).append(f)

    # CMB-001: dropped script name is the target of a hyperlink path
    dropped = {
        basename(n).lower()
        for f in by_id.get("H5-002", [])
        for n in (f["evidence"].get("embedded_name", ""), f["evidence"].get("temp_path", ""))
        if n
    }
    for f in by_id.get("H5-003", []):
        if basename(f["evidence"].get("path", "")).lower() in dropped:
            _escalate(f, "critical", "CMB-001")

    # CMB-002: executable plus side-loading name
    if by_id.get("H5-001") and by_id.get("H5-007"):
        for f in by_id["H5-001"]:
            _escalate(f, "critical", "CMB-002")

    # CMB-003: URL in a large OLE object
    for f in by_id.get("H5-006", []):
        if f["evidence"].get("object_size", 0) >= LARGE_OBJECT:
            _escalate(f, "high", "CMB-003")


def max_severity(findings: list[dict]) -> str | None:
    if not findings:
        return None
    return max((f["severity"] for f in findings), key=RANK.__getitem__)


def verdict(findings: list[dict], complete: bool, parsed: bool) -> str:
    top = max_severity(findings)
    rank = RANK[top] if top else -1
    if rank >= RANK["critical"]:
        return "malicious"
    if rank >= RANK["medium"]:
        return "suspicious"
    if parsed and complete:
        return "clean"
    return "unknown"


VERDICT_EXIT = {"clean": 0, "suspicious": 1, "malicious": 2}
EXIT_PARSE_ERROR = 3
EXIT_LIMIT = 4


def exit_code(report: dict) -> int:
    v = report["verdict"]
    if v in VERDICT_EXIT:
        return VERDICT_EXIT[v]
    if report["analysis"]["limits_hit"]:
        return EXIT_LIMIT
    return EXIT_PARSE_ERROR
