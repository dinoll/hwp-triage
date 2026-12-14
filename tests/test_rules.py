from hwp_triage import rules
from hwp_triage.ioc import defang_url, find_exec_paths


def f(rule_id, severity, **evidence):
    return {"id": rule_id, "severity": severity, "evidence": evidence}


def test_verdicts():
    assert rules.verdict([], True, True) == "clean"
    assert rules.verdict([f("H5-009", "low")], True, True) == "clean"
    assert rules.verdict([f("H5-005", "medium")], True, True) == "suspicious"
    assert rules.verdict([f("H5-001", "critical")], False, True) == "malicious"
    assert rules.verdict([], False, True) == "unknown"
    assert rules.verdict([f("H5-011", "info")], False, True) == "unknown"
    assert rules.verdict([], True, False) == "unknown"


def test_exit_codes():
    base = {"analysis": {"limits_hit": []}}
    assert rules.exit_code({**base, "verdict": "clean"}) == 0
    assert rules.exit_code({**base, "verdict": "suspicious"}) == 1
    assert rules.exit_code({**base, "verdict": "malicious"}) == 2
    assert rules.exit_code({**base, "verdict": "unknown"}) == 3
    assert rules.exit_code({"verdict": "unknown", "analysis": {"limits_hit": [{"kind": "timeout"}]}}) == 4


def test_combo_requires_matching_name():
    fs = [f("H5-002", "high", embedded_name="a.bat"), f("H5-003", "high", path="C:\\t\\b.bat")]
    rules.apply_combinations(fs)
    assert fs[1]["severity"] == "high"


def test_defang():
    assert defang_url("https://a.b.example.com/x.y?z=1") == "hxxps://a[.]b[.]example[.]com/x.y?z=1"
    assert defang_url("http://10.0.0.1:8080/") == "hxxp://10[.]0[.]0[.]1:8080/"


def test_exec_path_patterns():
    hits = find_exec_paths([
        "open C:\\Users\\a\\AppData\\Local\\Temp\\ShellRunas.exe;1;0",
        "%TEMP%\\zz.bat",
        "..\\..\\x.hta",
        "file:///C:/x/y.lnk",
        "https://example.com/index.html",
        "visit www.example.com today",
    ])
    assert hits == [
        "C:\\Users\\a\\AppData\\Local\\Temp\\ShellRunas.exe",
        "%TEMP%\\zz.bat",
        "..\\..\\x.hta",
        "file:///C:/x/y.lnk",
    ]


def test_every_rule_reference_exists():
    for r in rules.RULES.values():
        for ref in r.references:
            assert ref in rules.REFERENCES
        assert r.severity in rules.SEVERITIES
