import json
import os
import zipfile

import builders as b
import pytest
from conftest import run_cli


def tree(root):
    (root / "inbox" / "nested").mkdir(parents=True)
    (root / "inbox" / "clean.hwp").write_bytes(b.hwp5())
    (root / "inbox" / "nested" / "mal.hwp").write_bytes(b.hwp5(
        body=["C:\\Users\\u\\AppData\\Local\\Temp\\zz.bat"],
        bindata=[{"kind": "STORAGE", "id": 1, "ext": "OLE",
                  "data": b.packaged_file("zz.bat", b"@echo off\r\n")}]))
    # HWP content under another name is still picked up; other files are skipped.
    (root / "inbox" / "nested" / "attachment.bin").write_bytes(b.hwpx())
    (root / "inbox" / "notes.txt").write_text("hello")
    with zipfile.ZipFile(root / "inbox" / "report.docx", "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
    return root / "inbox"


def test_directory_scan_finds_hwp_files_only(tmp_path):
    d = tree(tmp_path)
    res = run_cli("scan", str(d), "--format", "json")
    assert res.returncode == 2
    reports = json.loads(res.stdout)
    paths = sorted(os.path.relpath(r["file"]["path"], d) for r in reports)
    assert paths == ["clean.hwp", os.path.join("nested", "attachment.bin"),
                     os.path.join("nested", "mal.hwp")]
    assert "3 HWP/HWPX file(s) found in directories, 2 other file(s) skipped" in res.stderr
    text = run_cli("scan", str(d)).stdout
    assert os.path.join("nested", "mal.hwp") + ": MALICIOUS" in text


def test_directory_with_one_file_is_still_a_list(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "c.hwp").write_bytes(b.hwp5())
    reports = json.loads(run_cli("scan", str(tmp_path / "d"), "--format", "json").stdout)
    assert isinstance(reports, list) and len(reports) == 1


def test_file_arguments_have_no_path_field(tmp_path):
    p = tmp_path / "c.hwp"
    p.write_bytes(b.hwp5())
    code = run_cli("scan", str(p), "--format", "json")
    assert "path" not in json.loads(code.stdout)["file"]


def test_empty_directory(tmp_path):
    (tmp_path / "e").mkdir()
    res = run_cli("scan", str(tmp_path / "e"), "--format", "json")
    assert res.returncode == 0 and json.loads(res.stdout) == []
    res = run_cli("iocs", str(tmp_path / "e"), "--format", "csv")
    assert res.returncode == 0 and res.stdout == "type,value,context\n"


def test_symlinks_are_not_followed(tmp_path):
    if not hasattr(os, "symlink"):
        pytest.skip("no symlinks")
    d = tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.hwp").write_bytes(b.hwp5())
    try:
        os.symlink(outside, d / "link")
        os.symlink(outside / "x.hwp", d / "x.hwp")
    except OSError:
        pytest.skip("cannot create symlinks here")
    reports = json.loads(run_cli("scan", str(d), "--format", "json").stdout)
    assert not any("x.hwp" in r["file"]["path"] for r in reports)


def test_info_still_needs_a_file(tmp_path):
    assert run_cli("info", str(tmp_path)).returncode == 3


def test_sarif(tmp_path):
    d = tree(tmp_path)
    res = run_cli("scan", "inbox", "--format", "sarif", cwd=str(tmp_path))
    assert res.returncode == 2
    log = json.loads(res.stdout)
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules][:2] == ["H5-001", "H5-002"]
    by_rule = {}
    for r in run["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
        by_rule.setdefault(r["ruleId"], []).append(r)
    h5003 = by_rule["H5-003"][0]
    assert h5003["level"] == "error"
    assert h5003["properties"]["security-severity"] == "9.5"  # raised to critical by CMB-001
    loc = h5003["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc == "inbox/nested/mal.hwp"
    assert "untrusted text" in h5003["message"]["text"]
    assert all(r["properties"]["security-severity"] for r in rules)
    assert d.exists()


def test_sarif_uri_outside_cwd_is_a_file_uri(tmp_path):
    p = tmp_path / "c.hwp"
    p.write_bytes(b.hwp5(body=["%TEMP%\\a.exe"]))
    sub = tmp_path / "elsewhere"
    sub.mkdir()
    log = json.loads(run_cli("scan", str(p), "--format", "sarif", cwd=str(sub)).stdout)
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.startswith("file://") and uri.endswith("/c.hwp")


def test_sarif_reports_partial_analysis(tmp_path):
    p = tmp_path / "pw.hwp"
    p.write_bytes(b.hwp5(flags=b.FLAG_PASSWORD))
    log = json.loads(run_cli("scan", "pw.hwp", "--format", "sarif", cwd=str(tmp_path)).stdout)
    notes = log["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert notes and "pw.hwp: analysis partial" in notes[0]["message"]["text"]
