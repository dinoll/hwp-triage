import json
import os
import stat

import builders as b
from conftest import run_cli, run_json


def malicious(tmp_path):
    p = tmp_path / "mal.hwp"
    p.write_bytes(b.hwp5(
        body=["C:\\Users\\u\\AppData\\Local\\Temp\\zz.bat"],
        bindata=[{"kind": "STORAGE", "id": 1, "ext": "OLE",
                  "data": b.packaged_file("zz.bat", b"@echo off\r\n")}]))
    return str(p)


def test_scan_json_exit_codes(tmp_path):
    clean = tmp_path / "clean.hwp"
    clean.write_bytes(b.hwp5())
    code, r = run_json("scan", str(clean))
    assert code == 0 and r["verdict"] == "clean"
    code, r = run_json("scan", malicious(tmp_path))
    assert code == 2 and r["verdict"] == "malicious"


def test_scan_text_and_md(tmp_path):
    path = malicious(tmp_path)
    res = run_cli("scan", path, "--format", "text")
    assert res.returncode == 2
    assert "MALICIOUS" in res.stdout and "CMB-001" in res.stdout
    res = run_cli("scan", path, "--format", "md")
    assert res.stdout.startswith("## mal.hwp: malicious")
    assert "| critical | H5-003 |" in res.stdout


def test_multiple_files_worst_exit(tmp_path):
    clean = tmp_path / "c.hwp"
    clean.write_bytes(b.hwp5())
    res = run_cli("scan", str(clean), malicious(tmp_path), "--format", "json")
    assert res.returncode == 2
    assert [r["verdict"] for r in json.loads(res.stdout)] == ["clean", "malicious"]


def test_fail_on(tmp_path):
    sus = tmp_path / "s.hwp"
    sus.write_bytes(b.hwp5(body=["%TEMP%\\a.exe"]))
    assert run_cli("scan", str(sus), "--fail-on", "malicious").returncode == 0
    assert run_cli("scan", str(sus), "--fail-on", "suspicious").returncode == 1


def test_iocs_formats(tmp_path):
    path = malicious(tmp_path)
    res = run_cli("iocs", path, "--format", "csv")
    lines = res.stdout.splitlines()
    assert lines[0] == "type,value,context"
    assert any(x.startswith("sha256,") and "zz.bat" in x for x in lines)
    res = run_cli("iocs", path, "--format", "json")
    assert "zz.bat" in json.loads(res.stdout)["file_names"]
    res = run_cli("iocs", path)
    assert "file_name\tzz.bat" in res.stdout


def test_info(tmp_path):
    p = tmp_path / "i.hwp"
    p.write_bytes(b.hwp5(bindata=[{"kind": "EMBEDDING", "id": 1, "ext": "png", "data": b"x" * 10}]))
    res = run_cli("info", str(p), "--format", "json")
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["file_header"]["flags"]["compressed"] is True
    assert data["bindata"] == [{"id": 1, "type": "EMBEDDING", "extension": "png",
                                "compression": "document default"}]
    q = tmp_path / "i.hwpx"
    q.write_bytes(b.hwpx())
    res = run_cli("info", str(q))
    assert "entry mimetype" in res.stdout


def test_rules_and_version():
    res = run_cli("rules", "--format", "json")
    data = json.loads(res.stdout)
    assert len(data["rules"]) == 15 and set(data["combinations"]) == {"CMB-001", "CMB-002", "CMB-003"}
    res = run_cli("--version")
    assert "0.1.0" in res.stdout and "공개 문서를 참고하여 개발하였습니다" in res.stdout


def test_extract(tmp_path):
    out = tmp_path / "out"
    res = run_cli("scan", malicious(tmp_path), "--extract", str(out), "--format", "json")
    r = json.loads(res.stdout)
    files = sorted(os.listdir(out))
    assert files and all(f.endswith(".bin") and len(f) == 20 for f in files)
    assert sorted(r["analysis"]["extracted"]) == files
    for f in files:
        mode = stat.S_IMODE(os.stat(out / f).st_mode)
        assert mode == 0o444
    res = run_cli("scan", malicious(tmp_path), "--extract", str(out))
    assert res.returncode != 0 and "new or empty directory" in res.stderr


def test_missing_file():
    res = run_cli("scan", "/nonexistent/x.hwp")
    assert res.returncode == 3


def test_out_file(tmp_path):
    out = tmp_path / "r.json"
    run_cli("scan", malicious(tmp_path), "--format", "json", "--out", str(out))
    assert json.loads(out.read_text())["verdict"] == "malicious"


def test_max_size_flag(tmp_path):
    p = tmp_path / "c.hwp"
    p.write_bytes(b.hwp5())
    res = run_cli("scan", str(p), "--max-size", "1KB", "--format", "json")
    assert res.returncode == 4
    assert json.loads(res.stdout)["analysis"]["limits_hit"][0]["kind"] == "file_size"
