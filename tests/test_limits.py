import sys
import time
import zlib
from dataclasses import replace

import builders as b
import pytest
from hwp_triage.engine import scan
from hwp_triage.limits import Budget, LimitExceeded, Limits, inflate, run_isolated


def slow(seconds):
    time.sleep(seconds)
    return "done"


def hog():
    blocks = []
    while True:
        blocks.append(bytearray(64 * 1024 * 1024))


def write_file(path):
    with open(path, "w") as fh:
        fh.write("x")


def test_inflate_cap():
    lim = replace(Limits(), max_stream_decompressed=1024 * 1024)
    bomb = zlib.compress(b"\x00" * (8 * 1024 * 1024))
    with pytest.raises(LimitExceeded) as e:
        inflate(bomb, 15, lim, Budget(lim), "s")
    assert e.value.kind == "stream_decompressed"


def test_total_budget():
    lim = replace(Limits(), max_total_decompressed=3 * 1024 * 1024)
    budget = Budget(lim)
    chunk = zlib.compress(b"\x00" * (2 * 1024 * 1024))
    inflate(chunk, 15, lim, budget, "a")
    with pytest.raises(LimitExceeded) as e:
        inflate(chunk, 15, lim, budget, "b")
    assert e.value.kind == "total_decompressed"


def test_isolated_ok():
    assert run_isolated(slow, (0,), Limits()) == ("ok", "done")


def test_isolated_timeout():
    t = time.monotonic()
    res = run_isolated(slow, (30,), replace(Limits(), timeout=1))
    assert res[:2] == ("limit", "timeout")
    assert time.monotonic() - t < 10


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="RLIMIT_AS is enforced on Linux only; macOS ignores it",
)
def test_isolated_memory_limit():
    res = run_isolated(hog, (), replace(Limits(), max_memory=512 * 1024 * 1024, timeout=20))
    assert res[0] == "limit"
    assert res[1] == "memory"


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="POSIX rlimits only")
def test_child_cannot_write_files(tmp_path):
    res = run_isolated(write_file, (str(tmp_path / "f"),), Limits())
    assert res[0] == "error"
    assert not (tmp_path / "f").exists() or (tmp_path / "f").stat().st_size == 0


def test_file_too_large(tmp_path):
    p = tmp_path / "big.hwp"
    p.write_bytes(b.hwp5() + b"\x00" * 4096)
    report, _ = scan(str(p), replace(Limits(), max_file_size=4096), isolate=False)
    assert report["verdict"] == "unknown"
    assert report["analysis"]["limits_hit"][0]["kind"] == "file_size"


def test_zlib_bomb_in_bindata(tmp_path):
    p = tmp_path / "bomb.hwp"
    p.write_bytes(b.hwp5(bindata=[{"kind": "EMBEDDING", "id": 1, "ext": "bin",
                                   "data": b"\x00" * (3 * 1024 * 1024)}]))
    lim = replace(Limits(), max_stream_decompressed=1024 * 1024)
    report, _ = scan(str(p), lim, isolate=False)
    assert report["analysis"]["limits_hit"][0]["kind"] == "stream_decompressed"
    assert report["analysis"]["complete"] is False


def test_zip_entry_cap(tmp_path):
    p = tmp_path / "bomb.hwpx"
    p.write_bytes(b.hwpx({"BinData/pad.bin": b"\x00" * (3 * 1024 * 1024)}))
    lim = replace(Limits(), max_stream_decompressed=1024 * 1024)
    report, _ = scan(str(p), lim, isolate=False)
    assert any(x["kind"] == "stream_decompressed" for x in report["analysis"]["limits_hit"])


def test_isolated_scan_matches_in_process(tmp_path):
    p = tmp_path / "pe.hwp"
    p.write_bytes(b.hwp5(bindata=[{"kind": "STORAGE", "id": 1, "ext": "OLE",
                                   "data": b.packaged_file("a.exe", b.fake_pe())}]))
    a, _ = scan(str(p), Limits(), isolate=True)
    c, _ = scan(str(p), Limits(), isolate=False)
    for r in (a, c):
        r["analysis"].pop("duration_ms")
    assert a == c
