import builders as b
from conftest import ids

TEMP = "C:\\Users\\u\\AppData\\Local\\Temp\\"


def test_clean_document(write, analyse):
    r = analyse(write("clean.hwp", b.hwp5(body=["Quarterly report", "Nothing to see"])))
    assert r["file"]["format"] == "hwp5"
    assert r["verdict"] == "clean"
    assert r["findings"] == []
    assert r["analysis"]["complete"] is True
    assert r["analysis"]["flags"]["compressed"] is True


def test_uncompressed_document(write, analyse):
    data = b.hwp5(flags=0, body=["see " + TEMP + "run.exe"])
    r = analyse(write("plain.hwp", data))
    assert r["analysis"]["flags"]["compressed"] is False
    assert ids(r)["H5-003"] == ["high"]


def test_pe_in_ole_object(write, analyse):
    obj = b.packaged_file("update.exe", b.fake_pe())
    r = analyse(write("pe.hwp", b.hwp5(bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": obj}])))
    assert r["verdict"] == "malicious"
    assert ids(r)["H5-001"] == ["critical"]
    pe = next(f for f in r["findings"] if f["id"] == "H5-001")
    assert pe["evidence"]["embedded_name"] == "update.exe"
    assert pe["location"].startswith("BinData/BIN0001.OLE")
    assert any(h["name"] == "update.exe" and h["kind"] == "pe" for h in r["iocs"]["hashes"])
    assert r["objects"][0]["bindata_type"] == "STORAGE"
    assert r["objects"][0]["compressed"] is True


def test_pe_in_raw_ole_stream(write, analyse):
    obj = b.ole_object({"CONTENTS": b.fake_pe(5000)})
    r = analyse(write("raw.hwp", b.hwp5(bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": obj}])))
    assert ids(r)["H5-001"] == ["critical"]


def test_pe_in_embedding_without_ole(write, analyse):
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100 + b.fake_pe()
    r = analyse(write("img.hwp", b.hwp5(bindata=[
        {"kind": "EMBEDDING", "id": 1, "ext": "png", "data": data}])))
    f = next(f for f in r["findings"] if f["id"] == "H5-001")
    assert f["evidence"]["offset"] == 108


def test_drop_then_link_combination(write, analyse):
    obj = b.packaged_file("zz.bat", b"@echo off\r\ntype oz.txt\r\n")
    r = analyse(write("drop.hwp", b.hwp5(
        body=["Click to view the attachment " + TEMP + "zz.bat"],
        bindata=[{"kind": "STORAGE", "id": 1, "ext": "OLE", "data": obj}])))
    found = ids(r)
    assert found["H5-002"] == ["high"]
    link = next(f for f in r["findings"] if f["id"] == "H5-003")
    assert link["severity"] == "critical"
    assert link["base_severity"] == "high"
    assert link["combos"] == ["CMB-001"]
    assert r["verdict"] == "malicious"
    assert TEMP + "zz.bat" in r["iocs"]["paths"]


def test_link_without_drop_stays_high(write, analyse):
    r = analyse(write("link.hwp", b.hwp5(body=["%TEMP%\\other.exe"])))
    assert ids(r)["H5-003"] == ["high"]
    assert r["verdict"] == "suspicious"


def test_temp_path_without_exec_extension(write, analyse):
    r = analyse(write("t.hwp", b.hwp5(body=["%TEMP%\\oz.txt"])))
    f = next(f for f in r["findings"] if f["id"] == "H5-003")
    assert f["evidence"]["temp_path"] is True


def test_lnk_by_magic(write, analyse):
    obj = b.packaged_file("readme.dat", b.LNK_HEADER + b"\x00" * 60)
    r = analyse(write("lnk.hwp", b.hwp5(bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": obj}])))
    f = next(f for f in r["findings"] if f["id"] == "H5-002")
    assert f["evidence"]["magic"] == "LNK"


def test_sideloading_chain(write, analyse):
    r = analyse(write("side.hwp", b.hwp5(bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": b.packaged_file("ShellRunas.exe", b.fake_pe())},
        {"kind": "STORAGE", "id": 2, "ext": "OLE", "data": b.packaged_file("credui.dll", b.fake_pe(3000))},
    ])))
    found = ids(r)
    assert sorted(found["H5-007"]) == ["high", "high"]
    assert found["H5-001"] == ["critical", "critical"]
    assert all("CMB-002" in f["combos"] for f in r["findings"] if f["id"] == "H5-001")
    assert {"ShellRunas.exe", "credui.dll"} <= set(r["iocs"]["file_names"])


def test_eps_by_signature_and_extension(write, analyse):
    r = analyse(write("eps.hwp", b.hwp5(bindata=[
        {"kind": "EMBEDDING", "id": 1, "ext": "jpg", "data": b"%!PS-Adobe-3.0\n"},
        {"kind": "EMBEDDING", "id": 2, "ext": "eps", "data": b"not really postscript"},
    ])))
    assert ids(r)["H5-004"] == ["high", "high"]
    assert r["verdict"] == "suspicious"


def test_jscript(write, analyse):
    r = analyse(write("js.hwp", b.hwp5(flags=b.FLAG_COMPRESSED | b.FLAG_SCRIPTS,
                                       scripts="var u='http://js.example.org/p';")))
    f = next(f for f in r["findings"] if f["id"] == "H5-005")
    assert f["severity"] == "medium"
    assert f["evidence"]["flag_set"] is True
    assert f["evidence"]["urls"] == ["hxxp://js[.]example[.]org/p"]


def test_url_in_ole_object_and_padding(write, analyse):
    small = b.packaged_file("a.txt", b"see https://dl.example.net/payload now")
    r = analyse(write("small.hwp", b.hwp5(bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": small}])))
    assert ids(r)["H5-006"] == ["medium"]

    big = b.ole_object({"\x01Ole10Native": b.ole10native(
        "a.txt", "C:\\a.txt", "C:\\t\\a.txt",
        b"https://dl.example.net/payload" + b"\x00" * (5 * 1024 * 1024 + 10))})
    r = analyse(write("big.hwp", b.hwp5(bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": big}])))
    f = next(f for f in r["findings"] if f["id"] == "H5-006")
    assert f["severity"] == "high"
    assert f["combos"] == ["CMB-003"]
    assert "hxxps://dl[.]example[.]net/payload" in r["iocs"]["urls"]


def test_metadata_and_indicators(write, analyse):
    r = analyse(write("meta.hwp", b.hwp5(
        summary={4: "Hazard", 8: "Artemis", 2: "see http://title.example.com/"},
        body=["\\\\fileserver\\share\\doc.txt", "https://link.example.com/a?b=c"])))
    assert r["iocs"]["metadata"] == {"author": "Hazard", "last_saved_by": "Artemis"}
    assert ids(r)["H5-010"] == ["info"]
    assert ids(r)["H5-009"] == ["low", "low"]
    assert r["verdict"] == "clean"
    assert "\\\\fileserver\\share\\doc.txt" in r["iocs"]["paths"]


def test_link_bindata_path_is_ioc(write, analyse):
    r = analyse(write("lk.hwp", b.hwp5(bindata=[
        {"kind": "LINK", "link": "C:\\pics\\logo.png"}])))
    assert "C:\\pics\\logo.png" in r["iocs"]["paths"]


def test_password_document_is_partial(write, analyse):
    r = analyse(write("pw.hwp", b.hwp5(flags=b.FLAG_COMPRESSED | b.FLAG_PASSWORD)))
    assert ids(r)["H5-011"] == ["info"]
    assert r["analysis"]["complete"] is False
    assert r["verdict"] == "unknown"


def test_distribution_document_is_partial(write, analyse):
    r = analyse(write("dist.hwp", b.hwp5(flags=b.FLAG_COMPRESSED | b.FLAG_DISTRIBUTION)))
    assert r["analysis"]["flags"]["distribution"] is True
    assert r["verdict"] == "unknown"


def test_corrupt_ole_is_parse_error(write, analyse):
    data = bytearray(b.hwp5())
    data[0x30:0x34] = b"\xff\xff\xff\x7f"  # first directory sector out of range
    r = analyse(write("bad.hwp", bytes(data)))
    assert r["verdict"] == "unknown"
    assert r["analysis"]["errors"]


def test_bad_deflate_is_noted(write, analyse):
    data = b.hwp5(flags=0, extra={})
    # declare compression in the header but store DocInfo uncompressed
    data = bytearray(data)
    i = data.find(b"HWP Document File")
    data[i + 36] = 1
    r = analyse(write("nodeflate.hwp", bytes(data)))
    assert any("not valid deflate" in e for e in r["analysis"]["errors"])
