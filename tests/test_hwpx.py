import zipfile

import builders as b
from conftest import ids


def test_clean_hwpx(write, analyse):
    r = analyse(write("clean.hwpx", b.hwpx({"BinData/image1.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64})))
    assert r["file"]["format"] == "hwpx"
    assert r["verdict"] == "clean"
    assert r["findings"] == []
    assert r["objects"][0]["location"] == "BinData/image1.png"


def test_pe_in_bindata(write, analyse):
    r = analyse(write("pe.hwpx", b.hwpx({"BinData/image2.png": b.fake_pe()})))
    assert ids(r)["HX-001"] == ["critical"]
    assert r["verdict"] == "malicious"


def test_ole_object_with_script(write, analyse):
    obj = b.packaged_file("run.ps1", b"Write-Output 'synthetic'")
    r = analyse(write("ole.hwpx", b.hwpx({"BinData/ole1.ole": obj})))
    assert ids(r)["HX-001"] == ["high"]
    assert r["verdict"] == "suspicious"
    assert "run.ps1" in r["iocs"]["file_names"]


def test_ole_object_with_pe(write, analyse):
    obj = b.packaged_file("ShellRunas.exe", b.fake_pe())
    r = analyse(write("olepe.hwpx", b.hwpx({"BinData/ole1.ole": obj})))
    assert ids(r)["HX-001"] == ["critical"]


def test_eps_in_bindata(write, analyse):
    r = analyse(write("eps.hwpx", b.hwpx({"BinData/image3.eps": b"%!PS-Adobe-3.0 EPSF-3.0\n"})))
    assert ids(r)["HX-002"] == ["high"]


def test_mimetype_missing_and_wrong(write, analyse):
    r = analyse(write("nomime.hwpx", b.hwpx(mimetype=None)))
    f = next(f for f in r["findings"] if f["id"] == "HX-003")
    assert f["evidence"]["anomaly"] == "mimetype_mismatch"
    r = analyse(write("badmime.hwpx", b.hwpx(mimetype=b"application/zip")))
    assert ids(r)["HX-003"] == ["medium"]


def _anomalies(r):
    return {f["evidence"]["anomaly"] for f in r["findings"] if f["id"] == "HX-003"}


def test_traversal_absolute_duplicate_encrypted(write, analyse):
    enc = zipfile.ZipInfo("Contents/secret.xml")
    raw = [
        (zipfile.ZipInfo("../../evil.txt"), b"x"),
        (zipfile.ZipInfo("/abs.txt"), b"x"),
        (zipfile.ZipInfo("Contents/section0.xml"), b"<dup/>"),
        (enc, b"encrypted-looking"),
    ]
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the duplicate name
        data = b.set_zip_flag(b.hwpx(raw_entries=raw), "Contents/secret.xml")
    r = analyse(write("zip.hwpx", data))
    assert {"path_traversal", "absolute_path", "duplicate_entry", "encrypted_entry"} <= _anomalies(r)
    assert r["verdict"] == "suspicious"


def test_compression_ratio(write, analyse):
    r = analyse(write("ratio.hwpx", b.hwpx({"BinData/pad.bin": b"\x00" * (3 * 1024 * 1024)})))
    assert "compression_ratio" in _anomalies(r)


def test_doctype_is_not_parsed(write, analyse):
    xml = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>'
           b"<x>&a; https://doctype.example.com/</x>")
    r = analyse(write("dt.hwpx", b.hwpx({"Contents/section1.xml": xml})))
    assert "doctype" in _anomalies(r)
    assert r["iocs"]["urls"] == []


def test_urls_in_xml_are_iocs(write, analyse):
    xml = b.SECTION_XML.replace(b"Hello", b"visit https://www.example.org/form")
    r = analyse(write("url.hwpx", b.hwpx({"Contents/section0.xml": xml})))
    assert r["iocs"]["urls"] == ["hxxps://www[.]example[.]org/form"]
    assert r["verdict"] == "clean"


def test_plain_zip_is_unsupported(write, analyse):
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", b"<w/>")
    r = analyse(write("doc.hwpx", buf.getvalue()))
    assert r["file"]["format"] == "zip"
    assert "HX-004" in ids(r)


def test_entry_with_empty_name(write, analyse):
    # Found by the fuzzer: ZipInfo.is_dir() raises IndexError on "" under Python 3.10.
    r = analyse(write("empty.hwpx", b.hwpx(raw_entries=[(zipfile.ZipInfo(""), b"x")])))
    assert r["file"]["format"] == "hwpx"
    assert not any("internal error" in e for e in r["analysis"]["errors"])
