import builders as b
from conftest import ids
from hwp_triage import sniff


def test_container_magic():
    assert sniff.container(b.build_cfb({"A": b"x" * 10})[:64]) == "ole"
    assert sniff.container(b.hwpx()[:64]) == "zip"
    assert sniff.container(b.fake_pe()[:64]) == "unknown"  # PE header beyond 64 bytes
    assert sniff.container(b.fake_pe()) == "pe"
    assert sniff.container(b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05") == "hwp3"
    assert sniff.container(b"") == "empty"
    assert sniff.container(b"plain text") == "unknown"


def test_is_pe_needs_pe_signature():
    assert sniff.is_pe(b.fake_pe())
    assert not sniff.is_pe(b"MZ" + b"\x00" * 200)


def test_hwp_that_is_zip(write, analyse):
    r = analyse(write("disguised.hwp", b.hwpx()))
    assert r["file"]["format"] == "hwpx"
    assert r["file"]["extension_mismatch"] is True
    assert ids(r)["HX-004"] == ["high"]
    assert r["verdict"] == "suspicious"


def test_hwpx_that_is_ole(write, analyse):
    r = analyse(write("disguised.hwpx", b.hwp5()))
    assert r["file"]["format"] == "hwp5"
    assert "HX-004" in ids(r)


def test_pe_named_hwp(write, analyse):
    r = analyse(write("invoice.hwp", b.fake_pe()))
    assert r["file"]["format"] == "pe"
    assert ids(r)["HX-004"] == ["high"]
    assert r["verdict"] == "suspicious"
    assert r["analysis"]["complete"] is False


def test_garbage_is_unsupported_not_mismatch(write, analyse):
    r = analyse(write("note.hwp", b"just some text"))
    assert r["findings"] == []
    assert r["verdict"] == "unknown"
    assert any("unsupported format" in e for e in r["analysis"]["errors"])


def test_other_ole_is_unsupported(write, analyse):
    r = analyse(write("doc.doc", b.build_cfb({"WordDocument": b"x" * 5000})))
    assert r["file"]["format"] == "ole"
    assert r["verdict"] == "unknown"
