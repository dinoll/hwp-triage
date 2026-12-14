import json
import os

import builders as b
import pytest

jsonschema = pytest.importorskip("jsonschema")

SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "schema", "report.schema.json")

CASES = {
    "clean.hwp": lambda: b.hwp5(),
    "mal.hwp": lambda: b.hwp5(body=["%TEMP%\\zz.bat"], summary={4: "a"}, bindata=[
        {"kind": "STORAGE", "id": 1, "ext": "OLE", "data": b.packaged_file("zz.bat", b"x")},
        {"kind": "EMBEDDING", "id": 2, "ext": "eps", "data": b"%!PS"}]),
    "pw.hwp": lambda: b.hwp5(flags=b.FLAG_PASSWORD),
    "pe.hwpx": lambda: b.hwpx({"BinData/a.png": b.fake_pe()}, mimetype=None),
    "garbage.hwp": lambda: b"nothing",
    "exe.hwp": lambda: b.fake_pe(),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_report_matches_schema(name, write, analyse):
    with open(SCHEMA) as fh:
        schema = json.load(fh)
    report = analyse(write(name, CASES[name]()))
    jsonschema.validate(report, schema)
