import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "hwp-triage", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hwp_triage.engine import scan  # noqa: E402
from hwp_triage.limits import Limits  # noqa: E402


@pytest.fixture
def write(tmp_path):
    def _write(name: str, data: bytes) -> str:
        p = tmp_path / name
        p.write_bytes(data)
        return str(p)
    return _write


@pytest.fixture
def analyse():
    """Scan in-process (fast). Isolation is covered by test_limits and test_cli."""
    def _analyse(path: str, limits: Limits | None = None) -> dict:
        report, _ = scan(path, limits or Limits(), isolate=False)
        return report
    return _analyse


def run_cli(*args: str, cwd: str | None = None):
    """Run the CLI the way SKILL.md tells an agent to: python3 -I scripts/triage.py."""
    cmd = [sys.executable, "-I", os.path.join(SCRIPTS, "triage.py"), *args]
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=120)


def run_json(*args: str):
    res = run_cli(*args, "--format", "json")
    return res.returncode, json.loads(res.stdout)


def ids(report: dict) -> dict:
    """Map rule id -> list of severities."""
    out: dict = {}
    for f in report["findings"]:
        out.setdefault(f["id"], []).append(f["severity"])
    return out
