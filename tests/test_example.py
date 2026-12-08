"""
examples/two_agents.py, the example of examples/README.md, runs from start to end as a
user runs it: a relay and three MCP servers in their own processes, nothing set up first.
"""

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_two_agents_example(tmp_path):
    temp = tmp_path / "temp"
    temp.mkdir()
    env = {**os.environ, "TMPDIR": str(temp), "TEMP": str(temp), "TMP": str(temp)}
    done = subprocess.run([sys.executable, str(REPO / "examples" / "two_agents.py")],
                          cwd=tmp_path, env=env, capture_output=True, encoding="utf-8",
                          errors="replace", timeout=300)
    out = done.stdout
    assert done.returncode == 0, out + done.stderr

    assert "13577: FAILED tests/test_payments.py::test_refund" in out  # bob searched the file
    assert "Error: role 'alice' is already registered" in out          # mallory, stopped by the relay
    assert "claimed sender: mallory" in out                            # mallory, stopped by bob's server
    assert "verify-audit alice -> OK: 3 valid records" in out
    assert "verify-audit bob   -> OK: 4 valid records" in out
    assert not list(temp.iterdir())  # the working folder was deleted
    assert sorted(p.name for p in tmp_path.iterdir()) == ["temp"]  # nothing written where it ran
