"""
TUP-MCP works without the private engine tup-telepathy: its security comes from tup-trust.

The subprocess blocks every import of the engine (telepathy, and telepathy_tup, an old hook
to it) before it loads the server, so this fails if any module starts depending on the
engine again, even on a machine where the engine is installed.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ENGINE = ("telepathy", "telepathy_tup")

BLOCK_ENGINE = (
    "import sys\n"
    "class BlockEngine:\n"
    "    def find_spec(self, name, path=None, target=None):\n"
    f"        if name.split('.')[0] in {ENGINE!r}:\n"
    "            raise ImportError('blocked: ' + name)\n"
    "        return None\n"
    "sys.meta_path.insert(0, BlockEngine())\n"
)


def test_server_signs_and_audits_with_the_engine_blocked(tmp_path):
    code = BLOCK_ENGINE + (
        "import mcp_server, relay, tup_security\n"
        "alice, bob = tup_security.get_agent('alice'), tup_security.get_agent('bob')\n"
        "bob.trust('alice', alice.public_key)\n"
        "spec = {'operation': 'MESSAGE', 'direction': 'FORWARD', 'cardinality': 1, 'output_dimensions': 4}\n"
        "signed = alice.sign_intent('s1', 'bob', spec, [0.1, 0.2, 0.3, 0.4], text='hola')\n"
        "payload, reason = bob.open_intent('s1', 'alice', signed)\n"
        "assert payload is not None and payload['text'] == 'hola', reason\n"
        "bob.record('received', session_id='s1', sender='alice', message=signed)\n"
        "ok, n, err = bob.verify_audit()\n"
        "assert ok and n == 2, err\n"
        f"assert not [m for m in sys.modules if m.split('.')[0] in {ENGINE!r}]\n"
        "tup_security.reset_agents()\n"
        "print('engine-free', tup_security.CryptoSigner.__module__)\n"
    )
    env = {**os.environ, "TUP_MCP_HOME": str(tmp_path / "mcp"), "PYTHONIOENCODING": "utf-8"}
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env, capture_output=True,
                         encoding="utf-8", errors="replace", timeout=120)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip().splitlines()[-1] == "engine-free tup_trust.crypto"


def test_no_source_file_imports_the_engine():
    # The engine is the `telepathy` package. `telepathy_tup` was an optional hook to it, removed
    # because any package published under that name would have run inside the server.
    pattern = re.compile(r"^\s*(from|import)\s+telepathy(_tup)?(\.|\s|$)", re.MULTILINE)
    skip = {".venv", "venv", "build", "dist", "__pycache__", "informes"}
    offenders = []
    for root, dirs, files in os.walk(REPO):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".") and not d.endswith(".egg-info")]
        for name in files:
            if name.endswith(".py"):
                path = Path(root) / name
                if pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                    offenders.append(str(path.relative_to(REPO)))
    assert offenders == []
