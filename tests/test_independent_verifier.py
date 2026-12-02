"""
tup-verify, which shares no code with TUP-MCP, accepts the audit logs TUP-MCP writes and
re-checks the partner's signature on every message they keep (spec/FORMAT.md, section 6).
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tup_mcp_server import tup_security

VERIFIER = Path(__file__).resolve().parent.parent / "tup-verify" / "tup_verify.py"
SPEC = {"operation": "MESSAGE", "direction": "FORWARD", "cardinality": 4, "output_dimensions": 4}

pytestmark = pytest.mark.skipif(not VERIFIER.exists(), reason="tup-verify/ is not next to the tests")


def verify(*args):
    out = subprocess.run([sys.executable, str(VERIFIER), "log", *map(str, args), "--json"],
                         capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    assert out.returncode in (0, 1), out.stderr
    return out.returncode, json.loads(out.stdout)


@pytest.fixture
def exchange():
    """alice sends bob one signed message; both record it the way mcp_server.py does."""
    alice, bob = tup_security.get_agent("alice"), tup_security.get_agent("bob")
    alice.trust("bob", bob.public_key)
    bob.trust("alice", alice.public_key)
    signed = alice.sign_intent("s1", "bob", SPEC, [0.1, 0.2, 0.3, 0.4], text="hola, Bob 👋")
    alice.record("sent", session_id="s1", recipient="bob", message=signed)
    payload, reason = bob.open_intent("s1", "alice", json.loads(json.dumps(signed)))
    assert payload is not None, reason
    bob.record("received", session_id="s1", sender="alice", message=signed)
    return alice, bob


def test_tup_verify_accepts_both_logs_and_their_messages(exchange):
    alice, bob = exchange
    head = bob.audit_head()["hash"]
    code, result = verify(bob.audit_path, "--key", bob.public_key, "--head", head,
                          "--peers", bob.trusted_path)
    assert code == 0 and result["ok"], result
    assert result["records"] == 2  # trust + received
    assert result["messages"] == {"checked": 1, "pinned": 1, "failed": 0, "first_failure": None}

    code, result = verify(alice.audit_path, "--key", alice.public_key)
    assert code == 0 and result["messages"]["pinned"] == 1  # alice's sent message, with her key


def test_tup_verify_catches_an_edited_message(exchange):
    _, bob = exchange
    lines = bob.audit_path.read_text(encoding="utf-8").splitlines()
    lines[-1] = lines[-1].replace("hola, Bob", "hola, Eve", 1)
    bob.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    code, result = verify(bob.audit_path, "--key", bob.public_key, "--peers", bob.trusted_path)
    assert code == 1 and result["line"] == 2 and "altered" in result["error"]
    assert bob.verify_audit()[0] is False  # TUP-MCP's own check agrees
