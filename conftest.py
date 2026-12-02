"""
Test isolation: every test gets its own TUP_MCP_HOME (agent keys, pinned partners,
audit logs) and its own relay data folder (TUP_RELAY_DATA_DIR) instead of the user's
real folders, and the in-process relay starts every test with no state.
"""

import os
import shutil
import sys
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix="tup-mcp-tests-")
os.environ["TUP_MCP_HOME"] = os.path.join(_TMP, "mcp")
os.environ.pop("TUP_RELAY_URL", None)
os.environ.pop("TUP_MCP_ADVANCED", None)  # tests expect the default set of tools
os.environ.pop("TUP_SEND_DIRS", None)
for _name in [n for n in os.environ if n.startswith("TUP_RELAY_")]:
    os.environ.pop(_name)  # the relay's defaults, not the settings of this machine
os.environ["TUP_RELAY_DATA_DIR"] = os.path.join(_TMP, "relay")  # relay processes inherit it

from tup_mcp_server import tup_security  # noqa: E402  (imported after the environment is set)


def _reset_relay():
    """Closes the in-process relay's database and forgets its state, if the relay is loaded."""
    relay = sys.modules.get("tup_mcp_server.relay")
    if relay is not None:
        relay.close_store()


@pytest.fixture(autouse=True)
def isolated_agents(tmp_path, monkeypatch):
    monkeypatch.setenv("TUP_MCP_HOME", str(tmp_path / "mcp"))
    monkeypatch.setenv("TUP_RELAY_DATA_DIR", str(tmp_path / "relay"))
    _reset_relay()
    tup_security.reset_agents()
    yield tmp_path / "mcp"
    tup_security.reset_agents()
    _reset_relay()
    server = sys.modules.get("tup_mcp_server.mcp_server")
    if server is not None:
        server.SESSION_CONFIGS.clear()
        server.PENDING_MESSAGES.clear()
        server.MESSAGE_NUMBERS.clear()
        server.CHANNELS.clear()
        server.REJECTED_COUNTS.clear()
        server.STREAM_TASKS.clear()


def pytest_sessionfinish(session, exitstatus):
    tup_security.reset_agents()
    _reset_relay()
    shutil.rmtree(_TMP, ignore_errors=True)
