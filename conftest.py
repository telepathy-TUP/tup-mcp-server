"""
Test isolation: every test gets its own TUP_MCP_HOME (agent keys, pinned partners,
audit logs) instead of the user's real folder.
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

import tup_security  # noqa: E402  (imported after the environment is set)


@pytest.fixture(autouse=True)
def isolated_agents(tmp_path, monkeypatch):
    monkeypatch.setenv("TUP_MCP_HOME", str(tmp_path / "mcp"))
    tup_security.reset_agents()
    yield tmp_path / "mcp"
    tup_security.reset_agents()
    server = sys.modules.get("mcp_server")
    if server is not None:
        server.SESSION_CONFIGS.clear()
        server.PENDING_MESSAGES.clear()
        server.MESSAGE_NUMBERS.clear()
        server.CHANNELS.clear()
        server.REJECTED_COUNTS.clear()
        server.STREAM_TASKS.clear()


def pytest_sessionfinish(session, exitstatus):
    tup_security.reset_agents()
    shutil.rmtree(_TMP, ignore_errors=True)
