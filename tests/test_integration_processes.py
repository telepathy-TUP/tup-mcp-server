"""
End-to-end test with real processes, as it runs on a desktop:

- the relay runs in its own process (uvicorn) on a free local port;
- alice and bob are two separate mcp_server.py processes, each with its own key
  folder (as on two machines), driven over stdio by the official MCP client;
- keys are exchanged and pinned with the CLI (identity / trust), never by a tool;
- mallory, a third key nobody trusts, tries to hijack bob's role and to slip
  him a message.

Checks: the model sees only the five message tools; alice's text reaches bob intact
and verified; a 5 MB file goes from alice's outbox to bob's inbox without passing
through either model, arrives with the same SHA-256, and bob reads one slice and one
search of it; mallory is stopped by the relay (409) and by bob's signature check; and
both audit logs verify.
"""

import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from tup_mcp_server import tup_security

REPO = Path(__file__).resolve().parent.parent
SESSION = "it-session"
DEFAULT_TOOLS = {"tup_connect", "tup_send", "tup_get_messages", "tup_read_file", "tup_get_session_status"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def agent_env(home: Path, relay_url: str) -> dict:
    return {
        "TUP_MCP_HOME": str(home / "mcp"),
        "TUP_RELAY_URL": relay_url,
        "PYTHONIOENCODING": "utf-8",
    }


def cli(env: dict, *args: str) -> str:
    out = subprocess.run([sys.executable, str(REPO / "mcp_server.py"), *args],
                         cwd=REPO, env={**os.environ, **env}, capture_output=True,
                         encoding="utf-8", errors="replace", timeout=60)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


def tool_text(result) -> str:
    """The raw text a tool result puts in front of the model."""
    assert not result.isError
    return "".join(c.text for c in result.content if getattr(c, "type", "") == "text")


def big_report(lines: int = 128_000) -> bytes:
    """About 5 MB of text: line i is 'registro <i>: sensor <..> valor <..>'."""
    return "".join(f"registro {i:07d}: sensor {i % 97:02d} valor {i * 31 % 100003:06d}\n"
                   for i in range(1, lines + 1)).encode("ascii")


def tool_data(result):
    """Plain data returned by a FastMCP tool, whatever the content format."""
    texts = [c.text for c in result.content if getattr(c, "type", "") == "text"]
    assert not result.isError, texts
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        return structured["result"] if set(structured) == {"result"} else structured
    if len(texts) == 1:
        try:
            return json.loads(texts[0])
        except json.JSONDecodeError:
            return texts[0]
    return [json.loads(t) for t in texts]


@pytest.fixture
def relay_process():
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "tup_mcp_server.relay:app", "--host", "127.0.0.1",
         "--port", str(port), "--log-level", "warning"],
        cwd=REPO, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    while True:
        try:
            if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        if time.time() > deadline or proc.poll() is not None:
            proc.kill()
            pytest.fail("the relay did not start")
        time.sleep(0.2)
    yield url
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


async def wait_for(predicate, timeout=15.0, interval=0.2):
    deadline = time.monotonic() + timeout
    while True:
        value = await predicate()
        if value:
            return value
        if time.monotonic() > deadline:
            return value
        await asyncio.sleep(interval)


async def test_two_mcp_servers_exchange_a_verified_message(relay_process, tmp_path):
    env_a = agent_env(tmp_path / "alice-machine", relay_process)
    env_b = agent_env(tmp_path / "bob-machine", relay_process)

    # Out-of-band key exchange with the CLI
    alice_key = cli(env_a, "identity", "alice").split()[1]
    bob_key = cli(env_b, "identity", "bob").split()[1]
    cli(env_a, "trust", "alice", "bob", bob_key)
    cli(env_b, "trust", "bob", "alice", alice_key)

    async with AsyncExitStack() as stack:
        sessions = {}
        for name, env in (("alice", env_a), ("bob", env_b)):
            params = StdioServerParameters(command=sys.executable, args=[str(REPO / "mcp_server.py")],
                                           env=env, cwd=str(REPO))
            read, write = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            sessions[name] = session
        alice, bob = sessions["alice"], sessions["bob"]

        listed = (await alice.list_tools()).tools
        assert {t.name for t in listed} == DEFAULT_TOOLS  # no key pinning, no low-level tools
        assert not any('"title"' in json.dumps(t.inputSchema) for t in listed)  # trimmed for the model

        assert tool_data(await bob.call_tool(
            "tup_connect", {"session_id": SESSION, "role": "bob", "partner_role": "alice"})).startswith("Connected")
        assert tool_data(await alice.call_tool(
            "tup_connect", {"session_id": SESSION, "role": "alice", "partner_role": "bob"})).startswith("Connected")

        # Give bob's stream listener a moment to attach, then alice sends a signed message
        await wait_for(lambda: _stream_ready(relay_process))
        text = "Revisa el módulo de autenticación"
        sent = tool_data(await alice.call_tool(
            "tup_send", {"session_id": SESSION, "text": text, "operation": "REVIEW"}))
        assert sent.startswith("Sent to 'bob', signed and recorded"), sent

        async def bob_pending():
            status = tool_data(await bob.call_tool("tup_get_session_status", {"session_id": SESSION}))
            return status if status["pending_messages"] else None

        status = await wait_for(bob_pending)
        assert status, "bob never received alice's message"
        messages = tool_data(await bob.call_tool("tup_get_messages", {"session_id": SESSION}))
        assert messages == [{"id": 1, "from": "alice", "operation": "REVIEW", "text": text}]  # intact

        # A 5 MB file: alice's model only names it; the servers move and check the bytes
        data = big_report()
        assert len(data) > 5 * 1024 * 1024
        outbox = tmp_path / "alice-machine" / "mcp" / "agents" / "alice" / "outbox"
        assert outbox.is_dir()  # tup_connect created it
        (outbox / "mediciones.txt").write_bytes(data)
        note = "Adjunto las mediciones de noviembre."
        sent = tool_data(await alice.call_tool(
            "tup_send", {"session_id": SESSION, "text": note, "files": ["mediciones.txt"],
                         "operation": "REPORT"}))
        assert sent == (f"Sent to 'bob', signed and recorded: {len(note)} characters of text, "
                        f"mediciones.txt ({len(data)} bytes)."), sent

        status = await wait_for(bob_pending)
        assert status, "bob never received alice's file"
        raw = tool_text(await bob.call_tool("tup_get_messages", {"session_id": SESSION}))
        assert len(raw) < 300, raw  # what bob's model reads for a 5 MB file
        file_id = hashlib.sha256(data).hexdigest()[:16]
        assert json.loads(raw) == [{"id": 2, "from": "alice", "operation": "REPORT", "text": note,
                                    "files": [{"file_id": file_id, "name": "mediciones.txt",
                                               "bytes": len(data)}]}]
        inbox = tmp_path / "bob-machine" / "mcp" / "agents" / "bob" / "inbox" / SESSION
        stored = inbox / f"{file_id}_mediciones.txt"
        assert hashlib.sha256(stored.read_bytes()).hexdigest() == hashlib.sha256(data).hexdigest()

        part = tool_data(await bob.call_tool(
            "tup_read_file", {"session_id": SESSION, "file_id": file_id, "start_line": 64000, "line_count": 2}))
        lines = data.decode("ascii").splitlines(keepends=True)
        assert part["text"] == "".join(lines[63999:64001])
        assert (part["end_line"], part["total_lines"], part.get("more")) == (64001, 128_000, True)
        found = tool_data(await bob.call_tool(
            "tup_read_file", {"session_id": SESSION, "file_id": file_id, "search": "registro 0099999:"}))
        assert found["matches"] == [f"99999: {lines[99998].rstrip()}"]

        # mallory: a key nobody pinned
        mallory = tup_security.AgentSecurity("mallory", home=tmp_path / "mallory-machine")
        try:
            async with httpx.AsyncClient(base_url=relay_process) as http:
                # 1) cannot take over bob's role
                challenge = (await http.get(f"/session/{SESSION}/challenge")).json()["challenge"]
                hijack = mallory.sign_registration(SESSION, "bob", challenge)
                hijack["public_key"] = mallory.public_key
                assert (await http.post(f"/session/{SESSION}/register", json=hijack)).status_code in (401, 409)

                # 2) registers as herself and sends bob a signed intent: the relay delivers it...
                challenge = (await http.get(f"/session/{SESSION}/challenge")).json()["challenge"]
                reg = await http.post(f"/session/{SESSION}/register",
                                      json=mallory.sign_registration(SESSION, "mallory", challenge))
                assert reg.status_code == 200
                token = reg.json()["session_token"]
                spec = {"operation": "DELETE_ALL", "direction": "FORWARD", "cardinality": 1, "output_dimensions": 1}
                forged = mallory.sign_intent(SESSION, "bob", spec, [1.0])
                r = await http.post(f"/session/{SESSION}/send", params={"receiver_role": "bob"},
                                    json=forged, headers={"Authorization": f"Bearer {token}"})
                assert r.status_code == 200
        finally:
            mallory.close()

        # ...but bob rejects it: not signed by the key he pinned for his partner
        async def bob_rejected():
            status = tool_data(await bob.call_tool("tup_get_session_status", {"session_id": SESSION}))
            return status if status["rejected_messages"] else None

        status = await wait_for(bob_rejected)
        assert status and status["rejected_messages"] == 1
        assert status["pending_messages"] == 0

    # Both signed audit logs verify from outside the servers (the CLI):
    # bob has trust + 2 received + rejected, alice has trust + 2 sent
    assert cli(env_b, "verify-audit", "bob").startswith("OK: 4 valid records")
    assert cli(env_a, "verify-audit", "alice").startswith("OK: 3 valid records")


async def _stream_ready(relay_url: str) -> bool:
    # The relay has no "who is streaming" endpoint; a short pause is enough for the listener.
    await asyncio.sleep(0.5)
    return True
