"""
The tools the model uses to exchange messages (tup_send, tup_get_messages, tup_read_file),
end to end through the real relay app in process: alice sends with tup_send, the relay
delivers, and this same process then plays bob and verifies what arrives.

Also: which tools are registered, and that results reach the client as compact JSON.
"""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest

from tup_mcp_server import mcp_server
from tup_mcp_server import relay
from tup_mcp_server import tup_messages
from tup_mcp_server import tup_security

REPO = Path(__file__).resolve().parent.parent
SESSION = "msg-session"
RELAY_URL = "http://localhost"
RealAsyncClient = httpx.AsyncClient  # patching mcp_server.httpx.AsyncClient patches httpx itself
DEFAULT_TOOLS = {"tup_connect", "tup_send", "tup_get_messages", "tup_read_file", "tup_get_session_status"}
ADVANCED_TOOLS = {"tup_send_intent", "tup_encode_and_send", "tup_get_pending_intents", "tup_decode_intent",
                  "tup_transition_state", "tup_get_identity", "tup_verify_audit_log"}


def _clear_relay():
    for blob_id in list(relay.BLOBS):
        relay._drop_blob(blob_id)
    for name in ("SESSIONS", "TOKENS", "CHALLENGES"):
        getattr(relay, name).clear()


@pytest.fixture
async def pair(tmp_path, monkeypatch):
    """alice connected with tup_connect and bob registered, both on the real relay app."""
    _clear_relay()
    monkeypatch.setenv("TUP_RELAY_BLOB_DIR", str(tmp_path / "relay-blobs"))
    monkeypatch.setenv("TUP_RELAY_URL", RELAY_URL)
    alice, bob = tup_security.get_agent("alice"), tup_security.get_agent("bob")
    alice.trust("bob", bob.public_key)
    bob.trust("alice", alice.public_key)
    transport = httpx.ASGITransport(app=relay.app)

    def asgi_client(*args, **kwargs):
        return RealAsyncClient(transport=transport)

    async def no_listener(*args, **kwargs):
        return None

    with patch("tup_mcp_server.mcp_server.httpx.AsyncClient", side_effect=asgi_client), \
         patch("tup_mcp_server.mcp_server.listen_to_relay_stream", side_effect=no_listener):
        async with RealAsyncClient(transport=transport, base_url=RELAY_URL) as c:
            challenge = (await c.get(f"/session/{SESSION}/challenge")).json()["challenge"]
            r = await c.post(f"/session/{SESSION}/register",
                             json=bob.sign_registration(SESSION, "bob", challenge))
            assert r.status_code == 200
        connected = await mcp_server.tup_connect(SESSION, "alice", "bob")
        assert connected.startswith("Connected"), connected
        assert str(tup_messages.outbox_dir("alice")) in connected
        yield SimpleNamespace(
            alice=alice, bob=bob,
            alice_config=dict(mcp_server.SESSION_CONFIGS[SESSION]),
            bob_config={"relay_url": RELAY_URL, "role": "bob", "partner_role": "alice",
                        "session_token": r.json()["session_token"]})
    _clear_relay()


def act_as(config: dict) -> None:
    """This process plays the agent of `config` in SESSION."""
    mcp_server.SESSION_CONFIGS[SESSION] = dict(config)


def delivered_to_bob() -> str:
    """The next NDJSON line the relay would stream to bob."""
    return json.dumps(relay.SESSIONS[SESSION]["bob"].queue.get_nowait())


def outbox_file(role: str, name: str, data: bytes) -> Path:
    folder = tup_messages.outbox_dir(role)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(data)
    return path


def audit_records(agent):
    return [json.loads(line) for line in agent.audit_path.read_text(encoding="utf-8").splitlines()]


def last_rejection(agent):
    return [r for r in audit_records(agent) if r["event"] == "rejected"][-1]


def inbox_names(role: str) -> list[str]:
    folder = tup_messages.inbox_dir(role, SESSION)
    return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []


# ---------------------------------------------------------------- round trip

async def test_text_and_files_reach_the_partner_verified(pair):
    report_bytes = "".join(f"línea {i}: valor {i * 7}\n" for i in range(1, 2001)).encode("utf-8")
    outbox_file("alice", "informe.txt", report_bytes)
    photo_bytes = b"\x00" + os.urandom(300_000)  # a NUL byte near the start: binary
    photo = outbox_file("alice", "foto.bin", photo_bytes)
    text = "Te mando el informe y la foto."

    sent = await mcp_server.tup_send(SESSION, text=text, files=["informe.txt", str(photo)],
                                     operation="REPORT")
    assert sent == (f"Sent to 'bob', signed and recorded: {len(text)} characters of text, "
                    f"informe.txt ({len(report_bytes)} bytes), foto.bin ({len(photo_bytes)} bytes).")
    assert len(relay.BLOBS) == 2

    act_as(pair.bob_config)
    assert await mcp_server._handle_incoming_line(SESSION, delivered_to_bob()) is True
    assert relay.BLOBS == {}  # the relay deletes each file once it is delivered

    messages = await mcp_server.tup_get_messages(SESSION)
    assert len(messages) == 1
    message = messages[0]
    assert set(message) == {"id", "from", "operation", "text", "files"}  # no vector, no signature
    assert (message["id"], message["from"], message["operation"], message["text"]) == (1, "alice", "REPORT", text)
    report, photo_entry = message["files"]
    assert report == {"file_id": hashlib.sha256(report_bytes).hexdigest()[:16], "name": "informe.txt",
                      "bytes": len(report_bytes)}
    assert photo_entry["name"] == "foto.bin" and photo_entry["bytes"] == len(photo_bytes)
    assert await mcp_server.tup_get_messages(SESSION) == []  # each message is returned once

    # The stored files are byte for byte what alice signed
    stored = tup_messages.find_received_file("bob", SESSION, report["file_id"])
    assert stored.read_bytes() == report_bytes
    stored_photo = tup_messages.find_received_file("bob", SESSION, photo_entry["file_id"])
    assert hashlib.sha256(stored_photo.read_bytes()).hexdigest() == hashlib.sha256(photo_bytes).hexdigest()

    # bob reads only what he needs
    part = await mcp_server.tup_read_file(SESSION, report["file_id"], start_line=1000, line_count=3)
    assert part["text"] == "línea 1000: valor 7000\nlínea 1001: valor 7007\nlínea 1002: valor 7014\n"
    assert (part["start_line"], part["end_line"], part["total_lines"], part["more"]) == (1000, 1002, 2000, True)
    found = await mcp_server.tup_read_file(SESSION, report["file_id"], search="VALOR 13986")
    assert found["matches"] == ["1998: línea 1998: valor 13986"]
    binary = await mcp_server.tup_read_file(SESSION, photo_entry["file_id"])
    assert binary["binary"] is True and binary["bytes"] == len(photo_bytes)

    # Both audit chains hold the signed message, with the hash of every file
    sent_record = [r for r in audit_records(pair.alice) if r["event"] == "sent"][0]
    received_record = [r for r in audit_records(pair.bob) if r["event"] == "received"][0]
    assert sent_record["message"] == received_record["message"]
    attachments = received_record["message"]["payload"]["attachments"]
    assert attachments[0]["sha256"] == hashlib.sha256(report_bytes).hexdigest()
    assert pair.alice.verify_audit()[0] and pair.bob.verify_audit()[0]


async def test_file_changed_on_the_relay_is_rejected_and_nothing_is_kept(pair):
    data = b"original contents\n" * 1000
    outbox_file("alice", "datos.txt", data)
    assert (await mcp_server.tup_send(SESSION, files=["datos.txt"])).startswith("Sent to 'bob'")
    (blob,) = relay.BLOBS.values()
    blob.path.write_bytes(b"X" * len(data))  # same size, other content

    act_as(pair.bob_config)
    assert await mcp_server._handle_incoming_line(SESSION, delivered_to_bob()) is False
    assert mcp_server.PENDING_MESSAGES[SESSION] == []
    assert mcp_server.REJECTED_COUNTS[SESSION] == 1
    assert "does not match its signed SHA-256" in last_rejection(pair.bob)["reason"]
    assert inbox_names("bob") == []
    assert pair.bob.verify_audit()[0]


async def test_failed_message_removes_only_the_files_it_added(pair):
    outbox_file("alice", "a.txt", b"received earlier\n")
    outbox_file("alice", "c.txt", b"new in the second message\n")
    bad = outbox_file("alice", "b.txt", b"tampered on the relay\n" * 50)

    assert (await mcp_server.tup_send(SESSION, files=["a.txt"])).startswith("Sent")
    first = delivered_to_bob()
    assert (await mcp_server.tup_send(SESSION, files=["a.txt", "c.txt", "b.txt"])).startswith("Sent")
    second = delivered_to_bob()
    (blob,) = [b for b in relay.BLOBS.values() if b.size == bad.stat().st_size]
    blob.path.write_bytes(b"Y" * blob.size)

    act_as(pair.bob_config)
    assert await mcp_server._handle_incoming_line(SESSION, first) is True
    assert await mcp_server._handle_incoming_line(SESSION, second) is False
    a_id = hashlib.sha256(b"received earlier\n").hexdigest()[:16]
    assert inbox_names("bob") == [f"{a_id}_a.txt"]  # a.txt was there before; c.txt was removed
    assert len(mcp_server.PENDING_MESSAGES[SESSION]) == 1


async def test_upload_refused_by_the_relay_sends_and_records_nothing(pair):
    outbox_file("alice", "a.txt", b"hola\n")
    relay.SESSIONS[SESSION].pop("bob")  # bob left the session
    res = await mcp_server.tup_send(SESSION, text="adjunto", files=["a.txt"])
    assert res.startswith("Error: the relay refused a.txt (404)"), res
    assert not [r for r in audit_records(pair.alice) if r["event"] == "sent"]
    assert relay.BLOBS == {}


# ---------------------------------------------------------------- refusals

async def test_send_refuses_bad_requests_before_touching_the_relay(tmp_path, monkeypatch):
    assert "is not connected" in await mcp_server.tup_send("nope", text="hola")
    mcp_server.SESSION_CONFIGS["s1"] = {"relay_url": "http://relay.invalid", "role": "alice",
                                        "partner_role": "bob", "session_token": "t"}
    outside = tmp_path / "secret.txt"
    outside.write_text("not for the partner", encoding="utf-8")
    alice = tup_security.get_agent("alice")
    alice.trust("bob", tup_security.get_agent("bob").public_key)  # writes trusted keys and audit log
    records = alice.audit_head()["count"]

    with patch("tup_mcp_server.mcp_server.httpx.AsyncClient") as client_class:
        assert "nothing to send" in await mcp_server.tup_send("s1")
        assert "operation must have" in await mcp_server.tup_send("s1", text="x", operation="   ")
        assert "operation must have" in await mcp_server.tup_send("s1", text="x", operation="X" * 65)
        too_long = await mcp_server.tup_send("s1", text="é" * 20_000)  # 40,000 bytes in UTF-8
        assert f"longer than {tup_security.MAX_TEXT_BYTES} bytes" in too_long
        assert str(tup_messages.outbox_dir("alice")) in too_long  # says where to save it instead
        assert "at most 10 files" in await mcp_server.tup_send("s1", files=["f.txt"] * 11)
        assert "outside the folders" in await mcp_server.tup_send("s1", files=[str(outside)])
        assert "file not found" in await mcp_server.tup_send("s1", files=["missing.txt"])
        for private in (alice.trusted_path, alice.audit_path):
            refused = await mcp_server.tup_send("s1", files=[str(private)])
            assert "outside the folders" in refused, refused
        monkeypatch.setenv("TUP_SEND_DIRS", str(tup_security.mcp_home()))  # even if allowed by mistake
        assert "cannot be sent" in await mcp_server.tup_send("s1", files=[str(alice.audit_path)])
    client_class.assert_not_called()
    assert alice.audit_head()["count"] == records  # nothing signed or recorded


async def test_read_file_errors():
    assert "is not connected" in (await mcp_server.tup_read_file("nope", "0" * 16))["error"]
    mcp_server.SESSION_CONFIGS["s1"] = {"relay_url": RELAY_URL, "role": "bob",
                                        "partner_role": "alice", "session_token": "t"}
    assert "No received file" in (await mcp_server.tup_read_file("s1", "0123456789abcdef"))["error"]
    assert "No received file" in (await mcp_server.tup_read_file("s1", "../../keys"))["error"]


# ---------------------------------------------------------------- registration and output

async def test_only_the_message_tools_are_registered_by_default():
    tools = {t.name: t for t in await mcp_server.mcp.list_tools()}
    assert set(tools) == DEFAULT_TOOLS
    assert all(t.outputSchema is None for t in tools.values())  # no second, structured copy
    assert set(tools["tup_send"].inputSchema["properties"]) == {"session_id", "text", "files", "operation"}
    assert tools["tup_send"].inputSchema["properties"]["files"] == {
        "default": [], "items": {"type": "string"}, "type": "array"}


async def test_tool_definitions_stay_small():
    """The client sends every definition to the model on every turn (0.2.0: 4,695 characters)."""
    tools = await mcp_server.mcp.list_tools()
    sizes = {t.name: len(json.dumps({"name": t.name, "description": t.description,
                                     "input_schema": t.inputSchema}, separators=(",", ":"),
                                    ensure_ascii=False)) for t in tools}
    assert sum(sizes.values()) <= 2_400, sizes
    for tool in tools:
        assert "\n" not in tool.description and "  " not in tool.description
        assert '"title"' not in json.dumps(tool.inputSchema)


def test_advanced_tools_need_the_flag(tmp_path):
    code = ("import asyncio; from tup_mcp_server import mcp_server; "
            "print(','.join(sorted(t.name for t in asyncio.run(mcp_server.mcp.list_tools()))))")
    env = {**os.environ, "TUP_MCP_ADVANCED": "1", "TUP_MCP_HOME": str(tmp_path / "mcp")}
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env, capture_output=True,
                         encoding="utf-8", errors="replace", timeout=120)
    assert out.returncode == 0, out.stderr
    assert set(out.stdout.strip().splitlines()[-1].split(",")) == DEFAULT_TOOLS | ADVANCED_TOOLS


async def test_results_reach_the_client_as_compact_json():
    content = await mcp_server.mcp.call_tool("tup_get_session_status", {"session_id": "s1"})
    assert [c.type for c in content] == ["text"]
    assert "\n" not in content[0].text and ": " not in content[0].text
    assert json.loads(content[0].text)["pending_messages"] == 0

    empty = await mcp_server.mcp.call_tool("tup_get_messages", {"session_id": "s1"})
    assert [c.text for c in empty] == ["[]"]

    # a JSON list of paths passes validation (files is a tuple in Python)
    refused = await mcp_server.mcp.call_tool("tup_send", {"session_id": "s1", "files": ["a.txt"]})
    assert refused[0].text == "Error: Session s1 is not connected. Call tup_connect first."
