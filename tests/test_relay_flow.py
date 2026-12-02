"""
Tests for the TUP relay: registration with a signed challenge bound to a key,
bearer tokens only in the Authorization header, the checks on every session
endpoint, the per-token rate limit, keepalive lines, settings from the
environment, and the state kept on disk across a restart. Uses
httpx.ASGITransport for in-process ASGI testing.
"""

import asyncio
import hashlib
import json
import os
import sqlite3

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tup_mcp_server import relay
from tup_mcp_server import tup_wire

transport = httpx.ASGITransport(app=relay.app)
H = {"Host": "localhost"}


class Agent:
    """Minimal relay client with its own Ed25519 key (no tup-trust needed)."""

    def __init__(self, role):
        self.role = role
        self.key = Ed25519PrivateKey.generate()
        self.public_key = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.token = None

    async def register(self, client, session_id, *, challenge=None, sign_role=None, sign_session=None):
        if challenge is None:
            r = await client.get(f"/session/{session_id}/challenge", headers=H)
            assert r.status_code == 200
            challenge = r.json()["challenge"]
        signed = tup_wire.registration_message(sign_session or session_id, sign_role or self.role, challenge)
        body = {"role": self.role, "public_key": self.public_key,
                "challenge": challenge, "signature": self.key.sign(signed).hex()}
        r = await client.post(f"/session/{session_id}/register", json=body, headers=H)
        if r.status_code == 200:
            self.token = r.json()["session_token"]
        return r

    def auth(self, token=None):
        return {**H, "Authorization": f"Bearer {token or self.token}"}

    def message(self, recipient, **overrides):
        """Shape of a signed intent. The relay does not check the signature itself."""
        msg = {"payload": {"session_id": "s1", "vector": [0.5]}, "timestamp": "2026-01-01T00:00:00Z",
               "signature": "00" * 64, "public_key": self.public_key, "version": "1.2",
               "sender_id": self.role, "recipient": recipient, "nonce": "ab" * 16}
        msg.update(overrides)
        return msg


async def send(client, sender, receiver_role, message=None, headers=None, params=None):
    return await client.post(
        "/session/s1/send",
        params=params or {"receiver_role": receiver_role},
        json=message if message is not None else sender.message(receiver_role),
        headers=headers or sender.auth())


async def upload(client, sender, receiver_role, data, headers=None, **params):
    query = {"receiver_role": receiver_role, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    query.update(params)
    return await client.post("/session/s1/blobs", params=query, content=data,
                             headers=headers or sender.auth())


@pytest.fixture(autouse=True)
def clear_relay_state():
    def clear():
        relay.SESSIONS.clear()
        relay.TOKENS.clear()
        relay.CHALLENGES.clear()
        for blob_id in list(relay.BLOBS):
            relay._drop_blob(blob_id)
    clear()
    yield
    clear()


@pytest.fixture(autouse=True)
def blob_folder(tmp_path, monkeypatch):
    folder = tmp_path / "relay-blobs"
    monkeypatch.setenv("TUP_RELAY_BLOB_DIR", str(folder))
    return folder


@pytest.fixture
async def client():
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest.fixture
async def pair(client):
    a, b = Agent("agent_a"), Agent("agent_b")
    assert (await a.register(client, "s1")).status_code == 200
    assert (await b.register(client, "s1")).status_code == 200
    return a, b


async def test_dns_rebinding_protection(client):
    # Trusted host should pass
    res = await client.get("/health", headers={"Host": "localhost"})
    assert res.status_code == 200
    assert res.json() == {"status": "healthy"}

    # Untrusted host should be forbidden (DNS Rebinding prevention)
    res = await client.get("/health", headers={"Host": "malicious-host.com"})
    assert res.status_code == 403

    # Untrusted origin should be forbidden
    res = await client.get("/health", headers={"Host": "localhost", "Origin": "http://malicious-origin.com"})
    assert res.status_code == 403

    # Trusted origin should pass
    res = await client.get("/health", headers={"Host": "localhost", "Origin": "http://localhost:3000"})
    assert res.status_code == 200


async def test_register_returns_token_bound_to_key(client):
    a = Agent("agent_a")
    r = await a.register(client, "s1")
    assert r.status_code == 200
    data = r.json()
    assert data["role"] == "agent_a"
    assert data["session_id"] == "s1"
    assert len(data["session_token"]) == 64  # secrets.token_hex(32)
    assert relay.SESSIONS["s1"]["agent_a"].public_key == a.public_key


async def test_register_rejects_bad_signature_or_challenge(client):
    a = Agent("agent_a")
    assert (await a.register(client, "s1", sign_role="agent_x")).status_code == 401
    assert (await a.register(client, "s1", sign_session="s2")).status_code == 401
    assert (await a.register(client, "s1", challenge="00" * 16)).status_code == 401

    # A challenge issued for another session does not work here
    other = (await client.get("/session/s2/challenge", headers=H)).json()["challenge"]
    assert (await a.register(client, "s1", challenge=other)).status_code == 401

    # A challenge works only once
    once = (await client.get("/session/s1/challenge", headers=H)).json()["challenge"]
    assert (await a.register(client, "s1", challenge=once)).status_code == 200
    assert (await a.register(client, "s1", challenge=once)).status_code == 401


async def test_expired_challenge_is_rejected(client, monkeypatch):
    monkeypatch.setattr(relay, "CHALLENGE_TTL", -1.0)
    assert (await Agent("agent_a").register(client, "s1")).status_code == 401


async def test_invalid_names_are_rejected(client):
    assert (await client.get("/session/bad.id/challenge", headers=H)).status_code == 400
    assert (await Agent("../escape").register(client, "s1")).status_code == 400
    assert (await Agent("CON").register(client, "s1")).status_code == 400


async def test_role_hijack_with_another_key_is_rejected(client, pair):
    a, _ = pair
    mallory = Agent("agent_a")  # same role name, different key
    r = await mallory.register(client, "s1")
    assert r.status_code == 409
    assert mallory.token is None
    # The legitimate owner keeps working
    assert (await client.get("/session/s1/status", headers=a.auth())).status_code == 200


async def test_reregister_with_same_key_rotates_token_and_keeps_pending(client, pair):
    a, b = pair
    assert (await send(client, a, "agent_b")).status_code == 200
    old_token = b.token

    r = await b.register(client, "s1")  # e.g. the agent restarted: same key on disk
    assert r.status_code == 200
    assert b.token != old_token
    assert (await client.get("/session/s1/status", headers=b.auth(old_token))).status_code == 403
    status_b = (await client.get("/session/s1/status", headers=b.auth())).json()
    assert status_b["pending_messages"] == 1


async def test_send_requires_bearer_header(client, pair):
    a, _ = pair
    msg = a.message("agent_b")
    no_token = await send(client, a, "agent_b", msg, headers=H)
    assert no_token.status_code == 401

    # A token in the URL is ignored
    in_url = await send(client, a, "agent_b", msg, headers=H,
                        params={"receiver_role": "agent_b", "session_token": a.token})
    assert in_url.status_code == 401

    assert (await send(client, a, "agent_b", msg, headers=a.auth("f" * 64))).status_code == 403
    wrong_scheme = {**H, "Authorization": f"Token {a.token}"}
    assert (await send(client, a, "agent_b", msg, headers=wrong_scheme)).status_code == 401

    # A token from another session is not valid here
    c = Agent("agent_a")
    await c.register(client, "s2")
    assert (await send(client, a, "agent_b", msg, headers=c.auth())).status_code == 403


async def test_send_checks_sender_recipient_and_key(client, pair):
    a, _ = pair
    # sender_id must be the authenticated role
    assert (await send(client, a, "agent_b", a.message("agent_b", sender_id="agent_b"))).status_code == 403
    # recipient must match receiver_role
    assert (await send(client, a, "agent_b", a.message("agent_c"))).status_code == 400
    # public_key must be the key the sender registered with
    impostor_key = Agent("agent_a").public_key
    assert (await send(client, a, "agent_b", a.message("agent_b", public_key=impostor_key))).status_code == 403
    # the receiver must be registered
    assert (await send(client, a, "agent_z", a.message("agent_z"))).status_code == 404
    # the body must be a JSON object
    r = await client.post("/session/s1/send", params={"receiver_role": "agent_b"},
                          content=b"[1, 2]", headers={**a.auth(), "content-type": "application/json"})
    assert r.status_code == 400


async def test_send_enqueues_and_status_shows_own_queue(client, pair):
    a, b = pair
    r = await send(client, a, "agent_b")
    assert r.status_code == 200
    assert r.json() == {"status": "enqueued", "receiver_role": "agent_b"}

    status_b = (await client.get("/session/s1/status", headers=b.auth())).json()
    assert status_b["role"] == "agent_b"
    assert status_b["roles"] == ["agent_a", "agent_b"]
    assert status_b["pending_messages"] == 1
    assert (await client.get("/session/s1/status", headers=a.auth())).json()["pending_messages"] == 0
    assert (await client.get("/session/s1/status", headers=H)).status_code == 401


async def test_queue_limit_returns_429(client, monkeypatch):
    monkeypatch.setattr(relay, "MAX_QUEUE", 2)
    a, b = Agent("agent_a"), Agent("agent_b")
    await a.register(client, "s1")
    await b.register(client, "s1")
    assert (await send(client, a, "agent_b")).status_code == 200
    assert (await send(client, a, "agent_b")).status_code == 200
    assert (await send(client, a, "agent_b")).status_code == 429


async def test_body_limit_returns_413(client, pair, monkeypatch):
    a, _ = pair
    monkeypatch.setattr(relay, "MAX_BODY_BYTES", 300)
    big = a.message("agent_b", payload={"session_id": "s1", "vector": [0.1] * 200})
    assert (await send(client, a, "agent_b", big)).status_code == 413


async def test_clear_removes_only_own_role(client, pair):
    a, b = pair
    assert (await client.post("/session/s1/clear", headers=H)).status_code == 401

    r = await client.post("/session/s1/clear", headers=a.auth())
    assert r.status_code == 200
    assert r.json() == {"status": "cleared", "session_id": "s1", "role": "agent_a"}
    assert (await client.get("/session/s1/status", headers=a.auth())).status_code == 403

    status_b = await client.get("/session/s1/status", headers=b.auth())
    assert status_b.status_code == 200
    assert status_b.json()["roles"] == ["agent_b"]

    assert (await client.post("/session/s1/clear", headers=b.auth())).status_code == 200
    assert "s1" not in relay.SESSIONS

    # After leaving, the role name can be registered again (by any key)
    assert (await Agent("agent_a").register(client, "s1")).status_code == 200


async def test_stream_requires_token(client, pair):
    a, _ = pair
    assert (await client.get("/session/s1/stream", headers=H)).status_code == 401
    r = await client.get("/session/s1/stream", params={"session_token": a.token}, headers=H)
    assert r.status_code == 401


async def test_stream_yields_intents_and_ends_when_role_is_cleared(client, pair):
    a, b = pair
    response = await relay.stream_intents("s1", authorization=f"Bearer {b.token}")
    stream = response.body_iterator

    assert (await send(client, a, "agent_b")).status_code == 200
    line = await asyncio.wait_for(stream.__anext__(), timeout=2)
    assert json.loads(line)["sender_id"] == "agent_a"

    await client.post("/session/s1/clear", headers=b.auth())
    with pytest.raises(StopAsyncIteration):
        await asyncio.wait_for(stream.__anext__(), timeout=2)


async def test_stream_of_superseded_registration_ends(client, pair):
    _, b = pair
    response = await relay.stream_intents("s1", authorization=f"Bearer {b.token}")
    stream = response.body_iterator
    await b.register(client, "s1")  # same key: new token, the old stream must end
    with pytest.raises(StopAsyncIteration):
        await asyncio.wait_for(stream.__anext__(), timeout=2)


async def next_line_or_end(stream):
    """The stream's next line, or None once it ended."""
    try:
        return await stream.__anext__()
    except StopAsyncIteration:
        return None


async def test_a_new_stream_ends_the_previous_one_of_the_role(client, pair):
    """A connection that died without the relay noticing must not take intents meant for the new one."""
    a, b = pair
    old = (await relay.stream_intents("s1", authorization=f"Bearer {b.token}")).body_iterator
    waiting = asyncio.create_task(next_line_or_end(old))  # like a dead connection: waits for an intent
    await asyncio.sleep(0.05)
    new = (await relay.stream_intents("s1", authorization=f"Bearer {b.token}")).body_iterator  # same token
    assert await asyncio.wait_for(waiting, timeout=2) is None  # the old stream ended, without taking anything

    assert (await send(client, a, "agent_b")).status_code == 200
    assert json.loads(await asyncio.wait_for(new.__anext__(), timeout=2))["sender_id"] == "agent_a"
    assert relay.SESSIONS["s1"]["agent_b"].queue.empty()
    await new.aclose()


async def test_stream_with_acknowledgements_keeps_intents_until_confirmed(client, pair):
    """An intent written to a connection that died is sent again on the next stream."""
    a, b = pair
    for nonce in ("01" * 16, "02" * 16):
        assert (await send(client, a, "agent_b", a.message("agent_b", nonce=nonce))).status_code == 200
    response = await relay.stream_intents("s1", authorization=f"Bearer {b.token}", ack=True)
    assert response.headers["x-tup-ack"] == "1"
    stream = response.body_iterator
    first = json.loads(await asyncio.wait_for(stream.__anext__(), timeout=2))
    second = json.loads(await asyncio.wait_for(stream.__anext__(), timeout=2))
    assert [first["message"]["nonce"], second["message"]["nonce"]] == ["01" * 16, "02" * 16]
    assert first["message"] == a.message("agent_b", nonce="01" * 16)  # the intent, unchanged
    assert 0 < first["id"] < second["id"]
    assert relay.SESSIONS["s1"]["agent_b"].queue.qsize() == 2  # sent, but not confirmed

    # The connection dies before bob confirms anything: the next stream sends both again
    again = (await relay.stream_intents("s1", authorization=f"Bearer {b.token}", ack=True)).body_iterator
    assert json.loads(await asyncio.wait_for(again.__anext__(), timeout=2)) == first
    assert json.loads(await asyncio.wait_for(again.__anext__(), timeout=2)) == second

    r = await client.post("/session/s1/ack", params={"up_to": first["id"]}, headers=b.auth())
    assert r.status_code == 200 and r.json() == {"pending_messages": 1}

    # A stream opened after the second intent confirms it, and starts with what comes next
    resumed = (await relay.stream_intents("s1", authorization=f"Bearer {b.token}", ack=True,
                                          after=second["id"])).body_iterator
    assert relay.SESSIONS["s1"]["agent_b"].queue.empty()
    assert (await send(client, a, "agent_b", a.message("agent_b", nonce="03" * 16))).status_code == 200
    third = json.loads(await asyncio.wait_for(resumed.__anext__(), timeout=2))
    assert third["message"]["nonce"] == "03" * 16 and third["id"] > second["id"]
    for ended in (stream, again, resumed):
        await ended.aclose()


async def test_ack_confirms_only_the_callers_own_intents(client, pair):
    a, b = pair
    assert (await send(client, a, "agent_b")).status_code == 200
    assert (await send(client, b, "agent_a")).status_code == 200
    assert (await client.post("/session/s1/ack", params={"up_to": 10**9}, headers=H)).status_code == 401
    assert (await client.post("/session/s1/ack", params={"up_to": -1}, headers=b.auth())).status_code == 400
    r = await client.post("/session/s1/ack", params={"up_to": 10**9}, headers=b.auth())
    assert r.status_code == 200 and r.json() == {"pending_messages": 0}
    assert relay.SESSIONS["s1"]["agent_a"].queue.qsize() == 1  # agent_a's intent is still there


async def test_file_reaches_only_its_receiver_and_only_once(client, pair, blob_folder):
    a, b = pair
    c = Agent("agent_c")
    assert (await c.register(client, "s1")).status_code == 200
    data = os.urandom(300_000)
    digest = hashlib.sha256(data).hexdigest()

    r = await upload(client, a, "agent_b", data)
    assert r.status_code == 200
    blob_id = r.json()["blob_id"]
    assert r.json() == {"blob_id": blob_id, "sha256": digest, "size": len(data)}

    # A third role and the sender itself get the same answer as for a file that does not exist
    for other in (c, a):
        assert (await client.get(f"/session/s1/blobs/{blob_id}", headers=other.auth())).status_code == 404
    assert (await client.get("/session/s1/blobs/" + "0" * 32, headers=b.auth())).status_code == 404

    got = await client.get(f"/session/s1/blobs/{blob_id}", headers=b.auth())
    assert got.status_code == 200
    assert got.content == data
    assert got.headers["x-content-sha256"] == digest

    # Delivered completely: the relay deleted it
    assert (await client.get(f"/session/s1/blobs/{blob_id}", headers=b.auth())).status_code == 404
    assert relay.BLOBS == {}
    assert list(blob_folder.iterdir()) == []


async def test_file_endpoints_require_a_token(client, pair):
    a, b = pair
    assert (await upload(client, a, "agent_b", b"hello", headers=H)).status_code == 401
    assert (await upload(client, a, "agent_b", b"hello", headers=a.auth("not-a-token"))).status_code == 403
    assert (await client.get("/session/s1/blobs/" + "0" * 32, headers=H)).status_code == 401
    assert (await client.get("/session/s1/blobs/" + "0" * 32, headers=b.auth("nope"))).status_code == 403


async def test_file_must_match_the_declared_hash_and_size(client, pair, blob_folder):
    a, _ = pair
    data = b"x" * 1000
    assert (await upload(client, a, "agent_b", data, sha256="0" * 64)).status_code == 400
    assert (await upload(client, a, "agent_b", data, size=999)).status_code == 400
    assert (await upload(client, a, "agent_b", data, size=1001)).status_code == 400
    assert (await upload(client, a, "agent_b", data, size=-1)).status_code == 400
    assert (await upload(client, a, "agent_b", data, sha256="not-hex")).status_code == 400
    assert (await upload(client, a, "agent_c", data)).status_code == 404  # receiver not registered
    assert relay.BLOBS == {}
    assert not blob_folder.exists() or list(blob_folder.iterdir()) == []


async def test_file_limits_return_413(client, pair, monkeypatch):
    a, _ = pair
    monkeypatch.setattr(relay, "MAX_BLOB_BYTES", 100)
    assert (await upload(client, a, "agent_b", b"y" * 101)).status_code == 413

    monkeypatch.setattr(relay, "MAX_BLOB_BYTES", 1000)
    monkeypatch.setattr(relay, "MAX_SESSION_BLOB_BYTES", 150)
    assert (await upload(client, a, "agent_b", b"y" * 100)).status_code == 200
    assert (await upload(client, a, "agent_b", b"z" * 100)).status_code == 413  # session quota


async def test_unclaimed_file_expires(client, pair, monkeypatch, blob_folder):
    a, b = pair
    monkeypatch.setattr(relay, "BLOB_TTL", -1.0)
    blob_id = (await upload(client, a, "agent_b", b"late")).json()["blob_id"]
    assert (await client.get(f"/session/s1/blobs/{blob_id}", headers=b.auth())).status_code == 404
    assert relay.BLOBS == {}
    assert list(blob_folder.iterdir()) == []


async def test_clear_deletes_the_files_of_the_role(client, pair, blob_folder):
    a, b = pair
    assert (await upload(client, a, "agent_b", b"one")).status_code == 200
    assert (await upload(client, b, "agent_a", b"two")).status_code == 200
    assert (await client.post("/session/s1/clear", headers=b.auth())).status_code == 200
    assert relay.BLOBS == {}
    assert list(blob_folder.iterdir()) == []


# ---------------------------------------------------------------- running on a network

def test_server_options_come_from_the_environment(monkeypatch):
    for name in ("TUP_RELAY_HOST", "TUP_RELAY_PORT", "PORT", "TUP_RELAY_DEV"):
        monkeypatch.delenv(name, raising=False)
    options = relay.server_options()
    assert (options["host"], options["port"], options["reload"]) == ("127.0.0.1", 8765, False)
    assert options["timeout_graceful_shutdown"] == relay.SHUTDOWN_GRACE

    monkeypatch.setenv("PORT", "9000")  # what hosting platforms set
    assert relay.server_options()["port"] == 9000
    monkeypatch.setenv("TUP_RELAY_PORT", "9100")
    monkeypatch.setenv("TUP_RELAY_HOST", "0.0.0.0")
    options = relay.server_options()
    assert (options["host"], options["port"], options["reload"]) == ("0.0.0.0", 9100, False)

    monkeypatch.setenv("TUP_RELAY_DEV", "1")  # auto-reload only when asked for
    assert relay.server_options()["reload"] is True
    monkeypatch.setenv("TUP_RELAY_DEV", "0")
    assert relay.server_options()["reload"] is False

    for bad in ("http", "0", "70000", "-1"):
        monkeypatch.setenv("TUP_RELAY_PORT", bad)
        with pytest.raises(ValueError):
            relay.server_options()


async def test_public_host_name_must_be_allowed(client, monkeypatch):
    # Behind a reverse proxy the Host header carries the public name: refused until allowed
    assert (await client.get("/health", headers={"Host": "relay.example.com"})).status_code == 403
    monkeypatch.setenv("TUP_RELAY_ALLOWED_HOSTS", " Relay.Example.com , other.example")
    monkeypatch.setattr(relay, "ALLOWED_HOSTS", relay.default_allowed_hosts())
    for host in ("relay.example.com", "RELAY.example.com:443", "other.example", "[::1]:8765"):
        assert (await client.get("/health", headers={"Host": host})).status_code == 200, host
    proxied = {"Host": "relay.example.com", "Origin": "https://relay.example.com"}
    assert (await client.get("/health", headers=proxied)).status_code == 200
    assert (await client.get("/health", headers={"Host": "evil.example"})).status_code == 403
    assert (await client.get("/health", headers={**proxied, "Origin": "https://evil.example"})).status_code == 403


async def test_rate_limit_per_token_returns_429(client, pair, monkeypatch):
    a, b = pair
    now = [1000.0]
    monkeypatch.setattr(relay, "_clock", lambda: now[0])
    monkeypatch.setattr(relay, "RATE_LIMIT", 60)  # one request per second...
    monkeypatch.setattr(relay, "RATE_BURST", 3)   # ...in bursts of up to three

    async def status_of(agent):
        return await client.get("/session/s1/status", headers=agent.auth())

    for _ in range(3):
        assert (await status_of(a)).status_code == 200
    limited = await status_of(a)
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "1"
    assert (await send(client, a, "agent_b")).status_code == 429  # every endpoint counts
    assert (await status_of(b)).status_code == 200                # each token has its own budget

    now[0] += 1.0
    assert (await status_of(a)).status_code == 200
    assert (await status_of(a)).status_code == 429

    # A new token for the same role does not refill the budget; registering is not counted
    assert (await a.register(client, "s1")).status_code == 200
    assert (await status_of(a)).status_code == 429

    monkeypatch.setattr(relay, "RATE_LIMIT", 0)  # 0 turns the limit off
    for _ in range(10):
        assert (await status_of(a)).status_code == 200


async def test_idle_stream_sends_empty_lines(client, pair, monkeypatch):
    a, b = pair
    monkeypatch.setattr(relay, "KEEPALIVE", 0.05)
    response = await relay.stream_intents("s1", authorization=f"Bearer {b.token}")
    stream = response.body_iterator
    assert await asyncio.wait_for(stream.__anext__(), timeout=2) == "\n"  # nothing to deliver yet

    assert (await send(client, a, "agent_b")).status_code == 200
    assert json.loads(await asyncio.wait_for(stream.__anext__(), timeout=2))["sender_id"] == "agent_a"

    await client.post("/session/s1/clear", headers=b.auth())
    with pytest.raises(StopAsyncIteration):
        await asyncio.wait_for(stream.__anext__(), timeout=2)


# ---------------------------------------------------------------- state on disk

async def test_restart_keeps_pending_intents_key_binding_token_and_files(client, pair):
    a, b = pair
    first, second = a.message("agent_b", nonce="01" * 16), a.message("agent_b", nonce="02" * 16)
    assert (await send(client, a, "agent_b", first)).status_code == 200
    assert (await send(client, a, "agent_b", second)).status_code == 200
    data = os.urandom(50_000)
    blob_id = (await upload(client, a, "agent_b", data)).json()["blob_id"]

    relay.close_store()  # a restart: everything the relay had in memory is gone
    assert relay.SESSIONS == {} and relay.TOKENS == {} and relay.BLOBS == {}

    status_b = await client.get("/session/s1/status", headers=b.auth())  # the token from before
    assert status_b.status_code == 200
    assert status_b.json()["roles"] == ["agent_a", "agent_b"]
    assert status_b.json()["pending_messages"] == 2
    assert (await Agent("agent_b").register(client, "s1")).status_code == 409  # still bound to b's key

    response = await relay.stream_intents("s1", authorization=f"Bearer {b.token}")
    stream = response.body_iterator
    for expected in (first, second):  # in the order they were sent, unchanged
        assert json.loads(await asyncio.wait_for(stream.__anext__(), timeout=2)) == expected
    await stream.aclose()
    got = await client.get(f"/session/s1/blobs/{blob_id}", headers=b.auth())
    assert got.status_code == 200 and got.content == data
    assert (await send(client, a, "agent_b")).status_code == 200  # a's token still works


async def test_clear_after_a_restart_removes_the_role_from_disk(client, pair):
    a, b = pair
    assert (await send(client, a, "agent_b")).status_code == 200
    relay.close_store()
    assert (await client.post("/session/s1/clear", headers=b.auth())).status_code == 200
    relay.close_store()
    newcomer = Agent("agent_b")  # the name is free again, for any key, and starts empty
    assert (await newcomer.register(client, "s1")).status_code == 200
    assert (await client.get("/session/s1/status", headers=newcomer.auth())).json()["pending_messages"] == 0


async def test_restart_deletes_unfinished_and_expired_files(client, pair, blob_folder, monkeypatch):
    a, b = pair
    kept = (await upload(client, a, "agent_b", b"kept")).json()["blob_id"]
    monkeypatch.setattr(relay, "BLOB_TTL", -1.0)
    assert (await upload(client, a, "agent_b", b"late")).status_code == 200
    (blob_folder / ("ab" * 16)).write_bytes(b"half an upload")  # cut short by a crash
    (blob_folder / "notes.txt").write_text("not a relay file")

    relay.close_store()
    assert (await client.get("/session/s1/status", headers=b.auth())).status_code == 200  # loads again
    assert set(relay.BLOBS) == {kept}
    assert sorted(p.name for p in blob_folder.iterdir()) == sorted([kept, "notes.txt"])


async def test_a_data_folder_serves_one_relay_only(client, pair):
    path = relay.data_dir() / "relay.db"
    with pytest.raises(RuntimeError, match="Another relay is using"):
        relay.open_database(path, timeout=0)
    relay.close_store()  # once the first one stops, the folder can be opened
    relay.open_database(path, timeout=0).close()


def test_database_of_a_newer_relay_is_refused(tmp_path):
    path = tmp_path / "relay.db"
    relay.open_database(path).close()
    db = sqlite3.connect(path)
    db.execute(f"PRAGMA user_version = {relay.SCHEMA_VERSION + 1}")
    db.close()
    with pytest.raises(RuntimeError, match="newer relay"):
        relay.open_database(path)
