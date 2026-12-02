"""
The MCP server's stream listener on an unreliable network:
- it reconnects when the relay's stream goes silent, which is how a connection that died
  without notice looks (the relay sends an empty line every 15 s on an idle stream);
- it confirms every message it processed, and resumes after the last one, so the relay
  keeps what it sent until it is confirmed;
- with the real relay, a message sent while the connection was dead is not lost.
"""

import asyncio
import json
import socket
import time
import urllib.parse

import httpx
import uvicorn

from tup_mcp_server import mcp_server
from tup_mcp_server import relay
from tup_mcp_server import tup_security
from tup_mcp_server.intent_encoder import get_encoder


async def wait_until(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await asyncio.sleep(0.02)


class FakeRelay:
    """
    Answers stream requests with the lines of `streams` (one list per connection, then
    nothing more), and acknowledgements with 200. Records both.
    """

    def __init__(self, streams, ack_header=True):
        self.streams = streams
        self.ack_header = ack_header
        self.stream_requests = []  # query of every stream request
        self.acks = []             # up_to of every acknowledgement

    async def start(self):
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"

    async def close(self):
        self.server.close()

    async def _serve(self, reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                method, target = head.split(b" ")[:2]
                path, _, query = target.decode().partition("?")
                params = dict(urllib.parse.parse_qsl(query))
                if method == b"POST" and path.endswith("/ack"):
                    self.acks.append(int(params["up_to"]))
                    writer.write(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                                 b"content-length: 2\r\n\r\n{}")
                    await writer.drain()
                    continue
                self.stream_requests.append(params)
                lines = self.streams[len(self.stream_requests) - 1] \
                    if len(self.stream_requests) <= len(self.streams) else []
                writer.write(b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\n"
                             + (b"x-tup-ack: 1\r\n" if self.ack_header else b"")
                             + b"transfer-encoding: chunked\r\n\r\n")
                for line in lines:
                    data = (json.dumps(line) + "\n").encode()
                    writer.write(b"%x\r\n%s\r\n" % (len(data), data))
                await writer.drain()
                await reader.read()  # then silence, until the listener hangs up
                return
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()


async def run_listener(url):
    return asyncio.create_task(mcp_server.listen_to_relay_stream(url, "s1", "bob", "token"))


async def stop(task):
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_listener_reconnects_when_the_stream_goes_silent(monkeypatch):
    monkeypatch.setattr(mcp_server, "STREAM_IDLE_TIMEOUT", 0.3)
    fake = FakeRelay([], ack_header=False)
    await fake.start()
    listener = await run_listener(fake.url)
    try:
        start = time.monotonic()
        await wait_until(lambda: len(fake.stream_requests) >= 3)
        # It hung up after 0.3 s of silence and connected again at once, twice
        assert time.monotonic() - start < 5
    finally:
        await stop(listener)
        await fake.close()


async def test_listener_confirms_messages_and_resumes_after_them(monkeypatch):
    monkeypatch.setattr(mcp_server, "STREAM_IDLE_TIMEOUT", 0.3)
    monkeypatch.setattr(mcp_server, "ACK_INTERVAL", 0.05)
    handled = []

    async def handle(session_id, line):
        handled.append(json.loads(line))

    monkeypatch.setattr(mcp_server, "_handle_incoming_line", handle)
    one, two = {"id": 7, "message": {"n": 1}}, {"id": 8, "message": {"n": 2}}
    # The second stream sends 7 again, as a relay does if the confirmation did not arrive
    fake = FakeRelay([[one], [one, two]])
    await fake.start()
    listener = await run_listener(fake.url)
    try:
        await wait_until(lambda: len(fake.stream_requests) >= 3 and 8 in fake.acks)
    finally:
        await stop(listener)
        await fake.close()
    assert handled == [{"n": 1}, {"n": 2}]  # 7 was processed once
    assert fake.stream_requests[:3] == [{"ack": "1"}, {"ack": "1", "after": "7"}, {"ack": "1", "after": "8"}]
    assert fake.acks[0] == 7


async def test_listener_with_an_old_relay_reads_plain_lines(monkeypatch):
    """A relay of 0.4.0 ignores ack=1, answers without X-TUP-Ack and sends bare intents."""
    monkeypatch.setattr(mcp_server, "STREAM_IDLE_TIMEOUT", 0.3)
    handled = []

    async def handle(session_id, line):
        handled.append(json.loads(line))

    monkeypatch.setattr(mcp_server, "_handle_incoming_line", handle)
    fake = FakeRelay([[{"id": 3, "message": "not unwrapped"}, {"n": 1}]], ack_header=False)
    await fake.start()
    listener = await run_listener(fake.url)
    try:
        await wait_until(lambda: len(fake.stream_requests) >= 2)
    finally:
        await stop(listener)
        await fake.close()
    assert handled == [{"id": 3, "message": "not unwrapped"}, {"n": 1}]
    assert fake.acks == [] and fake.stream_requests[1] == {"ack": "1"}  # nothing to confirm


class FreezingProxy:
    """
    TCP proxy to the relay. freeze() turns the open connections into dead ones: what either
    side sends disappears and neither side is told, as when a network drops without notice.
    Connections opened later work.
    """

    def __init__(self, target_port):
        self.target_port = target_port
        self.links = []

    async def start(self):
        self.server = await asyncio.start_server(self._link, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"

    def freeze(self):
        for link in self.links:
            link["frozen"] = True

    async def close(self):
        self.server.close()
        for link in self.links:
            for writer in link["writers"]:
                writer.close()

    async def _link(self, client_reader, client_writer):
        relay_reader, relay_writer = await asyncio.open_connection("127.0.0.1", self.target_port)
        link = {"frozen": False, "writers": (client_writer, relay_writer)}
        self.links.append(link)

        async def pipe(reader, writer):
            try:
                while data := await reader.read(65536):
                    if not link["frozen"]:
                        writer.write(data)
                        await writer.drain()
            except ConnectionError:
                pass
            if not link["frozen"]:
                writer.close()  # pass a hang-up on, unless the connection is dead

        await asyncio.gather(pipe(client_reader, relay_writer), pipe(relay_reader, client_writer))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def test_no_message_is_lost_when_the_connection_dies_without_notice(monkeypatch):
    monkeypatch.setattr(mcp_server, "STREAM_IDLE_TIMEOUT", 0.5)
    monkeypatch.setattr(mcp_server, "ACK_INTERVAL", 0.05)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(relay.app, host="127.0.0.1", port=port, log_level="warning",
                                           timeout_graceful_shutdown=1))
    serving = asyncio.create_task(server.serve())
    proxy = FreezingProxy(port)
    listener = None
    try:
        await wait_until(lambda: server.started)
        await proxy.start()
        alice, bob = tup_security.get_agent("alice"), tup_security.get_agent("bob")
        bob.trust("alice", alice.public_key)
        connected = await mcp_server.tup_connect("s1", "bob", "alice", relay_url=proxy.url)
        assert connected.startswith("Connected"), connected
        listener = mcp_server.STREAM_TASKS["s1"]

        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as http:
            challenge = (await http.get("/session/s1/challenge")).json()["challenge"]
            r = await http.post("/session/s1/register", json=alice.sign_registration("s1", "alice", challenge))
            auth = {"Authorization": f"Bearer {r.json()['session_token']}"}
            spec = {"operation": "MESSAGE", "direction": "FORWARD", "cardinality": 64, "output_dimensions": 64}

            async def alice_sends(text):
                message = alice.sign_intent("s1", "bob", spec, get_encoder().encode(text), text=text)
                r = await http.post("/session/s1/send", params={"receiver_role": "bob"}, json=message,
                                    headers=auth)
                assert r.status_code == 200, r.text

            def bob_received():
                return bool(mcp_server.PENDING_MESSAGES.get("s1"))

            def bob_confirmed_everything():
                return relay.SESSIONS["s1"]["bob"].queue.empty()

            await alice_sends("before")
            await wait_until(bob_received)
            assert [m["text"] for m in await mcp_server.tup_get_messages("s1")] == ["before"]
            await wait_until(bob_confirmed_everything)

            proxy.freeze()  # bob's connection dies; neither bob nor the relay is told
            await alice_sends("while the connection was dead")
            await wait_until(bob_received)  # after bob reconnected
            received = await mcp_server.tup_get_messages("s1")
            assert [m["text"] for m in received] == ["while the connection was dead"]
            await wait_until(bob_confirmed_everything)
            assert mcp_server.REJECTED_COUNTS["s1"] == 0
    finally:
        if listener is not None:
            await stop(listener)
        await proxy.close()
        server.should_exit = True
        await serving
