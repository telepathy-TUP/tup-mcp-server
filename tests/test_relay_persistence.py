"""
The relay's state survives a crash of its process. The relay is started as an operator
would start it (`python relay.py`, configured by the environment), killed without
warning, and started again on the same data folder: the pending messages arrive in
order and unchanged, the file waiting downloads intact, the tokens from before still
work and the roles are still bound to their keys. A second relay cannot use a data
folder that is in use.
"""

import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tup_mcp_server import tup_wire

REPO = Path(__file__).resolve().parent.parent
SESSION = "restart-session"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RelayProcess:
    """`python relay.py` on a data folder, with its output in a log file."""

    def __init__(self, data_dir: Path, log_path: Path):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_path = log_path
        self.log = open(log_path, "wb")
        env = {**os.environ, "TUP_RELAY_DATA_DIR": str(data_dir),
               "TUP_RELAY_HOST": "127.0.0.1", "TUP_RELAY_PORT": str(self.port)}
        self.proc = subprocess.Popen([sys.executable, str(REPO / "relay.py")], cwd=REPO, env=env,
                                     stdout=self.log, stderr=subprocess.STDOUT)

    def wait_ready(self) -> "RelayProcess":
        deadline = time.time() + 30
        while time.time() < deadline and self.proc.poll() is None:
            try:
                if httpx.get(f"{self.url}/health", timeout=1).status_code == 200:
                    return self
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        self.kill()
        pytest.fail(f"the relay did not start:\n{self.log_text()}")

    def kill(self) -> None:
        """Ends the process at once, with no clean shutdown: what a crash leaves behind."""
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)
        self.log.close()

    def log_text(self) -> str:
        self.log.flush()
        return self.log_path.read_text(encoding="utf-8", errors="replace")


@pytest.fixture
def start_relay(tmp_path):
    started = []

    def start(data_dir: Path, wait: bool = True) -> RelayProcess:
        relay = RelayProcess(data_dir, tmp_path / f"relay-{len(started) + 1}.log")
        started.append(relay)
        return relay.wait_ready() if wait else relay

    yield start
    for relay in started:
        relay.kill()


class Agent:
    """A relay client with its own Ed25519 key."""

    def __init__(self, role: str):
        self.role = role
        self.key = Ed25519PrivateKey.generate()
        self.public_key = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.token = None

    def register(self, url: str) -> httpx.Response:
        challenge = httpx.get(f"{url}/session/{SESSION}/challenge").json()["challenge"]
        signed = tup_wire.registration_message(SESSION, self.role, challenge)
        r = httpx.post(f"{url}/session/{SESSION}/register",
                       json={"role": self.role, "public_key": self.public_key,
                             "challenge": challenge, "signature": self.key.sign(signed).hex()})
        if r.status_code == 200:
            self.token = r.json()["session_token"]
        return r

    def auth(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    def message(self, recipient: str, number: int) -> dict:
        """Shape of a signed intent; the relay does not check the signature itself."""
        return {"payload": {"session_id": SESSION, "vector": [0.5], "text": f"mensaje {number}"},
                "timestamp": "2026-12-01T00:00:00Z", "signature": "00" * 64,
                "public_key": self.public_key, "version": "1.2", "sender_id": self.role,
                "recipient": recipient, "nonce": f"{number:032x}"}

    def send(self, url: str, recipient: str, number: int) -> httpx.Response:
        return httpx.post(f"{url}/session/{SESSION}/send", params={"receiver_role": recipient},
                          json=self.message(recipient, number), headers=self.auth())


def read_stream(url: str, agent: Agent, count: int) -> list[dict]:
    """The first `count` intents the relay streams to `agent` (empty keepalive lines skipped)."""
    received = []
    with httpx.Client(base_url=url, timeout=10) as client:
        with client.stream("GET", f"/session/{SESSION}/stream", headers=agent.auth()) as response:
            assert response.status_code == 200
            for line in response.iter_lines():
                if line.strip():
                    received.append(json.loads(line))
                if len(received) == count:
                    break
    return received


def test_pending_messages_files_and_tokens_survive_a_crash(tmp_path, start_relay):
    data_dir = tmp_path / "relay-data"
    first = start_relay(data_dir)
    alice, bob = Agent("alice"), Agent("bob")
    assert alice.register(first.url).status_code == 200
    assert bob.register(first.url).status_code == 200
    for number in (1, 2):
        r = alice.send(first.url, "bob", number)
        assert r.status_code == 200, r.text
    report = os.urandom(200_000)
    r = httpx.post(f"{first.url}/session/{SESSION}/blobs",
                   params={"receiver_role": "bob", "sha256": hashlib.sha256(report).hexdigest(),
                           "size": len(report)},
                   content=report, headers=alice.auth())
    assert r.status_code == 200, r.text
    blob_id = r.json()["blob_id"]

    first.kill()
    second = start_relay(data_dir)  # the same folder, a new process

    status = httpx.get(f"{second.url}/session/{SESSION}/status", headers=bob.auth())  # old token
    assert status.status_code == 200, status.text
    assert status.json()["pending_messages"] == 2
    assert read_stream(second.url, bob, 2) == [alice.message("bob", 1), alice.message("bob", 2)]

    got = httpx.get(f"{second.url}/session/{SESSION}/blobs/{blob_id}", headers=bob.auth())
    assert got.status_code == 200
    assert hashlib.sha256(got.content).hexdigest() == hashlib.sha256(report).hexdigest()

    assert Agent("bob").register(second.url).status_code == 409  # another key cannot take the role
    assert alice.send(second.url, "bob", 3).status_code == 200    # alice's old token works too

    # A second relay on a folder in use refuses to start instead of serving its own copy
    third = start_relay(data_dir, wait=False)
    assert third.proc.wait(timeout=30) != 0
    assert "Another relay is using" in third.log_text()
