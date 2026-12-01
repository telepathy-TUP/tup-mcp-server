"""
Measures what the security layer costs and how fast intents go through a real relay.

    python scripts/bench_round_trip.py [--messages 300] [--dims 64]

1. In process, per intent: Ed25519 signature, verification (pinned key + anti-replay,
   which appends the nonce to disk) and one signed audit-log record.
2. Real relay (uvicorn subprocess on a free local port): alice POSTs N signed intents
   one after another; bob reads the NDJSON stream, verifies and audits each one.
   Reports the send -> verified latency and the throughput.

Everything is written to a temporary folder that is deleted at the end.
"""

import argparse
import asyncio
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

TMP = tempfile.mkdtemp(prefix="tup-bench-")
os.environ["TUP_MCP_HOME"] = os.path.join(TMP, "mcp")

import json  # noqa: E402
import shutil  # noqa: E402
import logging  # noqa: E402

import httpx  # noqa: E402

import tup_security  # noqa: E402
from intent_encoder import get_encoder  # noqa: E402

logging.disable(logging.WARNING)  # telepathy logs every rejection; not useful here

SPEC = {"operation": "REVIEW", "direction": "FORWARD", "cardinality": 64, "output_dimensions": 64}


def pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(p / 100 * (len(values) - 1))))]


def in_process(n: int, dims: int) -> None:
    alice = tup_security.get_agent("alice")
    bob = tup_security.get_agent("bob")
    bob.trust("alice", alice.public_key)
    vector = get_encoder().encode("benchmark intent", dimensions=dims)
    spec = dict(SPEC, cardinality=dims, output_dimensions=dims)

    t = time.perf_counter()
    messages = [alice.sign_intent("bench", "bob", spec, vector) for _ in range(n)]
    sign = (time.perf_counter() - t) / n

    t = time.perf_counter()
    for m in messages:
        payload, reason = bob.open_intent("bench", "alice", m)
        assert payload is not None, reason
    verify = (time.perf_counter() - t) / n

    t = time.perf_counter()
    for m in messages:
        bob.record("received", session_id="bench", sender="alice", message=m)
    audit = (time.perf_counter() - t) / n

    size = len(json.dumps(messages[0]))
    print(f"[in process] {n} intents of {dims} values, {size} bytes each as JSON")
    print(f"  sign {sign * 1e6:8.0f} us | verify + anti-replay {verify * 1e6:8.0f} us | "
          f"audit record {audit * 1e6:8.0f} us | total {(sign + verify + audit) * 1e6:8.0f} us/intent")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def through_relay(n: int, dims: int) -> None:
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "relay:app", "--host", "127.0.0.1",
                             "--port", str(port), "--log-level", "warning"],
                            cwd=REPO, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        async with httpx.AsyncClient(base_url=url, timeout=None) as http:
            for _ in range(150):
                try:
                    if (await http.get("/health")).status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.2)

            alice = tup_security.get_agent("alice2")
            bob = tup_security.get_agent("bob2")
            bob.trust("alice2", alice.public_key)
            tokens = {}
            for agent, role in ((alice, "alice2"), (bob, "bob2")):
                challenge = (await http.get("/session/bench/challenge")).json()["challenge"]
                r = await http.post("/session/bench/register",
                                    json=agent.sign_registration("bench", role, challenge))
                tokens[role] = r.json()["session_token"]

            vector = get_encoder().encode("benchmark intent", dimensions=dims)
            spec = dict(SPEC, cardinality=dims, output_dimensions=dims)
            sent_at, latencies = {}, []
            done = asyncio.Event()

            async def bob_reads():
                headers = {"Authorization": f"Bearer {tokens['bob2']}"}
                async with http.stream("GET", "/session/bench/stream", headers=headers) as response:
                    async for line in response.aiter_lines():
                        if not line.strip():
                            continue
                        data = json.loads(line)
                        payload, reason = bob.open_intent("bench", "alice2", data)
                        assert payload is not None, reason
                        bob.record("received", session_id="bench", sender="alice2", message=data)
                        latencies.append(time.perf_counter() - sent_at[data["nonce"]])
                        if len(latencies) == n:
                            done.set()
                            return

            reader = asyncio.create_task(bob_reads())
            await asyncio.sleep(0.3)
            headers = {"Authorization": f"Bearer {tokens['alice2']}"}
            start = time.perf_counter()
            for _ in range(n):
                message = alice.sign_intent("bench", "bob2", spec, vector)
                sent_at[message["nonce"]] = time.perf_counter()
                r = await http.post("/session/bench/send", params={"receiver_role": "bob2"},
                                    json=message, headers=headers)
                assert r.status_code == 200, r.text
                alice.record("sent", session_id="bench", recipient="bob2", message=message)
            await asyncio.wait_for(done.wait(), timeout=120)
            elapsed = time.perf_counter() - start
            reader.cancel()

        ms = [x * 1000 for x in latencies]
        print(f"[real relay] {n} intents one after another over local HTTP")
        print(f"  throughput {n / elapsed:7.0f} intents/s | send -> verified latency: "
              f"median {statistics.median(ms):.2f} ms, p95 {pct(ms, 95):.2f} ms, max {max(ms):.2f} ms")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--messages", type=int, default=300)
    parser.add_argument("--dims", type=int, default=64)
    args = parser.parse_args()
    print(f"Python {sys.version.split()[0]} on {sys.platform}")
    try:
        in_process(args.messages, args.dims)
        asyncio.run(through_relay(args.messages, args.dims))
    finally:
        tup_security.reset_agents()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
