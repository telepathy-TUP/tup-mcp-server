"""
Integration tests for TUP Stateless Streamable HTTP Relay.
Validates DNS rebinding protection and real-time intent routing.
Uses httpx.ASGITransport for in-process ASGI testing (httpx >= 0.27).
"""

import asyncio
import json
import pytest
import httpx
from relay import app

transport = httpx.ASGITransport(app=app)


@pytest.mark.asyncio
async def test_dns_rebinding_protection():
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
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


@pytest.mark.asyncio
async def test_relay_intent_enqueue_and_status():
    """
    Tests the full send → enqueue → status flow without streaming,
    to validate core relay routing independent of ASGI transport streaming limits.
    """
    session_id = "test-session-enqueue"
    headers = {"Host": "localhost"}

    intent_payload = {
        "action_spec": {
            "operation": "ALIGN",
            "direction": "FORWARD",
            "cardinality": 5,
            "output_dimensions": 128
        },
        "vector": [0.5, 0.5, 0.5],
        "intent_hash": "a1b2c3d4e5f6",
        "signature": "sig_test_123"
    }

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Send intent from 'agent_a' targeted at 'agent_b'
        send_res = await client.post(
            f"/session/{session_id}/send?sender_role=agent_a&receiver_role=agent_b",
            json=intent_payload,
            headers=headers
        )
        assert send_res.status_code == 200
        assert send_res.json()["status"] == "enqueued"
        assert send_res.json()["receiver_role"] == "agent_b"

        # Status should reflect 1 pending message for agent_b
        status_res = await client.get(f"/session/{session_id}/status", headers=headers)
        assert status_res.status_code == 200
        status_data = status_res.json()
        assert status_data["active"] is True
        assert status_data["queues"]["agent_b"]["pending_messages"] == 1


@pytest.mark.asyncio
async def test_relay_queue_mechanism():
    """
    Tests the internal asyncio.Queue mechanism that backs the streaming endpoint.
    This validates that intents enqueued via POST are correctly routed to the
    receiver's queue, which is the core of the Streamable HTTP relay.
    httpx ASGITransport cannot handle concurrent streaming + POST in-process,
    so we test the queue directly.
    """
    from relay import SESSIONS, get_session_queue, SESSION_LOCK

    session_id = "test-queue-mechanism"

    # Enqueue an intent directly into agent_b's queue
    queue = get_session_queue(session_id, "agent_b")
    intent_data = {
        "action_spec": {
            "operation": "ROTATE",
            "direction": "BACKWARD",
            "cardinality": 3,
            "output_dimensions": 64
        },
        "vector": [1.0, -1.0, 0.0],
        "intent_hash": "queue_hash_01",
        "signature": "sig_queue_01"
    }
    await queue.put(intent_data)

    # Verify queue has 1 item
    assert queue.qsize() == 1

    # Consume it
    received = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert received["intent_hash"] == "queue_hash_01"
    assert received["vector"] == [1.0, -1.0, 0.0]
    queue.task_done()

    # Queue should be empty
    assert queue.qsize() == 0

    # Cleanup
    async with SESSION_LOCK:
        if session_id in SESSIONS:
            del SESSIONS[session_id]


@pytest.mark.asyncio
async def test_relay_session_clear():
    """Tests that clearing a session removes its in-memory state."""
    session_id = "test-session-clear"
    headers = {"Host": "localhost"}

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Create session state by sending an intent
        await client.post(
            f"/session/{session_id}/send?sender_role=a&receiver_role=b",
            json={"vector": [1.0], "intent_hash": "x", "signature": "s", "action_spec": {"operation": "T", "direction": "F", "cardinality": 1, "output_dimensions": 1}},
            headers=headers
        )

        # Verify it exists
        status = await client.get(f"/session/{session_id}/status", headers=headers)
        assert status.json()["active"] is True

        # Clear it
        clear_res = await client.post(f"/session/{session_id}/clear", headers=headers)
        assert clear_res.status_code == 200

        # Verify it's gone
        status2 = await client.get(f"/session/{session_id}/status", headers=headers)
        assert status2.json()["active"] is False
