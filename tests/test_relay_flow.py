"""
Integration tests for TUP Stateless Streamable HTTP Relay.
Validates token auth, DNS rebinding protection, and real-time intent routing.
Uses httpx.ASGITransport for in-process ASGI testing (httpx >= 0.27).
"""

import asyncio
import json
import pytest
import httpx
from relay import app, SESSIONS, SESSION_TOKENS, SESSION_LOCK

transport = httpx.ASGITransport(app=app)


@pytest.fixture(autouse=True)
async def clear_relay_state():
    """Clear all relay state before each test."""
    async with SESSION_LOCK:
        SESSIONS.clear()
        SESSION_TOKENS.clear()
    yield
    async with SESSION_LOCK:
        SESSIONS.clear()
        SESSION_TOKENS.clear()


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
async def test_relay_register_role():
    """Tests that registering a role returns a valid session token."""
    headers = {"Host": "localhost"}
    session_id = "test-register"

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(f"/session/{session_id}/register?role=agent_a", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "session_token" in data
        assert data["role"] == "agent_a"
        assert data["session_id"] == session_id
        assert len(data["session_token"]) == 32  # secrets.token_hex(16) = 32 chars


@pytest.mark.asyncio
async def test_relay_unauthorized_access():
    """Tests that unregistered/invalid tokens are rejected."""
    headers = {"Host": "localhost"}
    session_id = "test-unauth"

    intent_payload = {
        "action_spec": {"operation": "HACK", "direction": "FORWARD", "cardinality": 1, "output_dimensions": 1},
        "vector": [666.0],
        "intent_hash": "fake",
        "signature": "fake"
    }

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Attempt to send without any token — should fail (422 missing required param)
        res = await client.post(
            f"/session/{session_id}/send?sender_role=agent_c&receiver_role=agent_a",
            json=intent_payload, headers=headers
        )
        assert res.status_code == 422  # Missing required session_token param

        # Attempt with wrong token — should get 403
        res = await client.post(
            f"/session/{session_id}/send?sender_role=agent_c&receiver_role=agent_a&session_token=wrong",
            json=intent_payload, headers=headers
        )
        assert res.status_code == 403

        # Register agent_a properly
        reg = await client.post(f"/session/{session_id}/register?role=agent_a", headers=headers)
        token_a = reg.json()["session_token"]

        # agent_a sends to unregistered agent_b — should get 404
        res = await client.post(
            f"/session/{session_id}/send?sender_role=agent_a&receiver_role=agent_b&session_token={token_a}",
            json=intent_payload, headers=headers
        )
        assert res.status_code == 404

        # Register agent_b
        await client.post(f"/session/{session_id}/register?role=agent_b", headers=headers)

        # Now agent_a with valid token sends to registered agent_b — should succeed
        res = await client.post(
            f"/session/{session_id}/send?sender_role=agent_a&receiver_role=agent_b&session_token={token_a}",
            json=intent_payload, headers=headers
        )
        assert res.status_code == 200
        assert res.json()["status"] == "enqueued"


@pytest.mark.asyncio
async def test_relay_intent_enqueue_and_status():
    """Tests the full register → send → enqueue → status flow with token auth."""
    session_id = "test-session-enqueue-auth"
    headers = {"Host": "localhost"}

    intent_payload = {
        "action_spec": {"operation": "ALIGN", "direction": "FORWARD", "cardinality": 5, "output_dimensions": 128},
        "vector": [0.5, 0.5, 0.5],
        "intent_hash": "a1b2c3d4e5f6",
        "signature": "sig_test_123"
    }

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Register both roles
        reg_a = await client.post(f"/session/{session_id}/register?role=agent_a", headers=headers)
        token_a = reg_a.json()["session_token"]
        await client.post(f"/session/{session_id}/register?role=agent_b", headers=headers)

        # Send intent from agent_a to agent_b
        send_res = await client.post(
            f"/session/{session_id}/send?sender_role=agent_a&receiver_role=agent_b&session_token={token_a}",
            json=intent_payload, headers=headers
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
    """Tests the internal queue after registration and sending."""
    session_id = "test-queue-auth"
    headers = {"Host": "localhost"}

    intent_data = {
        "action_spec": {"operation": "ROTATE", "direction": "BACKWARD", "cardinality": 3, "output_dimensions": 64},
        "vector": [1.0, -1.0, 0.0],
        "intent_hash": "queue_hash_01",
        "signature": "sig_queue_01"
    }

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Register both roles
        reg_a = await client.post(f"/session/{session_id}/register?role=agent_a", headers=headers)
        token_a = reg_a.json()["session_token"]
        await client.post(f"/session/{session_id}/register?role=agent_b", headers=headers)

        # Send via HTTP
        await client.post(
            f"/session/{session_id}/send?sender_role=agent_a&receiver_role=agent_b&session_token={token_a}",
            json=intent_data, headers=headers
        )

    # Verify queue has 1 item directly
    from relay import get_session_queue
    queue = get_session_queue(session_id, "agent_b")
    assert queue.qsize() == 1

    received = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert received["intent_hash"] == "queue_hash_01"
    assert received["vector"] == [1.0, -1.0, 0.0]
    queue.task_done()
    assert queue.qsize() == 0


@pytest.mark.asyncio
async def test_relay_session_clear():
    """Tests that clearing a session removes state and tokens."""
    session_id = "test-session-clear-auth"
    headers = {"Host": "localhost"}

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Register a role to create session state
        reg = await client.post(f"/session/{session_id}/register?role=agent_a", headers=headers)
        token_a = reg.json()["session_token"]

        # Verify session exists
        status = await client.get(f"/session/{session_id}/status", headers=headers)
        assert status.json()["active"] is True

        # Clear it
        clear_res = await client.post(f"/session/{session_id}/clear", headers=headers)
        assert clear_res.status_code == 200

        # Verify it's gone
        status2 = await client.get(f"/session/{session_id}/status", headers=headers)
        assert status2.json()["active"] is False

        # Verify tokens are cleared
        assert session_id not in SESSION_TOKENS
