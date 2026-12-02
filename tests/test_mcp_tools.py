"""
Unit tests for MCP Server tools.
Verifies tool execution, parameter handling, TUP validation, encode/decode,
and that what goes to the relay is an Ed25519-signed intent with the token in a header.
"""

from unittest.mock import AsyncMock, patch, MagicMock
import pytest
from tup_mcp_server import mcp_server
from tup_mcp_server import tup_messages
from tup_mcp_server import tup_security


def _connected(session_id, role="agent_a", partner="agent_b", token="fake-token"):
    mcp_server.SESSION_CONFIGS[session_id] = {
        "relay_url": "http://localhost:8000",
        "role": role,
        "partner_role": partner,
        "session_token": token
    }


def _queue(session_id, intent, sender="agent_b"):
    """Queues a received message, as the listener does after verifying it."""
    number = len(mcp_server.PENDING_MESSAGES[session_id]) + 1
    mcp_server.PENDING_MESSAGES[session_id].append(tup_messages.ReceivedMessage(
        number=number, sender=sender, operation=intent.action_spec.operation, text=None,
        files=[], intent=intent))


def _chain_length(session_id):
    return len(mcp_server.CHANNELS[session_id].hash_chain)


def _mock_relay(mock_client_class, status_code=200):
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = status_code
    mock_client.post.return_value = mock_response
    mock_client_class.return_value.__aenter__.return_value = mock_client
    return mock_client


@pytest.mark.asyncio
async def test_tup_session_status_and_transitions():
    session_id = "test-mcp-session"

    # Initially unconnected and in COGNITIVE_ACTIVE state
    status = await mcp_server.tup_get_session_status(session_id)
    assert status["session_id"] == session_id
    assert status["connected"] is False
    assert status["channel_state"] == "COGNITIVE_ACTIVE"
    assert status["pending_messages"] == 0
    assert status["rejected_messages"] == 0
    assert status["audit_records"] == 0
    assert status["partner_key_pinned"] is False
    assert mcp_server.tup_core.__name__ == "tup_mcp_server.tup_core_fallback"  # the pure-Python engine
    assert _chain_length(session_id) == 0

    # Transition to CODEC_ACTIVE
    res = await mcp_server.tup_transition_state(session_id, "0x02")
    assert "State transitioned" in res

    status = await mcp_server.tup_get_session_status(session_id)
    assert status["channel_state"] == "CODEC_ACTIVE"

    # Forbidden transitions should return error
    res_err = await mcp_server.tup_transition_state(session_id, "0x03")  # BOTH_ACTIVE
    assert "Error transitioning state" in res_err


@pytest.mark.asyncio
async def test_transitions_of_connected_session_are_audited():
    session_id = "test-transition-audit"
    _connected(session_id)
    await mcp_server.tup_transition_state(session_id, "0x02")
    await mcp_server.tup_transition_state(session_id, "0x03")  # forbidden: recorded with the error

    agent = tup_security.get_agent("agent_a")
    ok, count, _ = agent.verify_audit()
    assert ok and count == 2
    status = await mcp_server.tup_get_session_status(session_id)
    assert status["audit_records"] == 2


@pytest.mark.asyncio
async def test_tup_send_intent_matrix_rejection():
    session_id = "test-matrix-rejection"
    _connected(session_id)

    # Singular, irreversible matrix
    unstable_matrix = [[1.0, 2.0], [2.0, 4.0]]

    res = await mcp_server.tup_send_intent(
        session_id=session_id,
        vector=[0.1, 0.2],
        operation="ALIGN",
        direction="FORWARD",
        cardinality=2,
        output_dimensions=2,
        transformation_matrix=unstable_matrix
    )

    assert "Error" in res
    assert "numerically unstable or irreversible" in res


@pytest.mark.asyncio
async def test_tup_send_intent_rejects_non_finite_vector():
    session_id = "test-nan-vector"
    _connected(session_id)
    res = await mcp_server.tup_send_intent(session_id, [0.1, float("nan")], "ALIGN", "FORWARD", 2, 2)
    assert res.startswith("Error") and "finite" in res


@pytest.mark.asyncio
@patch("tup_mcp_server.mcp_server.httpx.AsyncClient")
async def test_tup_send_intent_success(mock_client_class):
    session_id = "test-send-success"
    _connected(session_id)
    mock_client = _mock_relay(mock_client_class)

    # Stable matrix (Identity)
    stable_matrix = [[1.0, 0.0], [0.0, 1.0]]

    res = await mcp_server.tup_send_intent(
        session_id=session_id,
        vector=[1.0, -1.0],
        operation="PROT",
        direction="BACKWARD",
        cardinality=3,
        output_dimensions=2,
        transformation_matrix=stable_matrix
    )

    assert "successfully sent" in res

    # Assert it called the relay POST endpoint with the token in a header, not in the URL
    mock_client.post.assert_called_once()
    args, kwargs = mock_client.post.call_args
    assert args[0] == "http://localhost:8000/session/test-send-success/send"
    assert kwargs["headers"] == {"Authorization": "Bearer fake-token"}
    assert kwargs["params"] == {"receiver_role": "agent_b"}

    # What was posted is the signed intent: the vector is inside the signed payload
    posted = kwargs["json"]
    assert posted["sender_id"] == "agent_a"
    assert posted["recipient"] == "agent_b"
    assert posted["payload"]["session_id"] == session_id
    assert posted["payload"]["vector"] == [1.0, -1.0]
    assert len(posted["signature"]) == 128  # Ed25519, hex

    # Assert local hash chain updated
    status = await mcp_server.tup_get_session_status(session_id)
    assert _chain_length(session_id) == 1
    assert status["audit_records"] == 1


@pytest.mark.asyncio
@patch("tup_mcp_server.mcp_server.httpx.AsyncClient")
async def test_failed_send_is_not_recorded(mock_client_class):
    session_id = "test-send-failure"
    _connected(session_id)
    _mock_relay(mock_client_class, status_code=500)
    res = await mcp_server.tup_send_intent(session_id, [0.5], "PING", "FORWARD", 1, 1)
    assert res.startswith("Error: Relay returned status code 500")
    status = await mcp_server.tup_get_session_status(session_id)
    assert _chain_length(session_id) == 0
    assert status["audit_records"] == 0


@pytest.mark.asyncio
async def test_tup_pending_intents_queue():
    session_id = "test-pending-queue"

    # Enqueue dummy intent
    spec = mcp_server.tup_core.ActionSpec("TEST", "FWD", 1, 10)
    intent = mcp_server.tup_core.Intent(spec, [0.0, 1.0])

    _queue(session_id, intent)

    # Get pending intents should consume and clear queue
    intents = await mcp_server.tup_get_pending_intents(session_id)
    assert len(intents) == 1
    assert intents[0]["vector"] == [0.0, 1.0]

    # Queue should be empty now
    empty_intents = await mcp_server.tup_get_pending_intents(session_id)
    assert len(empty_intents) == 0


@pytest.mark.asyncio
@patch("tup_mcp_server.mcp_server.httpx.AsyncClient")
async def test_tup_encode_and_send(mock_client_class):
    session_id = "test-encode-send"
    _connected(session_id, token="test-token-encode")
    mock_client = _mock_relay(mock_client_class)

    res = await mcp_server.tup_encode_and_send(
        session_id=session_id,
        intent_text="Review the authentication module",
        operation="REVIEW"
    )

    assert "successfully sent" in res

    # Assert relay was called with the token in the Authorization header
    mock_client.post.assert_called_once()
    _, kwargs = mock_client.post.call_args
    assert kwargs["headers"]["Authorization"] == "Bearer test-token-encode"

    # Assert the posted, signed payload has the vector
    posted_json = kwargs["json"]
    assert len(posted_json["payload"]["vector"]) == 64  # default output_dimensions


@pytest.mark.asyncio
async def test_tup_decode_intent():
    session_id = "test-decode"

    # Create a dummy intent with a vector generated by the encoder
    from tup_mcp_server.intent_encoder import get_encoder
    encoder = get_encoder()
    vec = encoder.encode("REVIEW", dimensions=16)

    spec = mcp_server.tup_core.ActionSpec("REVIEW", "FORWARD", 16, 16)
    _queue(session_id, mcp_server.tup_core.Intent(spec, vec, "sig-test"))
    later = mcp_server.tup_core.ActionSpec("PING", "FORWARD", 16, 16)
    _queue(session_id, mcp_server.tup_core.Intent(later, encoder.encode("PING", dimensions=16), "sig-2"))

    result = await mcp_server.tup_decode_intent(session_id)

    assert "decoded_operation" in result
    assert result["decoded_operation"] == "REVIEW"  # the oldest message first
    assert result["vector_similarity_to_operation"] == 1.0
    assert "interpretation" in result
    assert result["intent"]["signature"] == "sig-test"
    assert (await mcp_server.tup_decode_intent(session_id))["decoded_operation"] == "PING"

    # Queue should be empty after decode
    result_empty = await mcp_server.tup_decode_intent(session_id)
    assert result_empty["status"] == "no_pending_intents"


@pytest.mark.asyncio
@patch("tup_mcp_server.mcp_server.httpx.AsyncClient")
async def test_tup_send_puts_the_text_inside_the_signed_message(mock_client_class):
    session_id = "test-send-text"
    _connected(session_id)
    mock_client = _mock_relay(mock_client_class)
    text = "Revisa el módulo de autenticación"

    res = await mcp_server.tup_send(session_id, text=text)
    assert res == f"Sent to 'agent_b', signed and recorded: {len(text)} characters of text."

    mock_client.post.assert_called_once()  # no files: only the signed message
    _, kwargs = mock_client.post.call_args
    posted = kwargs["json"]
    assert posted["payload"]["text"] == text
    assert "attachments" not in posted["payload"]
    assert posted["payload"]["action_spec"]["operation"] == "MESSAGE"
    assert len(posted["payload"]["vector"]) == mcp_server.MESSAGE_DIMENSIONS
    assert len(posted["signature"]) == 128
    assert _chain_length(session_id) == 1


@pytest.mark.asyncio
async def test_tup_get_identity_and_verify_audit_log_tools():
    identity = await mcp_server.tup_get_identity("agent_a")
    assert len(identity["public_key"]) == 64
    assert identity["trusted_peers"] == {}

    report = await mcp_server.tup_verify_audit_log("agent_a")
    assert report["valid"] is True
    assert report["valid_records"] == 0

    assert "error" in await mcp_server.tup_get_identity("../escape")
