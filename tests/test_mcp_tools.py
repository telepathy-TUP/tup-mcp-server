"""
Unit tests for MCP Server tools.
Verifies tool execution, parameter handling, TUP validation, encode/decode.
"""

from unittest.mock import AsyncMock, patch, MagicMock
import pytest
import mcp_server


@pytest.mark.asyncio
async def test_tup_session_status_and_transitions():
    session_id = "test-mcp-session"
    
    # Initially unconnected and in COGNITIVE_ACTIVE state
    status = await mcp_server.tup_get_session_status(session_id)
    assert status["session_id"] == session_id
    assert status["connected"] is False
    assert status["channel_state"] == "COGNITIVE_ACTIVE"
    assert status["using_fallback"] is True
    assert status["hash_chain_length"] == 0
    assert status["pending_intents_count"] == 0

    # Transition to CODEC_ACTIVE
    res = await mcp_server.tup_transition_state(session_id, "0x02")
    assert "State transitioned" in res
    
    status = await mcp_server.tup_get_session_status(session_id)
    assert status["channel_state"] == "CODEC_ACTIVE"

    # Forbidden transitions should return error
    res_err = await mcp_server.tup_transition_state(session_id, "0x03")  # BOTH_ACTIVE
    assert "Error transitioning state" in res_err


@pytest.mark.asyncio
async def test_tup_send_intent_matrix_rejection():
    session_id = "test-matrix-rejection"
    mcp_server.SESSION_CONFIGS[session_id] = {
        "relay_url": "http://localhost:8000",
        "role": "agent_a",
        "partner_role": "agent_b",
        "session_token": "fake-token"
    }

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
@patch("mcp_server.httpx.AsyncClient")
async def test_tup_send_intent_success(mock_client_class):
    session_id = "test-send-success"
    mcp_server.SESSION_CONFIGS[session_id] = {
        "relay_url": "http://localhost:8000",
        "role": "agent_a",
        "partner_role": "agent_b",
        "session_token": "fake-token"
    }

    # Mock the HTTP POST client call
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_client.post.return_value = mock_response
    mock_client_class.return_value.__aenter__.return_value = mock_client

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
    
    # Assert it called the relay POST endpoint with token
    mock_client.post.assert_called_once()
    args, kwargs = mock_client.post.call_args
    assert args[0] == "http://localhost:8000/session/test-send-success/send"
    assert kwargs["params"]["session_token"] == "fake-token"
    assert kwargs["params"]["sender_role"] == "agent_a"
    assert kwargs["params"]["receiver_role"] == "agent_b"
    
    # Assert local hash chain updated
    status = await mcp_server.tup_get_session_status(session_id)
    assert status["hash_chain_length"] == 1


@pytest.mark.asyncio
async def test_tup_pending_intents_queue():
    session_id = "test-pending-queue"
    
    # Enqueue dummy intent
    spec = mcp_server.tup_core.ActionSpec("TEST", "FWD", 1, 10)
    intent = mcp_server.tup_core.Intent(spec, [0.0, 1.0])
    
    mcp_server.PENDING_INTENTS[session_id].append(intent)
    
    # Get pending intents should consume and clear queue
    intents = await mcp_server.tup_get_pending_intents(session_id)
    assert len(intents) == 1
    assert intents[0]["vector"] == [0.0, 1.0]

    # Queue should be empty now
    empty_intents = await mcp_server.tup_get_pending_intents(session_id)
    assert len(empty_intents) == 0


@pytest.mark.asyncio
@patch("mcp_server.httpx.AsyncClient")
async def test_tup_encode_and_send(mock_client_class):
    session_id = "test-encode-send"
    mcp_server.SESSION_CONFIGS[session_id] = {
        "relay_url": "http://localhost:8000",
        "role": "agent_a",
        "partner_role": "agent_b",
        "session_token": "test-token-encode"
    }

    # Mock the HTTP POST client call
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_client.post.return_value = mock_response
    mock_client_class.return_value.__aenter__.return_value = mock_client

    res = await mcp_server.tup_encode_and_send(
        session_id=session_id,
        intent_text="Review the authentication module",
        operation="REVIEW"
    )

    assert "successfully sent" in res
    
    # Assert relay was called with token
    mock_client.post.assert_called_once()
    _, kwargs = mock_client.post.call_args
    assert kwargs["params"]["session_token"] == "test-token-encode"
    
    # Assert the posted JSON has a vector field
    posted_json = kwargs["json"]
    assert "vector" in posted_json
    assert len(posted_json["vector"]) == 64  # default output_dimensions


@pytest.mark.asyncio
async def test_tup_decode_intent():
    session_id = "test-decode"
    
    # Create a dummy intent with a vector generated by the encoder
    from intent_encoder import get_encoder
    encoder = get_encoder()
    vec = encoder.encode("REVIEW", dimensions=16)
    
    spec = mcp_server.tup_core.ActionSpec("REVIEW", "FORWARD", 16, 16)
    intent = mcp_server.tup_core.Intent(spec, vec, "sig-test")
    
    mcp_server.PENDING_INTENTS[session_id].append(intent)
    
    result = await mcp_server.tup_decode_intent(session_id)
    
    assert "decoded_operation" in result
    assert result["decoded_operation"] == "REVIEW"
    assert "vector_similarity_to_operation" in result
    assert "interpretation" in result
    assert result["intent"]["signature"] == "sig-test"
    
    # Queue should be empty after decode
    result_empty = await mcp_server.tup_decode_intent(session_id)
    assert result_empty["status"] == "no_pending_intents"
