"""
TUP Model Context Protocol Server (Open Source - MIT)
Telepathy Universal Protocol (TUP)

Exposes the TUP communication channel and mathematical verification tools
via the Model Context Protocol (MCP).
Uses dynamic loading to use telepathy-tup (proprietary) if installed,
otherwise falls back to tup_core_fallback.py.

NOTE: Each mcp_server.py instance represents ONE agent.
For multi-agent setups, run separate instances on different ports.
The relay routes intents between independent instances.

For production-grade semantic compression powered by TUP Core,
visit https://www.telepathy-tup.com/contact
"""

import asyncio
from collections import defaultdict
import hashlib
import json
import logging
import sys
import httpx
import numpy as np
from mcp.server.fastmcp import FastMCP

# Setup logger to stderr to keep stdout clean for MCP JSON-RPC
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", stream=sys.stderr)
logger = logging.getLogger("tup-mcp-server")

# Open Core: Dynamic Fallback mechanism
try:
    import telepathy_tup as tup_core
    USING_FALLBACK = False
    logger.info("Loaded proprietary high-performance TUP Core (telepathy-tup).")
except ImportError:
    import tup_core_fallback as tup_core
    USING_FALLBACK = True
    logger.info("Proprietary TUP Core not found. Using Open-Source TUP Fallback Core.")

# Reference Intent Encoder (open source) or TUP Core encoder (proprietary)
from intent_encoder import get_encoder as _get_reference_encoder

# State initialization
mcp = FastMCP("tup-mcp-server", host="127.0.0.1", port=8002)

SESSION_CONFIGS = {}            # session_id -> dict(relay_url, role, partner_role, session_token)
STREAM_TASKS = {}               # session_id -> asyncio.Task
PENDING_INTENTS = defaultdict(list)  # session_id -> list(Intent)
CHANNELS = defaultdict(tup_core.UniversalChannel)  # session_id -> UniversalChannel


async def listen_to_relay_stream(relay_url: str, session_id: str, role: str, session_token: str):
    """
    Background worker listening to the relay's stream.
    Reconstructs and validates incoming intents.
    """
    logger.info(f"Listener started for session {session_id} as role '{role}'")
    stream_url = f"{relay_url}/session/{session_id}/stream"
    params = {"role": role, "session_token": session_token}

    retry_delay = 1.0
    while True:
        try:
            # We use an infinite timeout for the stream request
            async with httpx.AsyncClient(timeout=None) as client:
                async with client.stream("GET", stream_url, params=params) as response:
                    content_type = response.headers.get("content-type", "")
                    if response.status_code != 200 or "x-ndjson" not in content_type and "event-stream" not in content_type:
                        logger.error(f"Relay URL {relay_url} returned invalid status {response.status_code} or Content-Type '{content_type}'. Ensure relay.py is running on http://localhost:8001. Retrying in {retry_delay}s...")
                        await asyncio.sleep(retry_delay)
                        retry_delay = min(retry_delay * 2, 30.0)
                        continue

                    # Reset retry delay on connection success
                    retry_delay = 1.0
                    logger.info(f"Stream connection established for session {session_id}")

                    async for line in response.aiter_lines():
                        if not line.strip():
                            continue
                        
                        try:
                            intent_data = json.loads(line)
                            if "error" in intent_data:
                                logger.error(f"Error payload from relay: {intent_data['error']}")
                                continue
                            
                            # Parse intent using the loaded core (fallback or proprietary)
                            intent = tup_core.Intent.from_dict(intent_data)
                            
                            # Perform reception validation
                            channel = CHANNELS[session_id]
                            channel.append_intent(intent)
                            
                            # Enqueue locally
                            PENDING_INTENTS[session_id].append(intent)
                            logger.info(f"Intent {intent.intent_hash} received and queued locally.")
                        except Exception as parse_err:
                            logger.error(f"Failed to parse stream line: {str(parse_err)}")
                            
        except httpx.RequestError as req_err:
            logger.warning(f"Connection error to relay stream: {str(req_err)}. Reconnecting in {retry_delay}s...")
            await asyncio.sleep(retry_delay)
            retry_delay = min(retry_delay * 2, 30.0)
        except asyncio.CancelledError:
            logger.info(f"Stream listener for session {session_id} cancelled.")
            break
        except Exception as exc:
            logger.error(f"Unexpected error in stream listener: {str(exc)}")
            await asyncio.sleep(retry_delay)


@mcp.tool()
async def tup_connect(relay_url: str, session_id: str, role: str, partner_role: str) -> str:
    """Connects to relay, registers role with token auth, starts stream listener."""
    # Cancel existing listener if active
    if session_id in STREAM_TASKS:
        STREAM_TASKS[session_id].cancel()
        del STREAM_TASKS[session_id]

    # Register role with relay and obtain session token
    try:
        async with httpx.AsyncClient() as client:
            r = await client.post(
                f"{relay_url}/session/{session_id}/register",
                params={"role": role}
            )
            if r.status_code != 200:
                return f"Error: Relay returned {r.status_code} during registration: {r.text}"
            token = r.json()["session_token"]
    except Exception as err:
        return f"Error registering with relay: {str(err)}"

    SESSION_CONFIGS[session_id] = {
        "relay_url": relay_url,
        "role": role,
        "partner_role": partner_role,
        "session_token": token
    }

    # Spawn stream receiver task in the active event loop
    loop = asyncio.get_running_loop()
    task = loop.create_task(listen_to_relay_stream(relay_url, session_id, role, token))
    STREAM_TASKS[session_id] = task

    return f"Connected to relay {relay_url} for session {session_id} as '{role}' listening for '{partner_role}'."


def _build_and_send_intent(session_id: str, vector: list[float], operation: str,
                           direction: str, cardinality: int, output_dimensions: int,
                           transformation_matrix: list[list[float]] = None):
    """Internal: builds intent, validates, returns (intent, error_msg)."""
    config = SESSION_CONFIGS[session_id]

    # Validate transformation matrix if provided
    if transformation_matrix is not None:
        try:
            A = np.array(transformation_matrix)
            is_valid = tup_core.validate_transformation_matrix(A)
            if not is_valid:
                return None, "Error: The transformation matrix is numerically unstable or irreversible."
        except Exception as e:
            return None, f"Error validating transformation matrix: {str(e)}"

    # Construct ActionSpec
    spec = tup_core.ActionSpec(
        operation=operation,
        direction=direction,
        cardinality=cardinality,
        output_dimensions=output_dimensions
    )

    # State channel transitions & signature chaining
    channel = CHANNELS[session_id]
    intent_hash = spec.get_hash()

    # Form cryptographic signature using hash chain
    prev_hash = channel.hash_chain[-1] if channel.hash_chain else ""
    msg_to_sign = f"{prev_hash}:{intent_hash}"
    h = hashlib.blake2b(digest_size=8)
    h.update(msg_to_sign.encode('utf-8'))
    signature = h.hexdigest()

    # Create and register Intent
    intent = tup_core.Intent(spec, vector, signature)
    channel.append_intent(intent)
    return intent, None


async def _post_intent_to_relay(session_id: str, intent) -> str:
    """Internal: POSTs intent to relay with session token. Returns result string."""
    config = SESSION_CONFIGS[session_id]
    relay_url = config["relay_url"]
    role = config["role"]
    partner_role = config["partner_role"]
    token = config.get("session_token", "")

    send_url = f"{relay_url}/session/{session_id}/send"
    params = {"sender_role": role, "receiver_role": partner_role, "session_token": token}

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(send_url, json=intent.to_dict(), params=params)
            if response.status_code != 200:
                return f"Error: Relay returned status code {response.status_code} ({response.text})."
    except Exception as err:
        return f"Error connecting to relay: {str(err)}"

    return f"Intent {intent.intent_hash} successfully sent with signature {intent.signature}."


@mcp.tool()
async def tup_send_intent(
    session_id: str,
    vector: list[float],
    operation: str,
    direction: str,
    cardinality: int,
    output_dimensions: int,
    transformation_matrix: list[list[float]] = None
) -> str:
    """Sends a pre-built vector as an intent. Advanced mode for custom embeddings or TUP Core Enterprise."""
    if session_id not in SESSION_CONFIGS:
        return f"Error: Session {session_id} is not connected. Call tup_connect first."

    intent, err = _build_and_send_intent(
        session_id, vector, operation, direction, cardinality, output_dimensions, transformation_matrix
    )
    if err:
        return err

    return await _post_intent_to_relay(session_id, intent)


@mcp.tool()
async def tup_encode_and_send(
    session_id: str,
    intent_text: str,
    operation: str,
    direction: str = "FORWARD",
    output_dimensions: int = 64
) -> str:
    """Encodes text into a vector using the Reference Encoder and sends it. Recommended for open-source usage."""
    if session_id not in SESSION_CONFIGS:
        return f"Error: Session {session_id} is not connected. Call tup_connect first."

    # Encode text to vector using Reference Encoder (or TUP Core if available)
    encoder = _get_reference_encoder()
    try:
        vector = encoder.encode(intent_text, dimensions=output_dimensions)
    except Exception as e:
        return f"Error encoding intent: {str(e)}"

    intent, err = _build_and_send_intent(
        session_id, vector, operation, direction,
        cardinality=output_dimensions, output_dimensions=output_dimensions
    )
    if err:
        return err

    return await _post_intent_to_relay(session_id, intent)


@mcp.tool()
async def tup_get_pending_intents(session_id: str) -> list[dict]:
    """Returns and clears all pending intents received for this session."""
    if session_id not in PENDING_INTENTS:
        return []
    
    intents = PENDING_INTENTS[session_id]
    PENDING_INTENTS[session_id] = []  # Clear after consumption
    return [i.to_dict() for i in intents]


@mcp.tool()
async def tup_decode_intent(session_id: str) -> dict:
    """Retrieves the latest pending intent and interprets it using cosine similarity against the operation name."""
    if session_id not in PENDING_INTENTS or not PENDING_INTENTS[session_id]:
        return {"status": "no_pending_intents"}

    intent = PENDING_INTENTS[session_id][0]
    PENDING_INTENTS[session_id] = PENDING_INTENTS[session_id][1:]

    encoder = _get_reference_encoder()
    operation = intent.action_spec.operation

    # Encode the operation name to compare with the received vector
    op_vector = encoder.encode(operation, dimensions=len(intent.vector))
    similarity = encoder.cosine_similarity(intent.vector, op_vector)

    return {
        "intent": intent.to_dict(),
        "decoded_operation": operation,
        "vector_similarity_to_operation": round(similarity, 4),
        "interpretation": f"Received '{operation}' intent with {len(intent.vector)}-dim vector (similarity: {similarity:.4f})"
    }


@mcp.tool()
async def tup_get_session_status(session_id: str) -> dict:
    """Returns channel state, hash chain length, pending intents count, and fallback indicator."""
    channel = CHANNELS[session_id]
    config = SESSION_CONFIGS.get(session_id, {})

    state_names = {
        0x01: "COGNITIVE_ACTIVE",
        0x02: "CODEC_ACTIVE",
        0xFF: "SWITCHING",
        0x03: "BOTH_ACTIVE",
        0x00: "NONE_ACTIVE"
    }

    state_name = state_names.get(channel.state, f"UNKNOWN({hex(channel.state)})")

    return {
        "session_id": session_id,
        "connected": session_id in SESSION_CONFIGS,
        "role": config.get("role"),
        "partner_role": config.get("partner_role"),
        "channel_state": state_name,
        "using_fallback": USING_FALLBACK,
        "hash_chain_length": len(channel.hash_chain),
        "pending_intents_count": len(PENDING_INTENTS[session_id])
    }


@mcp.tool()
async def tup_transition_state(session_id: str, new_state_hex: str, transition_sig: str = "") -> str:
    """Transitions channel state. Targets: 0x01 (COGNITIVE), 0x02 (CODEC), 0xFF (SWITCHING)."""
    channel = CHANNELS[session_id]
    try:
        new_state = int(new_state_hex, 16)
    except ValueError:
        return f"Error: Invalid hex state format: {new_state_hex}"

    try:
        channel.transition_to(new_state, transition_sig)
    except Exception as e:
        return f"Error transitioning state: {str(e)}"

    return f"State transitioned to {new_state_hex}."


def main():
    import argparse
    parser = argparse.ArgumentParser(description="TUP MCP Server")
    parser.add_argument("--transport", choices=["stdio", "sse"], default="stdio", help="MCP Transport mode (stdio or sse)")
    parser.add_argument("--port", type=int, default=8002, help="Port for SSE mode")
    args = parser.parse_args()

    if args.transport == "sse":
        mcp.settings.port = args.port
        mcp.settings.host = "127.0.0.1"
        mcp.run(transport="sse")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
