"""
TUP Model Context Protocol Server (Open Source - MIT)
Telepathy Universal Protocol (TUP)

Exposes the TUP communication channel and mathematical verification tools
via the Model Context Protocol (MCP).
Uses dynamic loading to use telepathy-tup (proprietary) if installed,
otherwise falls back to tup_core_fallback.py.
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

# State initialization
mcp = FastMCP("tup-mcp-server", host="127.0.0.1", port=8002)

SESSION_CONFIGS = {}            # session_id -> dict(relay_url, role, partner_role)
STREAM_TASKS = {}               # session_id -> asyncio.Task
PENDING_INTENTS = defaultdict(list)  # session_id -> list(Intent)
CHANNELS = defaultdict(tup_core.UniversalChannel)  # session_id -> UniversalChannel


async def listen_to_relay_stream(relay_url: str, session_id: str, role: str):
    """
    Background worker listening to the relay's stream.
    Reconstructs and validates incoming intents.
    """
    logger.info(f"Listener started for session {session_id} as role '{role}'")
    stream_url = f"{relay_url}/session/{session_id}/stream"
    params = {"role": role}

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
    """
    Establishes connection config and starts the Streamable HTTP listener.
    
    Arguments:
        relay_url: Base URL of the relay server (e.g., http://localhost:8000).
        session_id: Unique string identifying the collaboration session.
        role: The role name of this agent (e.g., agent_a).
        partner_role: The role name of the partner agent (e.g., agent_b).
    """
    # Cancel existing listener if active
    if session_id in STREAM_TASKS:
        STREAM_TASKS[session_id].cancel()
        del STREAM_TASKS[session_id]

    SESSION_CONFIGS[session_id] = {
        "relay_url": relay_url,
        "role": role,
        "partner_role": partner_role
    }

    # Spawn stream receiver task in the active event loop
    loop = asyncio.get_running_loop()
    task = loop.create_task(listen_to_relay_stream(relay_url, session_id, role))
    STREAM_TASKS[session_id] = task

    return f"Connected to relay {relay_url} for session {session_id} as '{role}' listening for '{partner_role}'."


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
    """
    Constructs, validates, and sends a semantic intent.
    If transformation_matrix is provided, it validates stability and reversibility.
    """
    if session_id not in SESSION_CONFIGS:
        return f"Error: Session {session_id} is not connected. Call tup_connect first."

    config = SESSION_CONFIGS[session_id]
    relay_url = config["relay_url"]
    role = config["role"]
    partner_role = config["partner_role"]

    # Validate transformation matrix if provided
    if transformation_matrix is not None:
        try:
            A = np.array(transformation_matrix)
            is_valid = tup_core.validate_transformation_matrix(A)
            if not is_valid:
                return "Error: The transformation matrix is numerically unstable or irreversible."
        except Exception as e:
            return f"Error validating transformation matrix: {str(e)}"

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

    # POST intent to relay
    send_url = f"{relay_url}/session/{session_id}/send"
    params = {"sender_role": role, "receiver_role": partner_role}

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(send_url, json=intent.to_dict(), params=params)
            if response.status_code != 200:
                return f"Error: Relay returned status code {response.status_code} ({response.text})."
    except Exception as err:
        return f"Error connecting to relay: {str(err)}"

    return f"Intent {intent_hash} successfully sent with signature {signature}."


@mcp.tool()
async def tup_get_pending_intents(session_id: str) -> list[dict]:
    """
    Consumes and returns all pending intents received for the session.
    """
    if session_id not in PENDING_INTENTS:
        return []
    
    intents = PENDING_INTENTS[session_id]
    PENDING_INTENTS[session_id] = []  # Clear after consumption
    return [i.to_dict() for i in intents]


@mcp.tool()
async def tup_get_session_status(session_id: str) -> dict:
    """
    Returns channel metrics, state machine status, and fallback indicators.
    """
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
    """
    Transitions the channel state.
    Allowed targets: 0x01 (COGNITIVE_ACTIVE), 0x02 (CODEC_ACTIVE), 0xFF (SWITCHING)
    """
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
