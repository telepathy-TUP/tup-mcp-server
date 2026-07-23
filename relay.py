"""
TUP Stateless Streamable HTTP Relay Server (Open Source - MIT)
Telepathy Universal Protocol (TUP)

Routes intents between session endpoints in a stateless, in-memory manner.
Uses FastAPI and StreamingResponse for chunked HTTP event streaming.
Includes Origin and Host validation middleware to prevent DNS rebinding.
"""

import asyncio
from collections import defaultdict
import json
import logging
import secrets
from urllib.parse import urlparse
from fastapi import FastAPI, Request, Response, status, HTTPException
from fastapi.responses import StreamingResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tup-relay")

app = FastAPI(title="TUP Stateless Relay", version="0.1.0")

# Allowed hosts and origins for DNS Rebinding and CSRF prevention
# By default, we allow localhost/127.0.0.1. In production, add trusted domains.
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}

@app.middleware("http")
async def dns_rebinding_protection(request: Request, call_next):
    """
    Middleware validating Host and Origin headers to prevent DNS Rebinding.
    """
    host_header = request.headers.get("host")
    if not host_header:
        return Response("Bad Request: Missing Host header", status_code=status.HTTP_400_BAD_REQUEST)
    
    # Extract host name (without port)
    host_name = host_header.split(":")[0]
    if host_name not in ALLOWED_HOSTS:
        logger.warning(f"Blocked request with untrusted Host: {host_header}")
        return Response("Forbidden: Untrusted Host", status_code=status.HTTP_403_FORBIDDEN)
    
    # Validate Origin header if present (browser requests)
    origin_header = request.headers.get("origin")
    if origin_header:
        try:
            parsed = urlparse(origin_header)
            origin_host = parsed.netloc.split(":")[0]
            if origin_host not in ALLOWED_HOSTS:
                logger.warning(f"Blocked request with untrusted Origin: {origin_header}")
                return Response("Forbidden: Untrusted Origin", status_code=status.HTTP_403_FORBIDDEN)
        except Exception:
            return Response("Bad Request: Invalid Origin header", status_code=status.HTTP_400_BAD_REQUEST)

    return await call_next(request)


# In-memory session store: SESSIONS[session_id][role] = asyncio.Queue()
SESSIONS = defaultdict(dict)
SESSION_LOCK = asyncio.Lock()

# Token registry: SESSION_TOKENS[session_id][role] = token_hex
SESSION_TOKENS = defaultdict(dict)

def get_session_queue(session_id: str, role: str) -> asyncio.Queue:
    """
    Retrieves the queue for a registered session role.
    Raises KeyError if the role is not registered.
    """
    if role not in SESSIONS[session_id]:
        raise KeyError(f"Role '{role}' is not registered in session '{session_id}'")
    return SESSIONS[session_id][role]


def _validate_session_token(session_id: str, role: str, token: str) -> bool:
    """Validates that the provided token matches the registered role."""
    return SESSION_TOKENS.get(session_id, {}).get(role) == token


@app.get("/")
def root():
    return {
        "name": "TUP Stateless Streamable HTTP Relay",
        "status": "running",
        "health_check": "/health",
        "api_docs": "/docs"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.post("/session/{session_id}/register")
async def register_role(session_id: str, role: str):
    """
    Registers a role in a session and returns a session token.
    Only registered roles can send or receive intents.
    """
    async with SESSION_LOCK:
        token = secrets.token_hex(16)
        SESSION_TOKENS[session_id][role] = token
        # Initialize the queue for this role
        if role not in SESSIONS[session_id]:
            SESSIONS[session_id][role] = asyncio.Queue()
    return {"session_token": token, "role": role, "session_id": session_id}


@app.post("/session/{session_id}/send")
async def send_intent(session_id: str, request: Request, sender_role: str, receiver_role: str, session_token: str):
    """
    Receives an intent from a sender and enqueues it for the receiver.
    """
    # Validate sender token
    if not _validate_session_token(session_id, sender_role, session_token):
        raise HTTPException(status_code=403, detail="Forbidden: Invalid or missing session token.")
    
    # Validate receiver is registered
    if receiver_role not in SESSION_TOKENS.get(session_id, {}):
        raise HTTPException(status_code=404, detail=f"Receiver role '{receiver_role}' is not registered in session '{session_id}'.")
    try:
        intent_data = await request.json()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid JSON body: {str(e)}")
        
    logger.info(f"Session {session_id}: intent received from {sender_role} for {receiver_role}")
    
    async with SESSION_LOCK:
        queue = get_session_queue(session_id, receiver_role)
        await queue.put(intent_data)
        
    return {"status": "enqueued", "receiver_role": receiver_role}


@app.get("/session/{session_id}/stream")
async def stream_intents(session_id: str, role: str, session_token: str):
    """
    Establishes a Streamable HTTP chunked response yielding intents for the given role.
    """
    # Validate token
    if not _validate_session_token(session_id, role, session_token):
        raise HTTPException(status_code=403, detail="Forbidden: Invalid or missing session token.")
    logger.info(f"Session {session_id}: client connected to stream as role '{role}'")

    async def event_generator():
        queue = get_session_queue(session_id, role)
        while True:
            try:
                # Retrieve intent from role's queue
                intent_data = await queue.get()
                # Yield as newline-separated JSON chunk
                yield json.dumps(intent_data) + "\n"
                queue.task_done()
            except asyncio.CancelledError:
                logger.info(f"Session {session_id}: stream connection for role '{role}' cancelled/disconnected.")
                break
            except Exception as e:
                logger.error(f"Error in event stream generator: {str(e)}")
                yield json.dumps({"error": str(e)}) + "\n"
                await asyncio.sleep(1)

    return StreamingResponse(event_generator(), media_type="application/x-ndjson")


@app.get("/session/{session_id}/status")
def get_session_status(session_id: str):
    """
    Returns ephemeral stats for a session.
    """
    if session_id not in SESSIONS:
        return {"session_id": session_id, "active": False, "queues": {}}
        
    queue_stats = {}
    for role, q in SESSIONS[session_id].items():
        queue_stats[role] = {"pending_messages": q.qsize()}
        
    return {
        "session_id": session_id,
        "active": True,
        "queues": queue_stats
    }


@app.post("/session/{session_id}/clear")
async def clear_session(session_id: str):
    """
    Clears the queue/session state for a given session.
    """
    async with SESSION_LOCK:
        if session_id in SESSIONS:
            del SESSIONS[session_id]
            SESSION_TOKENS.pop(session_id, None)
            logger.info(f"Session {session_id} state cleared.")
            return {"status": "cleared", "session_id": session_id}
        raise HTTPException(status_code=404, detail="Session not found")


if __name__ == "__main__":
    import os
    import uvicorn
    port = int(os.getenv("PORT", "8001"))
    uvicorn.run("relay:app", host="127.0.0.1", port=port, reload=True)
