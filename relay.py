"""
TUP Relay (open source, Apache-2.0)
Telepathy Universal Protocol (TUP)

Routes signed intents between the roles of a session, in memory, using FastAPI and
chunked NDJSON streaming. Host/Origin validation blocks DNS rebinding.

Authentication (every session endpoint):
1. GET  /session/{id}/challenge  -> one-time challenge, valid for 60 s.
2. POST /session/{id}/register   JSON {role, public_key, challenge, signature}
   signature = Ed25519 over tup_wire.registration_message(session_id, role, challenge).
   The first registration binds the role to that public key while the role exists:
   - another key  -> 409 (no role hijacking);
   - the same key (e.g. after a restart) -> new token; the previous token stops
     working and its stream is closed. Pending intents are kept.
3. Every other session endpoint needs `Authorization: Bearer <token>`.
   Tokens in the URL are ignored.

Files (blobs), for content too large to put in an intent:
- POST /session/{id}/blobs?receiver_role=&sha256=&size=  body = the raw bytes.
  The relay keeps the file on disk only if the bytes match the declared SHA-256 and
  size, and returns a random blob_id. The sender then names blob_id, sha256 and size
  in a signed intent, so the receiver can check the file against what was signed.
- GET /session/{id}/blobs/{blob_id}  only the receiver role can download it. Unknown,
  foreign and unfinished files all get the same 404.
- A file is deleted once it is delivered completely, after TUP_RELAY_BLOB_TTL seconds
  (default 1 h), or when its sender or receiver clears its role.

Limits of the relay, on purpose:
- It does not verify the Ed25519 signature of intents: the receiving agent does,
  against the key it pinned. The relay only checks that sender_id, recipient and
  public_key match the authenticated registration.
- Role binding is trust-on-first-use per session: whoever registers a role first
  owns it until they clear it.
- A hostile relay operator can still drop, delay or reorder messages.
"""

import asyncio
import atexit
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import tup_wire

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tup-relay")

app = FastAPI(title="TUP Relay", version="0.4.0")

# Allowed hosts and origins for DNS Rebinding and CSRF prevention
# By default, we allow localhost/127.0.0.1. In production, add trusted domains.
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}

MAX_QUEUE = int(os.getenv("TUP_RELAY_MAX_QUEUE", "1000"))  # pending intents per role
MAX_BODY_BYTES = int(os.getenv("TUP_RELAY_MAX_BODY", str(1024 * 1024)))
CHALLENGE_TTL = 60.0  # seconds
MAX_CHALLENGES = 10_000
MAX_BLOB_BYTES = int(os.getenv("TUP_RELAY_MAX_BLOB", str(50 * 1024 * 1024)))  # one file
MAX_SESSION_BLOB_BYTES = int(os.getenv("TUP_RELAY_MAX_SESSION_BLOBS", str(256 * 1024 * 1024)))
BLOB_TTL = float(os.getenv("TUP_RELAY_BLOB_TTL", "3600"))  # seconds a file waits for its receiver
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_BLOB_ID_RE = re.compile(r"[0-9a-f]{32}")
_OWN_BLOB_DIR: Optional[Path] = None


def blob_dir() -> Path:
    """Folder for files in transit: $TUP_RELAY_BLOB_DIR, or a private temporary folder."""
    global _OWN_BLOB_DIR
    configured = os.getenv("TUP_RELAY_BLOB_DIR")
    if configured:
        path = Path(configured)
        path.mkdir(parents=True, exist_ok=True)
        return path
    if _OWN_BLOB_DIR is None:
        _OWN_BLOB_DIR = Path(tempfile.mkdtemp(prefix="tup-relay-blobs-"))
        atexit.register(shutil.rmtree, _OWN_BLOB_DIR, True)
    return _OWN_BLOB_DIR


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


@dataclass
class RoleState:
    public_key: str        # Ed25519 key the role was registered with (hex, lower case)
    token: str             # current bearer token
    queue: asyncio.Queue   # intents waiting for this role


@dataclass
class Blob:
    session_id: str
    sender_role: str
    receiver_role: str
    sha256: str
    size: int
    path: Path
    expires_at: float
    complete: bool = False  # True once the upload ended and matched sha256 and size


SESSIONS: dict[str, dict[str, RoleState]] = {}    # session_id -> role -> state
TOKENS: dict[str, tuple[str, str]] = {}           # token -> (session_id, role)
CHALLENGES: dict[str, tuple[str, float]] = {}     # challenge -> (session_id, expires_at)
BLOBS: dict[str, Blob] = {}                       # blob_id -> file waiting for its receiver
SESSION_LOCK = asyncio.Lock()
_STOP = object()  # put in a queue to end the stream reading it


def _drop_blob(blob_id: str) -> None:
    """Forgets a file and deletes it from disk."""
    blob = BLOBS.pop(blob_id, None)
    if blob is not None:
        try:
            blob.path.unlink(missing_ok=True)
        except OSError as e:
            logger.warning(f"Could not delete file {blob_id}: {e}")


def _prune_blobs(now: float) -> None:
    """Deletes finished files whose receiver did not download them in time."""
    for blob_id in [i for i, b in BLOBS.items() if b.complete and b.expires_at < now]:
        _drop_blob(blob_id)


class RegisterRequest(BaseModel):
    role: str
    public_key: str
    challenge: str
    signature: str


def _check_name(value: str, what: str) -> None:
    if not tup_wire.valid_name(value):
        raise HTTPException(status_code=400,
                            detail=f"Invalid {what}: use 1-64 letters, digits, '_' or '-'.")


def _bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    return token


def _authenticate(session_id: str, authorization: Optional[str]) -> tuple[str, RoleState]:
    """Returns (role, state) of the bearer token's owner in this session."""
    token = _bearer_token(authorization)
    if token is None:
        raise HTTPException(status_code=401,
                            detail="Missing 'Authorization: Bearer <token>' header.",
                            headers={"WWW-Authenticate": "Bearer"})
    entry = TOKENS.get(token)
    if entry is None or entry[0] != session_id:
        raise HTTPException(status_code=403, detail="Forbidden: invalid session token.")
    state = SESSIONS.get(session_id, {}).get(entry[1])
    if state is None or not secrets.compare_digest(state.token, token):
        raise HTTPException(status_code=403, detail="Forbidden: invalid session token.")
    return entry[1], state


def _prune_challenges(now: float) -> None:
    for challenge in [c for c, (_, expires) in CHALLENGES.items() if expires < now]:
        del CHALLENGES[challenge]


@app.get("/")
def root():
    return {
        "name": "TUP Relay",
        "status": "running",
        "health_check": "/health",
        "api_docs": "/docs"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.get("/session/{session_id}/challenge")
async def get_challenge(session_id: str):
    """Issues a one-time challenge that an agent signs to register a role."""
    _check_name(session_id, "session_id")
    now = time.monotonic()
    async with SESSION_LOCK:
        _prune_challenges(now)
        if len(CHALLENGES) >= MAX_CHALLENGES:
            raise HTTPException(status_code=503, detail="Too many pending challenges; retry later.")
        challenge = secrets.token_hex(16)
        CHALLENGES[challenge] = (session_id, now + CHALLENGE_TTL)
    return {"challenge": challenge, "expires_in": int(CHALLENGE_TTL)}


@app.post("/session/{session_id}/register")
async def register_role(session_id: str, body: RegisterRequest):
    """
    Registers a role with a signed challenge and returns a bearer token.
    The role stays bound to the public key that registered it first.
    """
    _check_name(session_id, "session_id")
    _check_name(body.role, "role")
    async with SESSION_LOCK:
        entry = CHALLENGES.pop(body.challenge, None)
    if entry is None or entry[0] != session_id or entry[1] < time.monotonic():
        raise HTTPException(status_code=401, detail="Unknown or expired challenge.")
    if not tup_wire.verify_registration(body.public_key, body.signature,
                                        session_id, body.role, body.challenge):
        raise HTTPException(status_code=401, detail="Invalid registration signature.")
    key = tup_wire.normalize_public_key(body.public_key)

    async with SESSION_LOCK:
        roles = SESSIONS.setdefault(session_id, {})
        state = roles.get(body.role)
        if state is not None and not secrets.compare_digest(state.public_key, key):
            raise HTTPException(
                status_code=409,
                detail=f"Role '{body.role}' is already registered in this session with another key.")
        token = secrets.token_hex(32)
        if state is None:
            roles[body.role] = RoleState(public_key=key, token=token,
                                         queue=asyncio.Queue(maxsize=MAX_QUEUE))
        else:
            # Same key again (e.g. the agent restarted): rotate the token, move the pending
            # intents to a new queue and end the stream that was reading the old one.
            TOKENS.pop(state.token, None)
            old_queue, new_queue = state.queue, asyncio.Queue(maxsize=MAX_QUEUE)
            while not old_queue.empty():
                item = old_queue.get_nowait()
                if item is not _STOP:
                    new_queue.put_nowait(item)
            old_queue.put_nowait(_STOP)
            state.token, state.queue = token, new_queue
        TOKENS[token] = (session_id, body.role)
    logger.info(f"Session {session_id}: role '{body.role}' registered")
    return {"session_token": token, "role": body.role, "session_id": session_id}


@app.post("/session/{session_id}/send")
async def send_intent(session_id: str, request: Request, receiver_role: str,
                      authorization: Optional[str] = Header(default=None)):
    """
    Enqueues a signed intent from the authenticated role for `receiver_role`.
    """
    sender_role, sender = _authenticate(session_id, authorization)
    _check_name(receiver_role, "receiver_role")

    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Intent too large.")
    raw = await request.body()
    if len(raw) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Intent too large.")
    try:
        intent_data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise HTTPException(status_code=400, detail=f"Invalid JSON body: {e}")
    if not isinstance(intent_data, dict):
        raise HTTPException(status_code=400, detail="The intent must be a JSON object.")

    # Cheap consistency checks. The receiver still verifies the Ed25519 signature.
    if intent_data.get("sender_id") != sender_role:
        raise HTTPException(status_code=403, detail="sender_id does not match the authenticated role.")
    if intent_data.get("recipient") != receiver_role:
        raise HTTPException(status_code=400, detail="recipient does not match receiver_role.")
    try:
        claimed_key = tup_wire.normalize_public_key(intent_data.get("public_key"))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid public_key.")
    if not secrets.compare_digest(claimed_key, sender.public_key):
        raise HTTPException(status_code=403,
                            detail="public_key is not the key this role registered with.")

    async with SESSION_LOCK:
        target = SESSIONS.get(session_id, {}).get(receiver_role)
        if target is None:
            raise HTTPException(
                status_code=404,
                detail=f"Receiver role '{receiver_role}' is not registered in session '{session_id}'.")
        try:
            target.queue.put_nowait(intent_data)
        except asyncio.QueueFull:
            raise HTTPException(status_code=429, detail="Receiver queue is full; retry later.")

    logger.info(f"Session {session_id}: intent from {sender_role} queued for {receiver_role}")
    return {"status": "enqueued", "receiver_role": receiver_role}


@app.post("/session/{session_id}/blobs")
async def upload_blob(session_id: str, request: Request, receiver_role: str, sha256: str, size: int,
                      authorization: Optional[str] = Header(default=None)):
    """
    Stores a file for `receiver_role`. The body is the raw bytes, and `sha256` and
    `size` must match them. Returns the blob_id the sender names in a signed intent.
    """
    sender_role, _ = _authenticate(session_id, authorization)
    _check_name(receiver_role, "receiver_role")
    digest = sha256.lower()
    if not _SHA256_RE.fullmatch(digest):
        raise HTTPException(status_code=400, detail="sha256 must be 64 hex characters.")
    if size < 0:
        raise HTTPException(status_code=400, detail="size must not be negative.")
    if size > MAX_BLOB_BYTES:
        raise HTTPException(status_code=413, detail=f"File too large (limit {MAX_BLOB_BYTES} bytes).")

    now = time.monotonic()
    async with SESSION_LOCK:
        _prune_blobs(now)
        if receiver_role not in SESSIONS.get(session_id, {}):
            raise HTTPException(
                status_code=404,
                detail=f"Receiver role '{receiver_role}' is not registered in session '{session_id}'.")
        waiting = sum(b.size for b in BLOBS.values() if b.session_id == session_id)
        if waiting + size > MAX_SESSION_BLOB_BYTES:
            raise HTTPException(status_code=413,
                                detail="Too many files are waiting in this session; retry later.")
        blob_id = secrets.token_hex(16)
        blob = Blob(session_id, sender_role, receiver_role, digest, size,
                    blob_dir() / blob_id, now + BLOB_TTL)
        BLOBS[blob_id] = blob

    hasher, received = hashlib.sha256(), 0
    try:
        with open(blob.path, "wb") as f:
            async for chunk in request.stream():
                received += len(chunk)
                if received > size:
                    raise HTTPException(status_code=400, detail="The body is larger than the declared size.")
                hasher.update(chunk)
                f.write(chunk)
        if received != size:
            raise HTTPException(status_code=400, detail="The body is smaller than the declared size.")
        if not secrets.compare_digest(hasher.hexdigest(), digest):
            raise HTTPException(status_code=400, detail="The SHA-256 of the body does not match.")
    except BaseException:
        _drop_blob(blob_id)
        raise
    blob.complete = True
    logger.info(f"Session {session_id}: file of {size} bytes from {sender_role} waiting for {receiver_role}")
    return {"blob_id": blob_id, "sha256": digest, "size": size}


@app.get("/session/{session_id}/blobs/{blob_id}")
async def download_blob(session_id: str, blob_id: str, authorization: Optional[str] = Header(default=None)):
    """
    Streams a file to its receiver. Once it is delivered completely the relay deletes it.
    Unknown, foreign and unfinished files all get the same 404.
    """
    role, _ = _authenticate(session_id, authorization)
    async with SESSION_LOCK:
        _prune_blobs(time.monotonic())
        blob = BLOBS.get(blob_id) if _BLOB_ID_RE.fullmatch(blob_id) else None
        if (blob is None or blob.session_id != session_id or blob.receiver_role != role
                or not blob.complete):
            raise HTTPException(status_code=404, detail="Unknown file.")

    async def body():
        sent = 0
        with open(blob.path, "rb") as f:
            while chunk := f.read(64 * 1024):
                sent += len(chunk)
                yield chunk
        if sent == blob.size:  # delivered completely; an interrupted download can be retried
            _drop_blob(blob_id)

    return StreamingResponse(body(), media_type="application/octet-stream",
                             headers={"Content-Length": str(blob.size), "X-Content-SHA256": blob.sha256})


@app.get("/session/{session_id}/stream")
async def stream_intents(session_id: str, authorization: Optional[str] = Header(default=None)):
    """
    Streams (NDJSON) the intents queued for the authenticated role.
    The stream ends when the role re-registers or clears itself.
    """
    role, state = _authenticate(session_id, authorization)
    queue = state.queue
    logger.info(f"Session {session_id}: client connected to stream as role '{role}'")

    async def event_generator():
        try:
            while True:
                item = await queue.get()
                if item is _STOP:
                    return
                yield json.dumps(item) + "\n"
        finally:
            logger.info(f"Session {session_id}: stream for role '{role}' closed")

    return StreamingResponse(event_generator(), media_type="application/x-ndjson")


@app.get("/session/{session_id}/status")
async def get_session_status(session_id: str, authorization: Optional[str] = Header(default=None)):
    """
    Returns the roles of the session and how many intents wait for the caller.
    """
    role, state = _authenticate(session_id, authorization)
    return {
        "session_id": session_id,
        "active": True,
        "role": role,
        "roles": sorted(SESSIONS.get(session_id, {})),
        "pending_messages": state.queue.qsize(),
    }


@app.post("/session/{session_id}/clear")
async def clear_role(session_id: str, authorization: Optional[str] = Header(default=None)):
    """
    Removes the caller's own role: token, pending intents, files it sent or was sent,
    and key binding. The session disappears when no roles remain.
    """
    role, state = _authenticate(session_id, authorization)
    async with SESSION_LOCK:
        roles = SESSIONS.get(session_id, {})
        roles.pop(role, None)
        TOKENS.pop(state.token, None)
        while not state.queue.empty():
            state.queue.get_nowait()
        state.queue.put_nowait(_STOP)
        for blob_id in [i for i, b in BLOBS.items()
                        if b.session_id == session_id and role in (b.sender_role, b.receiver_role)]:
            _drop_blob(blob_id)
        if not roles:
            SESSIONS.pop(session_id, None)
    logger.info(f"Session {session_id}: role '{role}' cleared")
    return {"status": "cleared", "session_id": session_id, "role": role}


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8765"))
    uvicorn.run("relay:app", host="127.0.0.1", port=port, reload=True)
