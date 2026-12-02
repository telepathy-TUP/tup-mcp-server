"""
TUP Relay (open source, Apache-2.0)
Telepathy Universal Protocol (TUP)

Routes signed intents between the roles of a session, using FastAPI and chunked NDJSON
streaming. Host/Origin validation blocks DNS rebinding.

Authentication (every session endpoint):
1. GET  /session/{id}/challenge  -> one-time challenge, valid for 60 s.
2. POST /session/{id}/register   JSON {role, public_key, challenge, signature}
   signature = Ed25519 over tup_wire.registration_message(session_id, role, challenge).
   The first registration binds the role to that public key while the role exists:
   - another key  -> 409 (no role hijacking);
   - the same key (e.g. after a restart) -> new token; the previous token stops
     working and its stream is closed. Pending intents are kept.
3. Every other session endpoint needs `Authorization: Bearer <token>`.
   Tokens in the URL are ignored. A token may make TUP_RELAY_RATE_LIMIT requests per
   minute (default 600), in bursts of up to TUP_RELAY_RATE_BURST (default 60); beyond
   that the relay answers 429 with Retry-After. The count belongs to the token's role,
   so registering again does not reset it.

State on disk, in TUP_RELAY_DATA_DIR (default ~/.tup-relay):
- relay.db (SQLite): the pending intents, the key each role is bound to, the SHA-256 of
  each token (never the token itself) and the index of the files waiting. After a
  restart the agents reconnect with the same token and receive what was waiting.
- blobs/: the files waiting for their receiver.
Only one relay process can use a data folder; a second one refuses to start.

Files (blobs), for content too large to put in an intent:
- POST /session/{id}/blobs?receiver_role=&sha256=&size=  body = the raw bytes.
  The relay keeps the file only if the bytes match the declared SHA-256 and size, and
  returns a random blob_id. The sender then names blob_id, sha256 and size in a signed
  intent, so the receiver can check the file against what was signed.
- GET /session/{id}/blobs/{blob_id}  only the receiver role can download it. Unknown,
  foreign and unfinished files all get the same 404.
- A file is deleted once it is delivered completely, after TUP_RELAY_BLOB_TTL seconds
  (default 1 h), or when its sender or receiver clears its role.

A stream with nothing to deliver sends an empty line every TUP_RELAY_KEEPALIVE seconds
(default 15), so proxies and NATs do not close it. Clients skip empty lines, and
reconnect when nothing arrives for a while. A role reads through one stream at a time:
a new stream ends the previous one, so a connection that died without the relay
noticing stops taking intents as soon as the client reconnects.

Acknowledgements: GET /session/{id}/stream?ack=true sends every intent as
{"id": n, "message": intent} and keeps it until the role confirms it with
POST /session/{id}/ack?up_to=n, or with ?after=n when it opens its next stream. An intent
written to a connection that died is sent again on the next stream, so nothing is lost.
Without ack=true (clients of 0.4.0 and earlier), an intent is deleted as it is written.

Running: `tup-relay`, `python -m tup_mcp_server.relay` or, in a clone of the repository,
`python relay.py`. It is configured by the environment: TUP_RELAY_HOST (default
127.0.0.1), TUP_RELAY_PORT (default $PORT, else 8765), TUP_RELAY_ALLOWED_HOSTS (more host
names to answer to, comma separated) and TUP_RELAY_DEV=1 (reload on code changes, for
development only). Run a single process: streams and rate limits live in its memory.
The relay speaks plain HTTP; for TLS, put a reverse proxy in front of it (README).

Limits of the relay, on purpose:
- It does not verify the Ed25519 signature of intents: the receiving agent does,
  against the key it pinned. The relay only checks that sender_id, recipient and
  public_key match the authenticated registration.
- Role binding is trust-on-first-use per session: whoever registers a role first
  owns it until they clear it.
- A hostile relay operator can still drop, delay or reorder messages.
"""

import asyncio
import hashlib
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from . import __version__, tup_wire

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tup-relay")

DEFAULT_PORT = 8765
MAX_QUEUE = int(os.getenv("TUP_RELAY_MAX_QUEUE", "1000"))  # pending intents per role
MAX_BODY_BYTES = int(os.getenv("TUP_RELAY_MAX_BODY", str(1024 * 1024)))
CHALLENGE_TTL = 60.0  # seconds
MAX_CHALLENGES = 10_000
MAX_BLOB_BYTES = int(os.getenv("TUP_RELAY_MAX_BLOB", str(50 * 1024 * 1024)))  # one file
MAX_SESSION_BLOB_BYTES = int(os.getenv("TUP_RELAY_MAX_SESSION_BLOBS", str(256 * 1024 * 1024)))
BLOB_TTL = float(os.getenv("TUP_RELAY_BLOB_TTL", "3600"))  # seconds a file waits for its receiver
RATE_LIMIT = float(os.getenv("TUP_RELAY_RATE_LIMIT", "600"))  # requests per minute per token; 0 = off
RATE_BURST = int(os.getenv("TUP_RELAY_RATE_BURST", "60"))     # requests a token may make at once
KEEPALIVE = float(os.getenv("TUP_RELAY_KEEPALIVE", "15"))      # seconds between empty lines; 0 = off
SHUTDOWN_GRACE = 5   # seconds open streams get when the relay stops
SCHEMA_VERSION = 1   # of relay.db
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_BLOB_ID_RE = re.compile(r"[0-9a-f]{32}")


def default_allowed_hosts() -> set[str]:
    """localhost, plus the host names in $TUP_RELAY_ALLOWED_HOSTS (comma separated)."""
    extra = os.getenv("TUP_RELAY_ALLOWED_HOSTS", "")
    return {"localhost", "127.0.0.1", "::1"} | {h.strip().lower() for h in extra.split(",") if h.strip()}


# Host names the relay answers to, against DNS rebinding and CSRF. Behind a reverse proxy
# that passes the public name in the Host header, add that name with TUP_RELAY_ALLOWED_HOSTS.
ALLOWED_HOSTS = default_allowed_hosts()


def server_options() -> dict:
    """uvicorn settings from the environment. Auto-reload only with TUP_RELAY_DEV=1."""
    port = (os.getenv("TUP_RELAY_PORT") or os.getenv("PORT") or str(DEFAULT_PORT)).strip()
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"invalid port {port!r}: set TUP_RELAY_PORT to a number from 1 to 65535")
    return {
        "host": os.getenv("TUP_RELAY_HOST", "").strip() or "127.0.0.1",
        "port": int(port),
        "reload": os.getenv("TUP_RELAY_DEV", "").strip().lower() in ("1", "true", "yes"),
        "timeout_graceful_shutdown": SHUTDOWN_GRACE,
    }


def data_dir() -> Path:
    """Folder for the relay's state: $TUP_RELAY_DATA_DIR, or ~/.tup-relay."""
    configured = os.getenv("TUP_RELAY_DATA_DIR")
    return Path(configured) if configured else Path.home() / ".tup-relay"


def blob_dir() -> Path:
    """Folder for files in transit: $TUP_RELAY_BLOB_DIR, or blobs/ in the data folder."""
    configured = os.getenv("TUP_RELAY_BLOB_DIR")
    path = Path(configured) if configured else data_dir() / "blobs"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


# ---------------------------------------------------------------------- state on disk

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS roles (
           session_id TEXT NOT NULL, role TEXT NOT NULL,
           public_key TEXT NOT NULL, token_sha256 TEXT NOT NULL,
           PRIMARY KEY (session_id, role))""",
    """CREATE TABLE IF NOT EXISTS intents (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           session_id TEXT NOT NULL, role TEXT NOT NULL, body TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS intents_by_role ON intents (session_id, role, id)",
    """CREATE TABLE IF NOT EXISTS blobs (
           blob_id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
           sender_role TEXT NOT NULL, receiver_role TEXT NOT NULL,
           sha256 TEXT NOT NULL, size INTEGER NOT NULL, expires_at REAL NOT NULL)""",
)
_DB: Optional[sqlite3.Connection] = None


def open_database(path: Path, timeout: float = 1.0) -> sqlite3.Connection:
    """
    Opens or creates the relay database and locks it for this process, so a second relay
    on the same folder fails here instead of serving its own copy of the state.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(path, timeout=timeout, isolation_level=None)  # transactions are explicit
    try:
        db.execute("PRAGMA locking_mode = EXCLUSIVE")
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = NORMAL")  # survives a crash of the relay, not of the OS
        db.execute("BEGIN EXCLUSIVE")              # takes the lock now; it is kept until close
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"{path} was written by a newer relay (schema {version}).")
        for statement in _SCHEMA:
            db.execute(statement)
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        db.execute("COMMIT")
    except sqlite3.OperationalError as e:
        db.close()
        if "locked" in str(e):
            raise RuntimeError(f"Another relay is using {path.parent}. Stop it, or set "
                               f"TUP_RELAY_DATA_DIR to another folder.") from e
        raise
    except BaseException:
        db.close()
        raise
    return db


def _store() -> sqlite3.Connection:
    """The relay database. On first use it is opened and the in-memory state is loaded from it."""
    global _DB
    if _DB is None:
        db = open_database(data_dir() / "relay.db")
        try:
            _load_state(db)
        except BaseException:
            db.close()
            raise
        _DB = db
    return _DB


@contextmanager
def _transaction():
    """BEGIN ... COMMIT on the relay database, or ROLLBACK if the block fails."""
    db = _store()
    db.execute("BEGIN")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


def _load_state(db: sqlite3.Connection) -> None:
    """Rebuilds roles, tokens and files from the database, and deletes files nobody can claim."""
    SESSIONS.clear()
    TOKENS.clear()
    BLOBS.clear()
    for session_id, role, public_key, token_sha256 in db.execute(
            "SELECT session_id, role, public_key, token_sha256 FROM roles").fetchall():
        SESSIONS.setdefault(session_id, {})[role] = RoleState(public_key, token_sha256,
                                                             PendingQueue(session_id, role))
        TOKENS[token_sha256] = (session_id, role)
    folder, now = blob_dir(), time.time()
    for blob_id, session_id, sender, receiver, digest, size, expires_at in db.execute(
            "SELECT blob_id, session_id, sender_role, receiver_role, sha256, size, expires_at "
            "FROM blobs").fetchall():
        path = folder / blob_id
        if expires_at >= now and path.is_file() and path.stat().st_size == size:
            BLOBS[blob_id] = Blob(session_id, sender, receiver, digest, size, path, expires_at, True)
        else:
            db.execute("DELETE FROM blobs WHERE blob_id = ?", (blob_id,))
            path.unlink(missing_ok=True)
    for path in folder.iterdir():  # uploads that never finished
        if _BLOB_ID_RE.fullmatch(path.name) and path.name not in BLOBS:
            path.unlink(missing_ok=True)


def close_store() -> None:
    """
    Closes the database and forgets the in-memory state, as a restart does: the next
    request loads it from disk again. Streams that are open end.
    """
    global _DB
    for roles in SESSIONS.values():
        for state in roles.values():
            state.queue.stop()
    for table in (SESSIONS, TOKENS, CHALLENGES, BLOBS, _BUCKETS):
        table.clear()
    if _DB is not None:
        _DB.close()
        _DB = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _store()  # fail at startup if the data folder is unusable or another relay holds it
    logger.info(f"Relay state kept in {data_dir()}")
    yield
    close_store()


app = FastAPI(title="TUP Relay", version=__version__, lifespan=lifespan)


def _host_name(value: str) -> str:
    """'relay.example.com:443' -> 'relay.example.com'; '[::1]:8765' -> '::1'."""
    value = value.strip().lower()
    if value.startswith("["):
        return value[1:value.find("]")] if "]" in value else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


@app.middleware("http")
async def dns_rebinding_protection(request: Request, call_next):
    """
    Middleware validating Host and Origin headers to prevent DNS Rebinding.
    """
    host_header = request.headers.get("host")
    if not host_header:
        return Response("Bad Request: Missing Host header", status_code=status.HTTP_400_BAD_REQUEST)

    if _host_name(host_header) not in ALLOWED_HOSTS:
        logger.warning(f"Blocked request with untrusted Host: {host_header}")
        return Response("Forbidden: Untrusted Host", status_code=status.HTTP_403_FORBIDDEN)

    # Validate Origin header if present (browser requests)
    origin_header = request.headers.get("origin")
    if origin_header:
        try:
            origin_host = urlparse(origin_header).hostname or ""
        except ValueError:
            return Response("Bad Request: Invalid Origin header", status_code=status.HTTP_400_BAD_REQUEST)
        if origin_host not in ALLOWED_HOSTS:
            logger.warning(f"Blocked request with untrusted Origin: {origin_header}")
            return Response("Forbidden: Untrusted Origin", status_code=status.HTTP_403_FORBIDDEN)

    return await call_next(request)


class PendingQueue:
    """
    The intents waiting for one role, in arrival order, kept in the database. Only the
    signal that wakes up the role's stream lives in memory.
    """

    def __init__(self, session_id: str, role: str):
        self.session_id = session_id
        self.role = role
        self._ready = asyncio.Event()
        self._stopped = False
        self._reader = 0  # number of the newest stream; older streams end

    def qsize(self) -> int:
        return _store().execute("SELECT COUNT(*) FROM intents WHERE session_id = ? AND role = ?",
                                (self.session_id, self.role)).fetchone()[0]

    def empty(self) -> bool:
        return self.qsize() == 0

    def put_nowait(self, intent: dict) -> None:
        if self.qsize() >= MAX_QUEUE:
            raise asyncio.QueueFull
        _store().execute("INSERT INTO intents (session_id, role, body) VALUES (?, ?, ?)",
                         (self.session_id, self.role, json.dumps(intent)))
        self._ready.set()

    def _pop(self) -> Optional[tuple[int, str]]:
        """Removes the oldest intent and returns (id, JSON text), or None."""
        db = _store()
        row = db.execute("SELECT id, body FROM intents WHERE session_id = ? AND role = ? "
                         "ORDER BY id LIMIT 1", (self.session_id, self.role)).fetchone()
        if row is None:
            return None
        db.execute("DELETE FROM intents WHERE id = ?", (row[0],))
        return row

    def _first_after(self, after: int) -> Optional[tuple[int, str]]:
        """(id, JSON text) of the oldest intent after id `after`, left in the database."""
        return _store().execute("SELECT id, body FROM intents WHERE session_id = ? AND role = ? AND id > ? "
                                "ORDER BY id LIMIT 1", (self.session_id, self.role, after)).fetchone()

    def confirm(self, up_to: int) -> None:
        """Deletes the intents up to id `up_to`: the role confirmed that it received them."""
        _store().execute("DELETE FROM intents WHERE session_id = ? AND role = ? AND id <= ?",
                         (self.session_id, self.role, up_to))

    def get_nowait(self) -> dict:
        row = self._pop()
        if row is None:
            raise asyncio.QueueEmpty
        return json.loads(row[1])

    def new_reader(self) -> int:
        """Called when a stream opens: ends the previous stream and returns this one's number."""
        self._reader += 1
        self._ready.set()  # wakes up the previous stream, which then sees it is not the newest
        return self._reader

    async def next_line(self, timeout: Optional[float], reader: int, after: Optional[int] = None):
        """
        The oldest intent as (id, JSON text), waiting for one if needed. Without `after`
        the intent is removed; with it (a stream with acknowledgements), this is the oldest
        intent after id `after`, and it stays until confirm(). Returns None after `timeout`
        seconds without one (None: wait forever), and _STOP once the queue is stopped or a
        stream newer than `reader` opened.
        """
        while not self._stopped and reader == self._reader:
            row = self._pop() if after is None else self._first_after(after)
            if row is not None:
                return row
            self._ready.clear()
            try:
                async with asyncio.timeout(timeout):  # no extra task: the stream wakes up at once
                    await self._ready.wait()
            except TimeoutError:
                return None
        return _STOP

    def stop(self) -> None:
        """Ends the streams reading this queue. The intents stay for the role's next token."""
        self._stopped = True
        self._ready.set()


@dataclass
class RoleState:
    public_key: str        # Ed25519 key the role was registered with (hex, lower case)
    token_sha256: str      # SHA-256 of the current bearer token; the token itself is not kept
    queue: PendingQueue    # intents waiting for this role


@dataclass
class Blob:
    session_id: str
    sender_role: str
    receiver_role: str
    sha256: str
    size: int
    path: Path
    expires_at: float       # time.time() after which a file nobody downloaded is deleted
    complete: bool = False  # True once the upload ended and matched sha256 and size


SESSIONS: dict[str, dict[str, RoleState]] = {}    # session_id -> role -> state
TOKENS: dict[str, tuple[str, str]] = {}           # SHA-256 of a token -> (session_id, role)
CHALLENGES: dict[str, tuple[str, float]] = {}     # challenge -> (session_id, expires_at); not on disk
BLOBS: dict[str, Blob] = {}                       # blob_id -> file waiting for its receiver
_BUCKETS: dict[tuple[str, str], tuple[float, float]] = {}  # (session_id, role) -> (requests left, when)
SESSION_LOCK = asyncio.Lock()
_STOP = object()         # what PendingQueue.next_line returns once its stream must end
_clock = time.monotonic  # clock of the rate limit


def _drop_blob(blob_id: str) -> None:
    """Forgets a file and deletes it from the database and the disk."""
    blob = BLOBS.pop(blob_id, None)
    if blob is not None:
        _store().execute("DELETE FROM blobs WHERE blob_id = ?", (blob_id,))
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


def _token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _spend_request(session_id: str, role: str) -> float:
    """
    Token bucket of the token's role: takes one request and returns 0, or returns how
    many seconds to wait. Keyed by role, so a new token does not refill it.
    """
    if RATE_LIMIT <= 0:
        return 0.0
    rate, burst, now = RATE_LIMIT / 60.0, float(max(1, RATE_BURST)), _clock()
    left, last = _BUCKETS.get((session_id, role), (burst, now))
    left = min(burst, left + (now - last) * rate)
    if left >= 1.0:
        _BUCKETS[(session_id, role)] = (left - 1.0, now)
        return 0.0
    _BUCKETS[(session_id, role)] = (left, now)
    return (1.0 - left) / rate


def _authenticate(session_id: str, authorization: Optional[str]) -> tuple[str, RoleState]:
    """Returns (role, state) of the bearer token's owner in this session, within its rate limit."""
    token = _bearer_token(authorization)
    if token is None:
        raise HTTPException(status_code=401,
                            detail="Missing 'Authorization: Bearer <token>' header.",
                            headers={"WWW-Authenticate": "Bearer"})
    _store()
    digest = _token_sha256(token)
    entry = TOKENS.get(digest)
    if entry is None or entry[0] != session_id:
        raise HTTPException(status_code=403, detail="Forbidden: invalid session token.")
    state = SESSIONS.get(session_id, {}).get(entry[1])
    if state is None or not secrets.compare_digest(state.token_sha256, digest):
        raise HTTPException(status_code=403, detail="Forbidden: invalid session token.")
    wait = _spend_request(session_id, entry[1])
    if wait > 0:
        seconds = max(1, math.ceil(wait))
        raise HTTPException(status_code=429,
                            detail=f"Too many requests with this token; retry in {seconds} s.",
                            headers={"Retry-After": str(seconds)})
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
        db = _store()
        roles = SESSIONS.setdefault(session_id, {})
        state = roles.get(body.role)
        if state is not None and not secrets.compare_digest(state.public_key, key):
            raise HTTPException(
                status_code=409,
                detail=f"Role '{body.role}' is already registered in this session with another key.")
        token = secrets.token_hex(32)
        digest = _token_sha256(token)
        if state is None:
            with _transaction():
                # Whatever an earlier holder of this role left behind never reaches the new key
                db.execute("DELETE FROM intents WHERE session_id = ? AND role = ?", (session_id, body.role))
                db.execute("INSERT OR REPLACE INTO roles (session_id, role, public_key, token_sha256) "
                           "VALUES (?, ?, ?, ?)", (session_id, body.role, key, digest))
            roles[body.role] = RoleState(key, digest, PendingQueue(session_id, body.role))
        else:
            # Same key again (e.g. the agent restarted): rotate the token and end the stream that
            # used the old one. The pending intents stay in the database for the new token.
            db.execute("UPDATE roles SET token_sha256 = ? WHERE session_id = ? AND role = ?",
                       (digest, session_id, body.role))
            TOKENS.pop(state.token_sha256, None)
            state.queue.stop()
            state.token_sha256, state.queue = digest, PendingQueue(session_id, body.role)
        TOKENS[digest] = (session_id, body.role)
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

    now = time.time()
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

    async with SESSION_LOCK:
        if BLOBS.get(blob_id) is not blob:  # the sender or the receiver cleared its role meanwhile
            blob.path.unlink(missing_ok=True)
            raise HTTPException(status_code=404, detail="The sender or the receiver left the session.")
        _store().execute(
            "INSERT INTO blobs (blob_id, session_id, sender_role, receiver_role, sha256, size, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (blob_id, session_id, sender_role, receiver_role, digest, size, blob.expires_at))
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
        _prune_blobs(time.time())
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
async def stream_intents(session_id: str, authorization: Optional[str] = Header(default=None),
                         ack: bool = False, after: int = 0):
    """
    Streams (NDJSON) the intents queued for the authenticated role, and an empty line
    every KEEPALIVE seconds without any. The stream ends when the role re-registers,
    clears itself or opens another stream.

    Without `ack`, every line is an intent, deleted as it is written. With `ack=true`
    (answered with the header X-TUP-Ack: 1), every line is {"id": n, "message": intent}
    and the intent stays until the role confirms it, with POST /ack or with `after` when
    it opens its next stream; this stream starts after id `after`.
    """
    role, state = _authenticate(session_id, authorization)
    if after < 0:
        raise HTTPException(status_code=400, detail="after must be 0 or more.")
    queue = state.queue
    if ack and after:
        queue.confirm(after)
    reader = queue.new_reader()  # the role's previous stream, if any, ends here
    logger.info(f"Session {session_id}: client connected to stream as role '{role}'"
                + (" with acknowledgements" if ack else ""))

    async def event_generator():
        cursor = after  # with acknowledgements: the last intent this stream sent
        try:
            while True:
                row = await queue.next_line(KEEPALIVE if KEEPALIVE > 0 else None, reader,
                                            cursor if ack else None)
                if row is _STOP:
                    return
                if row is None:
                    yield "\n"
                elif ack:
                    cursor = row[0]
                    yield f'{{"id": {row[0]}, "message": {row[1]}}}\n'
                else:
                    yield row[1] + "\n"
        finally:
            logger.info(f"Session {session_id}: stream for role '{role}' closed")

    return StreamingResponse(event_generator(), media_type="application/x-ndjson",
                             headers={"X-TUP-Ack": "1"} if ack else None)


@app.post("/session/{session_id}/ack")
async def confirm_intents(session_id: str, up_to: int, authorization: Optional[str] = Header(default=None)):
    """
    Confirms that the authenticated role received its intents up to id `up_to`, from a
    stream opened with ack=true. The relay deletes them.
    """
    role, state = _authenticate(session_id, authorization)
    if up_to < 0:
        raise HTTPException(status_code=400, detail="up_to must be 0 or more.")
    state.queue.confirm(up_to)
    return {"pending_messages": state.queue.qsize()}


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
        with _transaction() as db:
            db.execute("DELETE FROM roles WHERE session_id = ? AND role = ?", (session_id, role))
            db.execute("DELETE FROM intents WHERE session_id = ? AND role = ?", (session_id, role))
        roles = SESSIONS.get(session_id, {})
        roles.pop(role, None)
        TOKENS.pop(state.token_sha256, None)
        _BUCKETS.pop((session_id, role), None)
        state.queue.stop()
        for blob_id in [i for i, b in BLOBS.items()
                        if b.session_id == session_id and role in (b.sender_role, b.receiver_role)]:
            _drop_blob(blob_id)
        if not roles:
            SESSIONS.pop(session_id, None)
    logger.info(f"Session {session_id}: role '{role}' cleared")
    return {"status": "cleared", "session_id": session_id, "role": role}


def main() -> None:
    import uvicorn
    try:
        options = server_options()
    except ValueError as e:
        sys.exit(f"tup-relay: {e}")
    # app_dir lets the reloader import the package from any working directory
    uvicorn.run("tup_mcp_server.relay:app", app_dir=str(Path(__file__).resolve().parent.parent), **options)


if __name__ == "__main__":
    main()
