"""
Identity, Ed25519 signatures and audit log of a TUP-MCP agent.

Uses tup-trust, the security core of TUP (the tup-trust/ folder of this repository,
extracted from tup-telepathy 3.0 with the same formats):
- tup_trust.CryptoSigner: Ed25519 with the key PINNED per sender, anti-replay
  (nonce + time window) persisted on disk, signed recipient, and a revocation list
  that fails closed.
- tup_trust.HashChainLog: JSONL log chained with SHA-256 whose records are signed
  with the agent's key.
The formats are described in spec/FORMAT.md, and tup-verify checks them independently.

Each agent (its role name) has its own folder, <TUP_MCP_HOME>/agents/<agent_id>/
(TUP_MCP_HOME defaults to ~/.tup-mcp):
  keys/              private and public key, seen nonces, revocations (CryptoSigner)
  trusted_keys.json  pinned public keys of partner agents: {agent_id: [hex, ...]}
  audit.jsonl        signed hash chain of every intent sent, received or rejected
  outbox/            files the agent may send (see tup_messages)
  inbox/<session>/   received files, kept only if they match the signed SHA-256

Partner keys are pinned only from the command line (tup-mcp-server trust ...),
never from an MCP tool: an incoming message cannot talk the model into trusting a key.
"""

from __future__ import annotations

import json
import logging
import math
import numbers
import os
import re
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import tup_wire


def mcp_home() -> Path:
    """Root folder of agent identities: $TUP_MCP_HOME or ~/.tup-mcp."""
    return Path(os.environ.get("TUP_MCP_HOME") or (Path.home() / ".tup-mcp"))


try:
    from tup_trust import CryptoSigner, HashChainLog, SignedMessage
except ImportError as exc:  # fail closed: never fall back to unsigned intents
    raise ImportError(
        "tup-mcp-server needs the package tup-trust for Ed25519 signatures and the audit "
        "log. It is not on PyPI yet: install it from the tup-trust folder of this "
        "repository first (pip install ./tup-trust)."
    ) from exc

logger = logging.getLogger("tup-mcp-server.security")

MAX_VECTOR_DIMENSIONS = 4096
SPEC_FIELDS = {"operation", "direction", "cardinality", "output_dimensions"}
_MAX_REASON = 200

# Signed payload: session_id, action_spec and vector are always there; text and
# attachments are optional. Anything else is rejected (fail closed).
PAYLOAD_FIELDS = {"session_id", "action_spec", "vector", "text", "attachments"}
ATTACHMENT_FIELDS = {"blob_id", "name", "bytes", "sha256"}
MAX_TEXT_BYTES = 32 * 1024          # inline text, UTF-8; larger content goes as a file
MAX_ATTACHMENTS = 10                # files per message
MAX_FILE_BYTES = int(os.getenv("TUP_MAX_FILE_BYTES", str(50 * 1024 * 1024)))
MAX_FILE_NAME = 255
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_BLOB_ID_RE = re.compile(r"[0-9a-f]{32}")


def _check_attachment(item: Any) -> Optional[str]:
    if not isinstance(item, dict) or set(item) != ATTACHMENT_FIELDS:
        return "invalid attachment: it must have exactly blob_id, name, bytes and sha256"
    if not isinstance(item["blob_id"], str) or not _BLOB_ID_RE.fullmatch(item["blob_id"]):
        return "invalid attachment: bad blob_id"
    if not isinstance(item["sha256"], str) or not _SHA256_RE.fullmatch(item["sha256"]):
        return "invalid attachment: bad sha256"
    name = item["name"]
    if not isinstance(name, str) or not 1 <= len(name) <= MAX_FILE_NAME:
        return "invalid attachment: bad name"
    size = item["bytes"]
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_FILE_BYTES:
        return f"invalid attachment: size must be 0..{MAX_FILE_BYTES} bytes"
    return None


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_vector(vector: Any) -> list[float]:
    """Returns the vector as Python floats (what gets signed): 1..4096 finite numbers."""
    if isinstance(vector, (str, bytes, dict)) or not hasattr(vector, "__iter__"):
        raise ValueError("vector must be a list of numbers")
    values = list(vector)
    if not 1 <= len(values) <= MAX_VECTOR_DIMENSIONS:
        raise ValueError(f"vector must have between 1 and {MAX_VECTOR_DIMENSIONS} values")
    out = []
    for x in values:
        if isinstance(x, bool) or not isinstance(x, numbers.Real):
            raise ValueError("vector values must be numbers")
        x = float(x)
        if not math.isfinite(x):
            raise ValueError("vector values must be finite (no NaN or infinity)")
        out.append(x)
    return out


def check_payload(payload: Any, session_id: str) -> Optional[str]:
    """Why a correctly signed payload is still unusable, or None if it is fine."""
    if not isinstance(payload, dict):
        return "payload is not a JSON object"
    unknown = set(payload) - PAYLOAD_FIELDS
    if unknown:
        return f"unknown payload fields: {', '.join(sorted(str(k)[:32] for k in unknown)[:5])}"
    if payload.get("session_id") != session_id:
        return f"intent belongs to another session ({str(payload.get('session_id'))[:64]!r})"
    spec = payload.get("action_spec")
    if not isinstance(spec, dict) or set(spec) != SPEC_FIELDS:
        return "invalid action_spec"
    if not isinstance(spec["operation"], str) or not isinstance(spec["direction"], str):
        return "invalid action_spec"
    for field in ("cardinality", "output_dimensions"):
        if isinstance(spec[field], bool) or not isinstance(spec[field], int):
            return "invalid action_spec"
    if not isinstance(payload.get("vector"), list):
        return "invalid vector: not a list"
    try:
        normalize_vector(payload["vector"])
    except ValueError as e:
        return f"invalid vector: {e}"
    if "text" in payload:
        text = payload["text"]
        if not isinstance(text, str):
            return "invalid text: not a string"
        if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            return f"invalid text: longer than {MAX_TEXT_BYTES} bytes"
    if "attachments" in payload:
        attachments = payload["attachments"]
        if not isinstance(attachments, list) or len(attachments) > MAX_ATTACHMENTS:
            return f"invalid attachments: a list of at most {MAX_ATTACHMENTS} files"
        for item in attachments:
            problem = _check_attachment(item)
            if problem:
                return problem
    return None


class AgentSecurity:
    """Keys, pinned partners and audit log of ONE agent identity (its role name)."""

    def __init__(self, agent_id: str, home: Optional[Path] = None):
        if not tup_wire.valid_name(agent_id):
            raise ValueError(f"invalid agent id {agent_id!r}: use 1-64 letters, digits, '_' or '-'")
        self.agent_id = agent_id
        self.dir = Path(home or mcp_home()) / "agents" / agent_id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.trusted_path = self.dir / "trusted_keys.json"
        self.audit_path = self.dir / "audit.jsonl"
        self._lock = threading.Lock()

        self.signer = CryptoSigner(keys_dir=str(self.dir / "keys"), sender_id=agent_id)
        if not self.signer.initialize():
            raise RuntimeError("could not create or load the Ed25519 keys (is 'cryptography' installed?)")
        for peer_id, keys in self._read_trusted().items():
            for key in keys:
                self.signer.register_trusted_key(peer_id, key)
        self.audit = HashChainLog(str(self.audit_path),
                                  signing_key=self.signer.key_manager.private_key)

    @property
    def public_key(self) -> str:
        return self.signer.get_public_key()

    def close(self) -> None:
        """Releases the open anti-replay file (needed to delete the folder on Windows)."""
        self.signer.replay_guard.close()

    # ------------------------------------------------------------------ trust (CLI only)

    def _read_trusted(self) -> dict[str, list[str]]:
        if not self.trusted_path.exists():
            return {}
        try:
            data = json.loads(self.trusted_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise ValueError(f"cannot read {self.trusted_path.name}: {e}") from e
        if not isinstance(data, dict) or not all(isinstance(v, list) for v in data.values()):
            raise ValueError(f"{self.trusted_path.name} must map agent ids to lists of public keys")
        return {str(k): [str(x) for x in v] for k, v in data.items()}

    def _write_trusted(self, data: dict[str, list[str]]) -> None:
        tmp = self.trusted_path.with_name(self.trusted_path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.trusted_path)

    def trusted_peers(self) -> dict[str, list[str]]:
        return self._read_trusted()

    def trust(self, peer_id: str, public_key_hex: str) -> str:
        """Pins `public_key_hex` as a key of `peer_id`. Returns the normalized key."""
        if not tup_wire.valid_name(peer_id):
            raise ValueError(f"invalid agent id {peer_id!r}")
        if peer_id == self.agent_id:
            raise ValueError("an agent does not need to pin its own key")
        key = tup_wire.normalize_public_key(public_key_hex)
        with self._lock:
            self.signer.register_trusted_key(peer_id, key)
            data = self._read_trusted()
            keys = data.setdefault(peer_id, [])
            if key not in keys:
                keys.append(key)
                self._write_trusted(data)
                self.record("trust", peer=peer_id, public_key=key)
        return key

    def revoke(self, public_key_hex: str, reason: str) -> str:
        """Revokes a key on this machine: intents signed with it are rejected from now on."""
        key = tup_wire.normalize_public_key(public_key_hex)
        self.signer.revoke_key(key, reason)
        self.record("revoke", public_key=key, reason=reason[:_MAX_REASON])
        return key

    def is_pinned(self, peer_id: str) -> bool:
        """True if `peer_id` has at least one pinned key that is not revoked."""
        return any(self.signer.is_trusted_key(k, peer_id)
                   for k in self._read_trusted().get(peer_id, []))

    # ------------------------------------------------------------------ intents

    def sign_intent(self, session_id: str, recipient: str, action_spec: dict, vector: list[float],
                    text: Optional[str] = None, attachments: Optional[list[dict]] = None) -> dict:
        """
        Signs the whole intent for `recipient`: session, action spec, vector and, when
        given, the inline text and the name, size and SHA-256 of every attached file.
        """
        payload = {"session_id": session_id, "action_spec": action_spec, "vector": vector}
        if text is not None:
            payload["text"] = text
        if attachments is not None:
            payload["attachments"] = attachments
        return self.signer.sign(payload, recipient=recipient).to_dict()

    def open_intent(self, session_id: str, expected_sender: str,
                    data: Any) -> tuple[Optional[dict], Optional[str]]:
        """
        Verifies an incoming signed intent: signed with the key pinned for
        `expected_sender`, addressed to this agent, never seen before, for this session
        and well formed. Returns (payload, None) if accepted, or (None, reason).
        """
        if not isinstance(data, dict):
            return None, "not a JSON object"
        try:
            message = SignedMessage.from_dict(data)
        except TypeError as e:
            return None, f"malformed signed message: {e}"[:_MAX_REASON]
        if not self.signer.verify(message, expected_sender=expected_sender,
                                  expected_recipient=self.agent_id):
            return None, (self.signer.last_verify_error or "signature verification failed")[:_MAX_REASON]
        problem = check_payload(message.payload, session_id)
        if problem:
            return None, problem
        return message.payload, None

    # ------------------------------------------------------------------ audit log

    def record(self, event: str, **fields: Any) -> dict:
        """Appends a signed, hash-chained record to the audit log and returns it."""
        return self.audit.append({"event": event, "at": _utcnow(), "agent": self.agent_id, **fields})

    def audit_head(self) -> dict:
        """{'count', 'hash'} of the last record: save it elsewhere to detect truncation."""
        return self.audit.head()

    def verify_audit(self, expected_head: Optional[str] = None) -> tuple[bool, int, Optional[str]]:
        """Checks every link and every Ed25519 signature of the audit log."""
        if not self.audit_path.exists():
            if expected_head:
                return False, 0, "the audit log does not exist"
            return True, 0, None
        return HashChainLog.verify(str(self.audit_path), expected_head=expected_head,
                                   public_key_hex=self.public_key)

    # ------------------------------------------------------------------ relay

    def sign_registration(self, session_id: str, role: str, challenge: str) -> dict:
        """Body of POST /session/{id}/register: proves possession of this agent's key."""
        signed = tup_wire.registration_message(session_id, role, challenge)
        return {"role": role, "public_key": self.public_key, "challenge": challenge,
                "signature": self.signer.key_manager.private_key.sign(signed).hex()}


_AGENTS: dict[str, AgentSecurity] = {}
_AGENTS_LOCK = threading.Lock()


def get_agent(agent_id: str) -> AgentSecurity:
    """AgentSecurity of `agent_id` under the current TUP_MCP_HOME (cached)."""
    home = mcp_home()
    cache_key = f"{home}|{agent_id}"
    with _AGENTS_LOCK:
        agent = _AGENTS.get(cache_key)
        if agent is None:
            agent = AgentSecurity(agent_id, home)
            _AGENTS[cache_key] = agent
        return agent


def reset_agents() -> None:
    """Closes and forgets the cached agents (tests, or after changing TUP_MCP_HOME)."""
    with _AGENTS_LOCK:
        for agent in _AGENTS.values():
            agent.close()
        _AGENTS.clear()


def run_cli(args) -> int:
    """identity / trust / revoke / peers / verify-audit subcommands of tup-mcp-server."""
    try:
        agent = get_agent(args.agent_id)
        if args.command == "identity":
            print(f"{agent.agent_id} {agent.public_key}")
        elif args.command == "trust":
            key = agent.trust(args.peer_id, args.public_key)
            print(f"{agent.agent_id} now trusts {args.peer_id}: {key}")
        elif args.command == "revoke":
            key = agent.revoke(args.public_key, args.reason)
            print(f"{agent.agent_id} revoked {key}")
        elif args.command == "peers":
            peers = agent.trusted_peers()
            if not peers:
                print("(no pinned partners)")
            for peer_id, keys in sorted(peers.items()):
                for key in keys:
                    state = "revoked" if agent.signer.revocation_list.is_revoked(key) else "trusted"
                    print(f"{peer_id} {key} {state}")
        elif args.command == "verify-audit":
            ok, count, error = agent.verify_audit(args.expected_head)
            head = agent.audit_head()
            print(f"{'OK' if ok else 'BROKEN'}: {count} valid records; head {head['hash']}")
            if error:
                print(f"error: {error}")
            return 0 if ok else 1
        return 0
    except (ValueError, RuntimeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
