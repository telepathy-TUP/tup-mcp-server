"""
Wire rules shared by the TUP MCP server and the relay.

Kept free of heavy imports: the relay needs only `cryptography`, not tup-trust.

- Names (session ids, roles, agent ids) are restricted to [A-Za-z0-9_-], 1..64 chars,
  starting with a letter or digit. Agent ids become folder names, so this also blocks
  path traversal ("../x") and Windows device names (CON, NUL, COM1...).
- Relay registration: the agent signs, with its Ed25519 key, a one-time challenge
  issued by the relay. The signed bytes are domain-separated and length-prefixed,
  so they can never be confused with a signed intent.
"""

import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REGISTER_DOMAIN = b"TUP-RELAY-REGISTER-v1\x00"

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_RESERVED = (
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def valid_name(name: object) -> bool:
    """True if `name` is usable as a session id, role or agent id."""
    return (
        isinstance(name, str)
        and _NAME_RE.fullmatch(name) is not None
        and name.upper() not in _RESERVED
    )


def normalize_public_key(public_key_hex: object) -> str:
    """Lower-case hex of a 32-byte Ed25519 public key. Raises ValueError otherwise."""
    if not isinstance(public_key_hex, str):
        raise ValueError("public key must be a hex string")
    key = public_key_hex.strip().lower()
    if len(key) != 64:
        raise ValueError("Ed25519 public key must be 64 hex characters")
    bytes.fromhex(key)
    return key


def _lp(data: bytes) -> bytes:
    """4-byte big-endian length prefix: unambiguous concatenation of fields."""
    return len(data).to_bytes(4, "big") + data


def registration_message(session_id: str, role: str, challenge: str) -> bytes:
    """Bytes an agent signs to register `role` in `session_id` with the relay."""
    return (
        REGISTER_DOMAIN
        + _lp(session_id.encode("utf-8"))
        + _lp(role.encode("utf-8"))
        + _lp(challenge.encode("utf-8"))
    )


def verify_registration(public_key_hex: str, signature_hex: str,
                        session_id: str, role: str, challenge: str) -> bool:
    """True only if `signature_hex` is a valid Ed25519 signature of the registration message."""
    try:
        key = bytes.fromhex(normalize_public_key(public_key_hex))
        signature = bytes.fromhex(signature_hex)
        if len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(key).verify(
            signature, registration_message(session_id, role, challenge))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False
