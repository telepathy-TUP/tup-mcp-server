"""
Builds spec/vectors.json, the test vectors of spec/FORMAT.md, with the reference
implementation (tup-trust) and fixed inputs. Ed25519 signatures are deterministic, so
running it again must give the same file; tup-trust's tests check exactly that.

    python spec/make_vectors.py            # rewrites spec/vectors.json
    python spec/make_vectors.py --check    # exit 1 if the file is out of date

The keys below are public test keys. Never use them for anything else.
"""

import hashlib
import json
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import tup_trust
from tup_trust import MSG_DOMAIN, HashChainLog, SignedMessage, compute_record_hash
from tup_trust.crypto import CryptoSigner

SPEC = Path(__file__).resolve().parent
sys.path.insert(0, str(SPEC.parent))  # tup_wire (relay registration) is in the tup_mcp_server package
from tup_mcp_server import tup_wire  # noqa: E402

SEEDS = {"alice": bytes(range(0, 32)), "bob": bytes(range(32, 64))}


def private_key(name):
    return Ed25519PrivateKey.from_private_bytes(SEEDS[name])


def public_hex(name):
    return private_key(name).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def message_form(value):
    """Canonical form of signed messages (FORMAT.md, section 2.1)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def record_form(value):
    """Canonical form of audit records (FORMAT.md, section 2.2)."""
    return json.dumps(value, sort_keys=True)


def signed_message(payload, recipient, nonce, timestamp):
    msg = SignedMessage(payload=payload, timestamp=timestamp, signature="",
                        public_key=public_hex("alice"), sender_id="alice", nonce=nonce,
                        recipient=recipient)
    signed = msg.get_signable_content()
    msg.signature = private_key("alice").sign(signed).hex()
    assert signed[:len(MSG_DOMAIN)] == MSG_DOMAIN
    return {
        "message": msg.to_dict(),
        "signed_text": signed[len(MSG_DOMAIN):].decode("utf-8"),
        "signed_bytes_hex": signed.hex(),
    }


def build_vectors():
    tricky = {
        "text": "ñ 👋   \"quote\" back\\slash /slash",
        "control": "\x00\x1f\x7f\n\t",
        "floats": [0.1, -2.5, 1e-07, 1e16, 1234567890123456.0, 5e-324,
                   1.7976931348623157e308, -0.0, 100.0],
        "ints": [0, -1, 9007199254740993, 12345678901234567890],
        "nested": {"b": True, "a": None, "é": "x", "Z": 1, "｡": "halfwidth stop",
                   "\U0001F600": "emoji key"},
        "empty": [{}, []],
    }

    payload = {
        "session_id": "s1",
        "action_spec": {"operation": "MESSAGE", "direction": "FORWARD",
                        "cardinality": 4, "output_dimensions": 4},
        "vector": [0.1, -0.25, 1e-07, 3.0],
        "text": "Hola, Bob 👋",
        "attachments": [{"blob_id": "0123456789abcdef0123456789abcdef", "name": "informe.pdf",
                         "bytes": 5, "sha256": hashlib.sha256(b"hello").hexdigest()}],
    }
    message = signed_message(payload, "bob", "00112233445566778899aabbccddeeff",
                             "2026-11-30T12:00:00.000000Z")
    no_recipient = signed_message({"x": 1}, "", "ffeeddccbbaa99887766554433221100",
                                  "2026-11-30T12:00:00.500000Z")

    wire = json.dumps(message["message"])
    records = [
        {"event": "trust", "at": "2026-11-30T11:59:00.000000Z", "agent": "bob",
         "peer": "alice", "public_key": public_hex("alice")},
        {"event": "received", "at": "2026-11-30T12:00:01.000000Z", "agent": "bob",
         "session_id": "s1", "sender": "alice", "message": message["message"]},
        {"event": "rejected", "at": "2026-11-30T12:00:02.000000Z", "agent": "bob",
         "session_id": "s1", "claimed_sender": "alice", "reason": "nonce repetido (replay)",
         "sha256": hashlib.sha256(wire.encode("utf-8")).hexdigest(), "size": len(wire)},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "audit.jsonl"
        log = HashChainLog(str(path), signing_key=private_key("bob"))
        entries = [log.append(r) for r in records]
        lines = path.read_text(encoding="utf-8").splitlines()
        head = log.head()
        assert HashChainLog.verify(str(path), public_key_hex=public_hex("bob"),
                                   expected_head=head["hash"]) == (True, 3, None)

    challenge = "c4a1e0f2b9d84f6a"
    registration = tup_wire.registration_message("s1", "alice", challenge)

    data, data_ts = b"contenido en reposo", "2026-11-30T12:00:03.000000Z"
    data_bytes = CryptoSigner._data_bytes(None, "alice", data_ts, data)

    return {
        "spec": "TUP signed message and audit log format, version 1 (spec/FORMAT.md)",
        "generated_by": f"spec/make_vectors.py with tup-trust {tup_trust.__version__}",
        "warning": "Public test keys: never use them for anything else.",
        "keys": {name: {"seed_hex": SEEDS[name].hex(), "public_key_hex": public_hex(name)}
                 for name in SEEDS},
        "canonical_json": {
            "value": tricky,
            "message_form": message_form(tricky),
            "record_form": record_form(tricky),
            "record_form_sha256": hashlib.sha256(record_form(tricky).encode("utf-8")).hexdigest(),
        },
        "signed_message": message,
        "signed_message_without_recipient": no_recipient,
        "audit_log": {
            "writer": "bob",
            "lines": lines,
            "records": [{"hash_input": record_form({k: v for k, v in e.items() if k not in ("hash", "sig")}),
                         "hash": e["hash"], "sig": e["sig"]} for e in entries],
            "head": head,
        },
        "relay_registration": {
            "session_id": "s1", "role": "alice", "challenge": challenge,
            "signed_bytes_hex": registration.hex(),
            "signature": private_key("alice").sign(registration).hex(),
        },
        "data_signature": {
            "sender_id": "alice", "timestamp": data_ts, "data_hex": data.hex(),
            "signed_bytes_hex": data_bytes.hex(),
            "signature": private_key("alice").sign(data_bytes).hex(),
        },
    }


def render(vectors):
    return json.dumps(vectors, indent=2, ensure_ascii=True) + "\n"


def main(argv):
    target = SPEC / "vectors.json"
    text = render(build_vectors())
    if "--check" in argv:
        same = target.exists() and target.read_text(encoding="utf-8") == text
        print("vectors.json is up to date" if same else "vectors.json is OUT OF DATE")
        return 0 if same else 1
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
