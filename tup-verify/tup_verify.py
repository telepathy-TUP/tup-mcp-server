#!/usr/bin/env python3
# Copyright 2026 Zhofri Guaman
# SPDX-License-Identifier: Apache-2.0
# The Ed25519 section below also carries the Revised BSD License of RFC 8032's code.
"""
tup-verify: independent verifier of TUP signed messages and audit logs.

It re-implements the checks of the specification (spec/FORMAT.md, version 1) with the
Python standard library and imports neither tup-trust nor TUP-MCP, so anyone can check a
log without installing TUP or trusting its authors. Ed25519 uses the `cryptography`
package when it is installed and otherwise a pure-Python implementation of RFC 8032
verification (slower: milliseconds per signature). Both apply the same strict rules.

    tup-verify log audit.jsonl --key WRITER_KEY [--head HASH] [--peers trusted_keys.json]
    tup-verify message signed.json --key SENDER_KEY [--sender ID] [--recipient ID]
    tup-verify selftest

A key is 64 hex characters or the path of a public_key.pem file. Exit status: 0 verified,
1 not verified, 2 bad usage or unreadable input. Add --json for machine-readable output.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import functools
import hashlib
import io
import json
import os
import re
import sys
from typing import Any, Optional

__version__ = "0.1.1"

GENESIS = "GENESIS"
MSG_DOMAIN = b"TUP-MSG-v1.2\x00"
LEGACY_HASH_LEN = 16
MESSAGE_FIELDS = ("payload", "timestamp", "signature", "public_key", "version",
                  "sender_id", "nonce", "recipient")
SIGNED_FIELDS = ("payload", "timestamp", "version", "sender_id", "public_key", "nonce")

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_INVALID_UTF8 = re.compile("[\udc80-\udcff]")  # bytes that were not UTF-8 (surrogateescape)
_SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")  # DER prefix of an Ed25519 public key


class InputError(Exception):
    """Unusable input: a bad key, a missing file, an unreadable peers file (exit status 2)."""


# ------------------------------------------------------------------ Ed25519 (RFC 8032)
#
# _recover_x, _decode_point, _add, _mul, _same_point and _BASE follow the Python illustration
# in RFC 8032, section 6 (S. Josefsson and I. Liusvaara), and the self-test uses its test
# vectors from section 7.1. Code taken from an RFC is a Code Component, used under the
# Revised BSD License of the IETF Trust:
#
#   Copyright (c) 2017 IETF Trust and the persons identified as authors of the code.
#   All rights reserved.
#
#   Redistribution and use in source and binary forms, with or without modification, are
#   permitted provided that the following conditions are met:
#
#   - Redistributions of source code must retain the above copyright notice, this list of
#     conditions and the following disclaimer.
#   - Redistributions in binary form must reproduce the above copyright notice, this list
#     of conditions and the following disclaimer in the documentation and/or other
#     materials provided with the distribution.
#   - Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific
#     contributors, may be used to endorse or promote products derived from this software
#     without specific prior written permission.
#
#   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
#   EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
#   MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
#   THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
#   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
#   OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
#   INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
#   LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
#   OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if x & 1 != sign:
        x = _P - x
    return x


@functools.lru_cache(maxsize=256)
def _decode_point(data: bytes):
    """Extended coordinates of a canonical point encoding, or None (RFC 8032, 5.1.3)."""
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * t1 * t2 * _D % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _same_point(p, q) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


_BASE = _decode_point((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))

try:
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoKey
except ImportError:  # the pure-Python code above is used instead
    _CryptoKey = None


def available_backends() -> list:
    return ["cryptography", "python"] if _CryptoKey is not None else ["python"]


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes,
                   backend: Optional[str] = None) -> bool:
    """Strict Ed25519 verification (FORMAT.md 3.4). Both backends give the same answer."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a = _decode_point(bytes(public_key))
    r = _decode_point(bytes(signature[:32]))
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= _L:  # non-canonical encodings and S >= L
        return False
    backend = backend or available_backends()[0]
    if backend == "cryptography":
        if _CryptoKey is None:
            raise InputError("the cryptography package is not installed")
        try:
            _CryptoKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), message)
            return True
        except _InvalidSignature:
            return False
    if backend != "python":
        raise InputError(f"unknown Ed25519 backend {backend!r}")
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    return _same_point(_mul(s, _BASE), _add(r, _mul(k, a)))


# ------------------------------------------------------------------ canonical JSON (FORMAT.md 2)

def _no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key[:40]!r}")
        obj[key] = value
    return obj


def _no_constant(name):
    raise ValueError(f"non-standard number {name}")


def parse_json(text: str) -> Any:
    """Strict JSON: duplicate keys, NaN and Infinity are errors."""
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)


def message_form(value: Any) -> str:
    """Canonical form of signed messages (FORMAT.md 2.1)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def record_form(value: Any) -> str:
    """Canonical form of audit records (FORMAT.md 2.2)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)


def record_hash(record: dict) -> str:
    """SHA-256 of a record without its hash and sig members (FORMAT.md 5.2)."""
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return hashlib.sha256(record_form(body).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ keys

def normalize_key(value: Any) -> str:
    """Canonical form of a public key: 64 lowercase hex characters. Raises ValueError."""
    if not isinstance(value, str) or not _HEX64.fullmatch(value.strip().lower()):
        raise ValueError("an Ed25519 public key is 64 hex characters")
    return value.strip().lower()


def load_key(value: str) -> str:
    """A key given as 64 hex characters, or as a file: public_key.pem or a text file with the hex."""
    try:
        return normalize_key(value)
    except ValueError:
        pass
    if not os.path.isfile(value):
        raise InputError(f"not a 64-character hex key, nor an existing file: {value[:80]!r}")
    try:
        with open(value, "r", encoding="ascii", errors="replace") as f:
            content = f.read().strip()
    except OSError as e:
        raise InputError(f"cannot read {value}: {e.strerror or e}") from e
    try:
        return normalize_key(content)
    except ValueError:
        pass
    match = re.search(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", content, re.S)
    if not match:
        raise InputError(f"{value}: neither a PEM public key nor a hex key")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except binascii.Error as e:
        raise InputError(f"{value}: bad PEM ({e})") from e
    if len(der) != 44 or not der.startswith(_SPKI_ED25519):
        raise InputError(f"{value}: not an Ed25519 public key")
    return der[len(_SPKI_ED25519):].hex()


def load_peers(path: str) -> dict:
    """TUP-MCP's trusted_keys.json: {"agent_id": ["public key hex", ...]}."""
    try:
        with open(path, encoding="utf-8") as f:
            data = parse_json(f.read())
    except (OSError, ValueError) as e:
        raise InputError(f"cannot read the peers file {path}: {e}") from e
    if not isinstance(data, dict) or not all(isinstance(v, list) for v in data.values()):
        raise InputError(f"{path} must map agent ids to lists of public keys")
    peers = {}
    for agent, keys in data.items():
        try:
            peers[agent] = {normalize_key(k) for k in keys}
        except ValueError as e:
            raise InputError(f"{path}: bad key for {agent!r}") from e
    return peers


# ------------------------------------------------------------------ signed messages (FORMAT.md 3)

def check_message(msg: Any, backend: Optional[str] = None) -> Optional[str]:
    """
    The offline checks of FORMAT.md 3.3: None if the message is well formed and signed with
    the key it names, otherwise the reason. Who holds that key is a separate question.
    """
    if not isinstance(msg, dict):
        return "the message is not a JSON object"
    missing = [name for name in MESSAGE_FIELDS if name not in msg]
    if missing:
        return f"missing members: {', '.join(missing)}"
    for name in MESSAGE_FIELDS[1:]:
        if not isinstance(msg[name], str):
            return f"member {name} is not a string"
    if not msg["sender_id"]:
        return "empty sender_id"
    try:
        key = normalize_key(msg["public_key"])
    except ValueError:
        return "public_key is not 64 hex characters"
    if not _HEX128.fullmatch(msg["signature"].lower()):
        return "signature is not 128 hex characters"
    content = {name: msg[name] for name in SIGNED_FIELDS}
    if msg["recipient"]:
        content["recipient"] = msg["recipient"]
    try:
        signed = MSG_DOMAIN + message_form(content).encode("utf-8")
    except (ValueError, RecursionError) as e:
        return f"the message cannot be serialized ({type(e).__name__})"
    if not ed25519_verify(bytes.fromhex(key), signed, bytes.fromhex(msg["signature"]), backend):
        return "invalid signature"
    return None


def check_recorded_message(record: dict, writer_key: Optional[str], peers: Optional[dict],
                           backend: Optional[str] = None):
    """
    (problem or None, pinned) for the signed message a TUP-MCP "sent" or "received" record
    keeps (FORMAT.md 6). `pinned` is True when its key is the writer's (--key) for a sent
    message, or the one --peers pins for the sender of a received message.
    """
    msg = record.get("message")
    problem = check_message(msg, backend)
    if problem:
        return problem, False
    key = normalize_key(msg["public_key"])
    agent = record.get("agent")
    if record.get("event") == "received":
        if msg["sender_id"] != record.get("sender"):
            return f"sender_id {msg['sender_id']!r} is not the record's sender", False
        if agent is not None and msg["recipient"] != agent:
            return f"addressed to {msg['recipient']!r}, not to the log's agent {agent!r}", False
        if peers is None:
            return None, False
        if key not in peers.get(msg["sender_id"], set()):
            return f"signed with a key that --peers does not pin for {msg['sender_id']!r}", False
        return None, True
    if agent is not None and msg["sender_id"] != agent:
        return f"a sent message signed as {msg['sender_id']!r}, not as the log's agent {agent!r}", False
    if msg["recipient"] != record.get("recipient"):
        return f"addressed to {msg['recipient']!r}, not to the record's recipient", False
    if writer_key is None:
        return None, False
    if key != writer_key:
        return "a sent message signed with a key other than the writer's (--key)", False
    return None, True


# ------------------------------------------------------------------ audit logs (FORMAT.md 5)

def verify_log(path: str, key: Optional[str] = None, head: Optional[str] = None,
               peers: Optional[dict] = None, backend: Optional[str] = None,
               check_messages: bool = True, allow_legacy: bool = True) -> dict:
    """
    Verifies an audit log as FORMAT.md 5.4 says, plus the signed messages that TUP-MCP's
    "sent" and "received" records keep (FORMAT.md 6) unless check_messages is False.
    `key` is the writer's public key in canonical hex. Raises InputError if the file
    cannot be read.
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise InputError(f"cannot read {path}: {e.strerror or e}") from e
    pub = bytes.fromhex(key) if key else None
    messages = {"checked": 0, "pinned": 0, "failed": 0, "first_failure": None}
    result = {"file": path, "ok": False, "chain_ok": False, "records": 0,
              "head": {"count": 0, "hash": GENESIS}, "error": None, "line": None,
              "signatures_checked": pub is not None, "head_checked": head is not None,
              "messages": messages}
    prev, count, seen_head = GENESIS, 0, head is None

    def broken(lineno: Optional[int], why: str) -> dict:
        result.update(records=count, head={"count": count, "hash": prev}, error=why, line=lineno)
        return result

    text = data.decode("utf-8", "surrogateescape")
    for lineno, line in enumerate(io.StringIO(text, newline=None), start=1):
        if not line.strip():
            continue
        if _INVALID_UTF8.search(line):
            return broken(lineno, "not valid UTF-8")
        try:
            record = parse_json(line)
        except (ValueError, RecursionError) as e:
            return broken(lineno, f"invalid JSON ({e})")
        if not isinstance(record, dict):
            return broken(lineno, "not a JSON object")
        stored = record.get("hash")
        if not isinstance(stored, str) or not stored:
            return broken(lineno, "no hash member")
        if record.get("prev_hash") != prev:
            return broken(lineno, "prev_hash does not link to the previous record")
        try:
            expected = record_hash(record)
        except (ValueError, RecursionError) as e:
            return broken(lineno, f"the record cannot be serialized ({type(e).__name__})")
        if len(stored) == LEGACY_HASH_LEN and allow_legacy and pub is None:
            expected = expected[:LEGACY_HASH_LEN]
        if stored != expected:
            return broken(lineno, "hash does not match: the record was altered")
        if pub is not None:
            sig = record.get("sig")
            if not (isinstance(sig, str) and _HEX128.fullmatch(sig.lower())
                    and ed25519_verify(pub, bytes.fromhex(stored), bytes.fromhex(sig), backend)):
                return broken(lineno, "signature missing or not made with the writer's key")
        if stored == head:
            seen_head = True
        prev, count = stored, count + 1
        if check_messages and record.get("event") in ("sent", "received"):
            problem, pinned = check_recorded_message(record, key, peers, backend)
            messages["checked"] += 1
            messages["pinned"] += int(pinned)
            if problem:
                messages["failed"] += 1
                if messages["first_failure"] is None:
                    messages["first_failure"] = {"line": lineno, "error": problem}

    result.update(records=count, head={"count": count, "hash": prev})
    if not seen_head:
        result["error"] = "the saved head is not in the chain: the log was truncated or rewritten"
        return result
    result["chain_ok"] = True
    if messages["failed"]:
        result.update(error=f"a recorded message does not verify: {messages['first_failure']['error']}",
                      line=messages["first_failure"]["line"])
        return result
    result["ok"] = True
    return result


def verify_message_file(path: str, key: Optional[str], peers: Optional[dict],
                        sender: Optional[str] = None, recipient: Optional[str] = None,
                        backend: Optional[str] = None) -> dict:
    """Checks one signed message and that its key is the given one, or pinned for its sender."""
    try:
        with open(path, encoding="utf-8") as f:
            msg = parse_json(f.read())
    except (OSError, ValueError) as e:
        raise InputError(f"cannot read the message {path}: {e}") from e
    result = {"file": path, "ok": False, "error": None}
    problem = check_message(msg, backend)
    if problem is None:
        result.update(sender_id=msg["sender_id"], recipient=msg["recipient"],
                      timestamp=msg["timestamp"], public_key=normalize_key(msg["public_key"]))
        if key is not None and result["public_key"] != key:
            problem = "signed with a key other than the one given with --key"
        elif key is None and result["public_key"] not in peers.get(msg["sender_id"], set()):
            problem = f"signed with a key that --peers does not pin for {msg['sender_id']!r}"
        elif sender is not None and msg["sender_id"] != sender:
            problem = f"sent by {msg['sender_id']!r}, not by {sender!r}"
        elif recipient is not None and msg["recipient"] != recipient:
            problem = f"addressed to {msg['recipient']!r}, not to {recipient!r}"
    result["ok"] = problem is None
    result["error"] = problem
    return result


# ------------------------------------------------------------------ self-test

# RFC 8032, section 7.1, tests 1 to 3: (public key, message, signature)
_RFC8032 = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]
# Record form of {"b": [1.0, 1e16, -0.0, 9007199254740993], "a": "ñ👋"} and its SHA-256 (FORMAT.md 2)
_CANONICAL = ('{"a": "\\u00f1\\ud83d\\udc4b", "b": [1.0, 1e+16, -0.0, 9007199254740993]}',
              "c70b4a8230bddf8a352aaa037d38ef09e546d13fc1a4d3a59fcf36e12a50f4a1")


def selftest() -> dict:
    """Checks this machine's Ed25519 backends and JSON encoder against known answers."""
    failures = []
    for backend in available_backends():
        for public, message, signature in _RFC8032:
            pk, msg, sig = bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature)
            if not ed25519_verify(pk, msg, sig, backend):
                failures.append(f"{backend}: RFC 8032 vector rejected")
            if ed25519_verify(pk, msg + b"x", sig, backend):
                failures.append(f"{backend}: altered message accepted")
            s = int.from_bytes(sig[32:], "little") + _L
            if s < 2 ** 256 and ed25519_verify(pk, msg, sig[:32] + s.to_bytes(32, "little"), backend):
                failures.append(f"{backend}: signature with S + L accepted")
    value = {"b": [1.0, 1e16, -0.0, 9007199254740993], "a": "ñ👋"}
    if record_form(value) != _CANONICAL[0]:
        failures.append("this Python serializes JSON differently from FORMAT.md section 2")
    elif hashlib.sha256(_CANONICAL[0].encode("ascii")).hexdigest() != _CANONICAL[1]:
        failures.append("SHA-256 gives an unexpected result")
    return {"ok": not failures, "backends": available_backends(), "failures": failures}


# ------------------------------------------------------------------ command line

def _short(h: str) -> str:
    return f"{h[:8]}…{h[-4:]}" if isinstance(h, str) and len(h) > 16 else str(h)


def _records(n: int) -> str:
    return f"{n} record" if n == 1 else f"{n} records"


def _print_log(result: dict, out) -> None:
    w = functools.partial(print, file=out)
    n = result["records"]
    w(f"log: {result['file']}")
    if result["chain_ok"]:
        w(f"chain: OK, {_records(n)}, every hash links to the previous one")
    else:
        where = f" at line {result['line']}" if result["line"] else ""
        w(f"chain: BROKEN{where}: {result['error']}")
        w(f"       valid before that point: {_records(n)}")
    if not result["signatures_checked"]:
        w("signatures: NOT CHECKED. Without --key, anyone who can edit the file can rebuild a "
          "consistent chain")
    elif not n:
        w("signatures: no valid record to check")
    elif result["chain_ok"]:
        w("signatures: every record is signed with the writer's key")
    else:
        w("signatures: every record before the break is signed with the writer's key")
    if result["head_checked"]:
        w("truncation: the saved head is in the chain" if result["chain_ok"] else
          "truncation: not decided (the chain is broken)")
    else:
        w("truncation: NOT CHECKED. Pass a head saved elsewhere with --head to detect deleted last records")
    label = "head" if result["chain_ok"] else "head of the valid part"
    w(f"{label}: count {result['head']['count']}, hash {result['head']['hash']}")
    m = result["messages"]
    valid = m["checked"] - m["failed"]
    if m["checked"]:
        state = "all with a valid signature" if not m["failed"] else f"{m['failed']} failed"
        w(f"messages: {m['checked']} kept in sent/received records, {state}")
        if m["first_failure"]:
            w(f"          first failure at line {m['first_failure']['line']}: {m['first_failure']['error']}")
        w(f"          signed with a key you gave (--key for sent, --peers for received): "
          f"{m['pinned']} of {valid}")
        if valid > m["pinned"]:
            w(f"          for the other {valid - m['pinned']}, the signature matches the key in the "
              "message, but nothing here says whose key that is")
    if not result["ok"]:
        w("RESULT: NOT VERIFIED")
        return
    # Exit code 0 means every check that ran passed; say plainly which ones did not run.
    gaps = [gap for gap, missing in (("no --key", not result["signatures_checked"]),
                                     ("no --head", not result["head_checked"]),
                                     ("messages with keys you did not give", valid > m["pinned"]))
            if missing]
    w(f"RESULT: VERIFIED IN PART ({', '.join(gaps)}: see above)" if gaps else "RESULT: VERIFIED")


def _print_message(result: dict, out) -> None:
    w = functools.partial(print, file=out)
    w(f"message: {result['file']}")
    if result["ok"]:
        to = repr(result["recipient"]) if result["recipient"] else "nobody in particular"
        w(f"signed by {result['sender_id']!r} with key {_short(result['public_key'])}, "
          f"addressed to {to}, at {result['timestamp']}")
        w("replay and the time window are not checked offline")
        w("RESULT: VERIFIED")
    else:
        w(f"RESULT: NOT VERIFIED: {result['error']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tup-verify",
        description="Independent verifier of TUP signed messages and audit logs (spec/FORMAT.md v1).")
    parser.add_argument("--version", action="version", version=f"tup-verify {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--json", action="store_true", help="print the result as JSON")
        p.add_argument("--backend", choices=["cryptography", "python"],
                       help="force an Ed25519 implementation (default: cryptography if installed)")

    log = sub.add_parser("log", help="verify a hash-chained audit log")
    log.add_argument("file")
    log.add_argument("--key", help="the writer's public key: 64 hex characters or a public_key.pem file")
    log.add_argument("--head", help="a head hash saved elsewhere, to detect deleted last records")
    log.add_argument("--peers", help="TUP-MCP trusted_keys.json, to check the senders of received messages")
    log.add_argument("--chain-only", action="store_true",
                     help="skip the signed messages kept in sent/received records")
    common(log)

    msg = sub.add_parser("message", help="verify one signed message (JSON file)")
    msg.add_argument("file")
    msg.add_argument("--key", help="the sender's public key: 64 hex characters or a public_key.pem file")
    msg.add_argument("--peers", help="TUP-MCP trusted_keys.json, instead of --key")
    msg.add_argument("--sender", help="require this sender_id")
    msg.add_argument("--recipient", help="require this recipient")
    common(msg)

    test = sub.add_parser("selftest", help="check this machine's Ed25519 and JSON against known answers")
    test.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def main(argv: Optional[list] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    out = sys.stdout
    try:
        if args.command == "selftest":
            result = selftest()
            if args.json:
                print(json.dumps(result, indent=2), file=out)
            else:
                for failure in result["failures"]:
                    print(f"FAILED: {failure}", file=out)
                print(f"selftest: {'OK' if result['ok'] else 'FAILED'} "
                      f"(Ed25519 backends: {', '.join(result['backends'])})", file=out)
            return 0 if result["ok"] else 1

        if args.backend and args.backend not in available_backends():
            raise InputError(f"the {args.backend} backend is not available here")
        key = load_key(args.key) if args.key else None
        peers = load_peers(args.peers) if args.peers else None
        if args.command == "log":
            result = verify_log(args.file, key=key, head=args.head.strip().lower() if args.head else None,
                                peers=peers, backend=args.backend, check_messages=not args.chain_only)
            printer = _print_log
        else:
            if key is None and peers is None:
                raise InputError("say whose key to expect with --key or --peers: a valid signature "
                                 "with an unknown key proves nothing about the sender")
            result = verify_message_file(args.file, key, peers, args.sender, args.recipient, args.backend)
            printer = _print_message
        result["backend"] = args.backend or available_backends()[0]
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False), file=out)
        else:
            printer(result, out)
        return 0 if result["ok"] else 1
    except InputError as e:
        print(f"tup-verify: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
