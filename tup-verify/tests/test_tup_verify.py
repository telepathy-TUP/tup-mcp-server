"""
tup-verify against the spec's test vectors, against the reference implementation
(tup-trust, when installed) on intact and tampered logs, and from the command line.
"""

import hashlib
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

import tup_verify as tv

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "tup_verify.py"
VECTORS_PATH = HERE.parent.parent / "spec" / "vectors.json"
P = 2 ** 255 - 19


@pytest.fixture(scope="module")
def vectors():
    if not VECTORS_PATH.exists():
        pytest.skip("spec/vectors.json is not next to tup-verify")
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def write_log(path, lines):
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return str(path)


def run_cli(*args):
    out = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True,
                         encoding="utf-8", errors="replace", timeout=120,
                         env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    return out.returncode, out.stdout, out.stderr


# --- Ed25519 ---------------------------------------------------------------------

@pytest.mark.parametrize("backend", tv.available_backends())
def test_selftest_and_rfc8032_vectors(backend):
    result = tv.selftest()
    assert result["ok"], result["failures"]
    for public, message, signature in tv._RFC8032:
        assert tv.ed25519_verify(bytes.fromhex(public), bytes.fromhex(message),
                                 bytes.fromhex(signature), backend)


def test_non_canonical_point_encodings_are_rejected():
    assert tv._decode_point((P + 1).to_bytes(32, "little")) is None  # y >= p
    assert tv._decode_point((1 | 1 << 255).to_bytes(32, "little")) is None  # x = 0 with the sign bit set
    assert tv._decode_point((1).to_bytes(32, "little")) is not None  # the neutral point, canonical


def test_backends_agree_on_random_signatures():
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives import serialization
    rng = random.Random(20261130)
    for i in range(60):
        key = ed.Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        msg = rng.randbytes(rng.randrange(0, 200))
        sig = key.sign(msg)
        bad_sig = bytearray(sig)
        bad_sig[rng.randrange(64)] ^= 1 << rng.randrange(8)
        s = int.from_bytes(sig[32:], "little") + tv._L
        cases = [(msg, sig, True), (msg + b"!", sig, False), (msg, bytes(bad_sig), False)]
        if s < 2 ** 256:
            cases.append((msg, sig[:32] + s.to_bytes(32, "little"), False))
        for m, sg, expected in cases:
            assert tv.ed25519_verify(pub, m, sg, "cryptography") is expected, i
            assert tv.ed25519_verify(pub, m, sg, "python") is expected, i


# --- the spec's vectors -----------------------------------------------------------------

def test_canonical_json_vector(vectors):
    c = vectors["canonical_json"]
    assert tv.message_form(c["value"]) == c["message_form"]
    assert tv.record_form(c["value"]) == c["record_form"]
    assert hashlib.sha256(c["record_form"].encode("ascii")).hexdigest() == c["record_form_sha256"]


@pytest.mark.parametrize("name", ["signed_message", "signed_message_without_recipient"])
def test_signed_message_vectors(vectors, name):
    v = vectors[name]
    assert tv.check_message(v["message"]) is None
    content = {k: v["message"][k] for k in tv.SIGNED_FIELDS}
    if v["message"]["recipient"]:
        content["recipient"] = v["message"]["recipient"]
    assert (tv.MSG_DOMAIN + tv.message_form(content).encode()).hex() == v["signed_bytes_hex"]
    altered = json.loads(json.dumps(v["message"]))
    altered["payload"]["x" if name.endswith("recipient") else "text"] = 2
    assert tv.check_message(altered) == "invalid signature"


@pytest.mark.parametrize("backend", tv.available_backends())
def test_audit_log_vector(tmp_path, vectors, backend):
    log, keys = vectors["audit_log"], vectors["keys"]
    path = write_log(tmp_path / "audit.jsonl", log["lines"])
    peers = {"alice": {keys["alice"]["public_key_hex"]}}
    result = tv.verify_log(path, key=keys["bob"]["public_key_hex"], head=log["head"]["hash"],
                           peers=peers, backend=backend)
    assert result["ok"], result
    assert result["records"] == 3 and result["head"] == log["head"]
    assert result["messages"] == {"checked": 1, "pinned": 1, "failed": 0, "first_failure": None}
    for record, line in zip(log["records"], log["lines"]):
        assert tv.record_form({k: v for k, v in json.loads(line).items()
                               if k not in ("hash", "sig")}) == record["hash_input"]
    wrong = tv.verify_log(path, key=keys["alice"]["public_key_hex"], backend=backend)
    assert not wrong["ok"] and wrong["line"] == 1 and "signature" in wrong["error"]


# --- agreement with the reference implementation -----------------------------------------

@pytest.fixture
def ref():
    return pytest.importorskip("tup_trust")


@pytest.fixture
def signed_log(tmp_path, ref):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "audit.jsonl"
    log = ref.HashChainLog(str(path), signing_key=key)
    for i in range(6):
        log.append({"event": f"e{i}", "text": "ñandú 👋 �", "v": [0.1, -2.5, 1e16, i]})
    return path, log.public_key_hex, log.head()["hash"], key


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def _put(path, lines):
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")


def tamper_edit(p, ref, key):
    lines = _lines(p)
    lines[2] = lines[2].replace('"e2"', '"eX"', 1)
    _put(p, lines)


def tamper_delete(p, ref, key):
    lines = _lines(p)
    del lines[3]
    _put(p, lines)


def tamper_swap(p, ref, key):
    lines = _lines(p)
    lines[1], lines[2] = lines[2], lines[1]
    _put(p, lines)


def tamper_truncate(p, ref, key):
    _put(p, _lines(p)[:4])


def tamper_garbage(p, ref, key):
    with open(p, "a", encoding="utf-8") as f:
        f.write("{not json\n")


def tamper_bom(p, ref, key):
    p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes())


def tamper_crlf(p, ref, key):
    p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))


def tamper_blank_lines(p, ref, key):
    _put(p, [x for line in _lines(p) for x in (line, "", "   ")])


def tamper_duplicate_key(p, ref, key):
    lines = _lines(p)
    lines[1] = lines[1].replace('{"event": "e1"', '{"event": "paid", "event": "e1"', 1)
    _put(p, lines)


def tamper_nan(p, ref, key):
    last = json.loads(_lines(p)[-1])
    rec = {"event": "x", "value": float("nan"), "prev_hash": last["hash"]}
    rec["hash"] = ref.compute_record_hash(rec)
    rec["sig"] = key.sign(bytes.fromhex(rec["hash"])).hex()
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def tamper_invalid_utf8(p, ref, key):
    data = p.read_bytes()
    i = data.index("�".encode("utf-8"), data.index(b"\n") + 1)  # in the second line
    p.write_bytes(data[:i] + b"\xff" + data[i + 3:])


def tamper_missing_sig(p, ref, key):
    lines = _lines(p)
    rec = json.loads(lines[4])
    del rec["sig"]
    lines[4] = json.dumps(rec, ensure_ascii=False)
    _put(p, lines)


def tamper_other_key(p, ref, key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    p.unlink()
    log = ref.HashChainLog(str(p), signing_key=Ed25519PrivateKey.generate())
    for i in range(6):
        log.append({"event": "all fine"})


def tamper_array_line(p, ref, key):
    lines = _lines(p)
    lines.insert(2, "[1, 2, 3]")
    _put(p, lines)


def tamper_no_hash(p, ref, key):
    lines = _lines(p)
    rec = json.loads(lines[3])
    del rec["hash"]
    lines[3] = json.dumps(rec)
    _put(p, lines)


def tamper_trailing_spaces(p, ref, key):
    _put(p, [line + "   " for line in _lines(p)])


def tamper_legacy(p, ref, key):
    rec = {"timestamp": "2026-01-04T12:13:04", "playbook": "p", "prev_hash": "GENESIS"}
    rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()[:16]
    _put(p, [json.dumps(rec)])


def untouched(p, ref, key):
    pass


TAMPERS = [untouched, tamper_edit, tamper_delete, tamper_swap, tamper_truncate, tamper_garbage,
           tamper_bom, tamper_crlf, tamper_blank_lines, tamper_duplicate_key, tamper_nan,
           tamper_invalid_utf8, tamper_missing_sig, tamper_other_key, tamper_array_line,
           tamper_no_hash, tamper_trailing_spaces, tamper_legacy]


@pytest.mark.parametrize("tamper", TAMPERS, ids=[t.__name__ for t in TAMPERS])
def test_same_verdict_as_the_reference_implementation(signed_log, ref, tamper):
    path, pub, head, key = signed_log
    tamper(path, ref, key)
    for use_key in (None, pub):
        for use_head in (None, head):
            expected = ref.HashChainLog.verify(str(path), expected_head=use_head, public_key_hex=use_key)
            for backend in tv.available_backends():
                got = tv.verify_log(str(path), key=use_key, head=use_head, backend=backend,
                                    check_messages=False)
                assert (got["chain_ok"], got["records"]) == expected[:2], (use_key, use_head, expected, got)
                if not expected[0] and expected[2] and "línea" in expected[2]:
                    assert got["line"] == int(expected[2].split()[1].rstrip(":"))


# --- messages kept in TUP-MCP records -------------------------------------------------------

@pytest.fixture
def agents(tmp_path, ref):
    made = {}
    for name in ("alice", "bob", "mallory"):
        signer = ref.CryptoSigner(keys_dir=str(tmp_path / name), sender_id=name)
        assert signer.initialize()
        made[name] = signer
    yield made
    for signer in made.values():
        signer.replay_guard.close()


def received(log, msg):
    return log.append({"event": "received", "at": "2026-11-30T12:00:00.000000Z", "agent": "bob",
                       "session_id": "s1", "sender": "alice", "message": msg})


def test_the_log_owner_cannot_make_up_a_received_message(tmp_path, ref, agents):
    alice, bob, mallory = agents["alice"], agents["bob"], agents["mallory"]
    path = tmp_path / "bob.jsonl"
    log = ref.HashChainLog(str(path), signing_key=bob.key_manager.private_key)
    genuine = alice.sign({"session_id": "s1", "text": "pay 10"}, recipient="bob").to_dict()
    received(log, genuine)
    log.append({"event": "sent", "at": "2026-11-30T12:00:01.000000Z", "agent": "bob", "session_id": "s1",
                "recipient": "alice", "message": bob.sign({"session_id": "s1", "text": "ok"},
                                                          recipient="alice").to_dict()})
    peers = {"alice": {alice.get_public_key()}}
    good = tv.verify_log(str(path), key=bob.get_public_key(), peers=peers)
    assert good["ok"] and good["messages"]["checked"] == 2 and good["messages"]["pinned"] == 2

    edited = json.loads(json.dumps(genuine))
    edited["payload"]["text"] = "pay 10000"  # bob edits alice's words and re-signs his own log
    received(log, edited)
    impostor = mallory.sign({"session_id": "s1", "text": "pay 99"}, recipient="bob")
    impostor.sender_id = "alice"
    impostor.signature = mallory.key_manager.private_key.sign(impostor.get_signable_content()).hex()
    received(log, impostor.to_dict())  # signed correctly, but with a key nobody pinned for alice

    result = tv.verify_log(str(path), key=bob.get_public_key(), peers=peers)
    assert result["chain_ok"] is True  # bob's own chain and signatures are fine...
    assert result["ok"] is False  # ...but the messages he claims to have received are not
    assert result["messages"]["failed"] == 2
    assert result["messages"]["first_failure"] == {"line": 3, "error": "invalid signature"}
    assert ref.HashChainLog.verify(str(path), public_key_hex=bob.get_public_key())[0] is True

    no_peers = tv.verify_log(str(path), key=bob.get_public_key())
    assert no_peers["messages"]["failed"] == 1  # without --peers the impostor's key is not judged
    assert tv.verify_log(str(path), key=bob.get_public_key(), check_messages=False)["ok"] is True


# --- command line ------------------------------------------------------------------------

def test_cli_log(tmp_path, vectors):
    keys, log = vectors["keys"], vectors["audit_log"]
    path = write_log(tmp_path / "audit.jsonl", log["lines"])
    peers = tmp_path / "trusted_keys.json"
    peers.write_text(json.dumps({"alice": [keys["alice"]["public_key_hex"]]}), encoding="utf-8")
    code, out, err = run_cli("log", path, "--key", keys["bob"]["public_key_hex"],
                             "--head", log["head"]["hash"], "--peers", peers)
    assert code == 0, err
    assert out.rstrip().endswith("RESULT: VERIFIED") and "--peers for received): 1 of 1" in out

    code, out, _ = run_cli("log", path, "--json", "--backend", "python",
                           "--key", keys["bob"]["public_key_hex"])
    result = json.loads(out)
    assert code == 0 and result["ok"] and result["backend"] == "python"

    code, out, _ = run_cli("log", path)  # no key: verified chain, with a loud warning
    assert code == 0 and "NOT CHECKED" in out
    assert ("RESULT: VERIFIED IN PART (no --key, no --head, messages with keys you did not give"
            in out)
    assert "for the other 1, the signature matches" in out  # without --peers, alice's key is unknown

    lines = list(log["lines"])
    lines[1] = lines[1].replace("Hola, Bob", "Hola, Eve", 1)
    code, out, _ = run_cli("log", write_log(tmp_path / "bad.jsonl", lines), "--key",
                           keys["bob"]["public_key_hex"])
    assert code == 1 and "BROKEN at line 2" in out and "NOT VERIFIED" in out
    assert "every record before the break is signed" in out

    lines[0] = lines[0].replace('"trust"', '"trusT"', 1)
    code, out, _ = run_cli("log", write_log(tmp_path / "bad1.jsonl", lines), "--key",
                           keys["bob"]["public_key_hex"])
    assert code == 1 and "BROKEN at line 1" in out and "no valid record to check" in out

    assert run_cli("log", path, "--key", "not-a-key")[0] == 2
    assert run_cli("log", tmp_path / "missing.jsonl")[0] == 2


def test_cli_key_from_pem_file(tmp_path, vectors):
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["keys"]["bob"]["seed_hex"]))
    pem = tmp_path / "public_key.pem"
    pem.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    assert tv.load_key(str(pem)) == vectors["keys"]["bob"]["public_key_hex"]
    path = write_log(tmp_path / "audit.jsonl", vectors["audit_log"]["lines"])
    assert run_cli("log", path, "--key", pem)[0] == 0


def test_cli_message(tmp_path, vectors):
    keys = vectors["keys"]
    path = tmp_path / "msg.json"
    path.write_text(json.dumps(vectors["signed_message"]["message"]), encoding="utf-8")
    code, out, err = run_cli("message", path, "--key", keys["alice"]["public_key_hex"],
                             "--sender", "alice", "--recipient", "bob")
    assert code == 0, err
    assert "RESULT: VERIFIED" in out and "not checked offline" in out
    assert run_cli("message", path, "--key", keys["bob"]["public_key_hex"])[0] == 1
    assert run_cli("message", path, "--key", keys["alice"]["public_key_hex"], "--recipient", "carol")[0] == 1
    assert run_cli("message", path)[0] == 2  # whose key to expect must be said


def test_cli_selftest():
    code, out, _ = run_cli("selftest")
    assert code == 0 and "selftest: OK" in out
