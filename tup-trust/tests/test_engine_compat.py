"""
Same formats as tup-telepathy 3.0.0: what one signs or writes, the other verifies.

Runs only where the private engine is installed (skipped elsewhere). It guards the move
of TUP-MCP from the engine to tup-trust: existing keys, nonces, revocations and audit
logs in ~/.tup-mcp must keep working.
"""

import os
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import tup_trust


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    # Importing telepathy creates folders under $TELEPATHY_HOME: keep them out of the real home.
    os.environ.setdefault("TELEPATHY_HOME", str(tmp_path_factory.mktemp("telepathy-home")))
    crypto = pytest.importorskip("telepathy.security.crypto")
    audit = pytest.importorskip("telepathy.security.audit_log")
    return crypto, audit


@pytest.fixture
def signers():
    created = []
    yield created
    for signer in created:
        signer.replay_guard.close()


def new_signer(cls, keys_dir, name, created):
    signer = cls(keys_dir=str(keys_dir), sender_id=name)
    assert signer.initialize()
    created.append(signer)
    return signer


def test_engine_firma_y_tup_trust_verifica(engine, tmp_path, signers):
    crypto, _ = engine
    alice = new_signer(crypto.CryptoSigner, tmp_path / "a", "alice", signers)
    bob = new_signer(tup_trust.CryptoSigner, tmp_path / "b", "bob", signers)
    bob.register_trusted_key("alice", alice.get_public_key())
    wire = alice.sign({"texto": "hola ñ 👋", "v": [0.1, 1e-07]}, recipient="bob").to_dict()
    assert bob.verify(tup_trust.SignedMessage.from_dict(wire), expected_sender="alice",
                      expected_recipient="bob"), bob.last_verify_error


def test_tup_trust_firma_y_engine_verifica(engine, tmp_path, signers):
    crypto, _ = engine
    alice = new_signer(tup_trust.CryptoSigner, tmp_path / "a", "alice", signers)
    bob = new_signer(crypto.CryptoSigner, tmp_path / "b", "bob", signers)
    bob.register_trusted_key("alice", alice.get_public_key())
    wire = alice.sign({"texto": "hola ñ 👋", "v": [0.1, 1e-07]}, recipient="bob").to_dict()
    assert bob.verify(crypto.SignedMessage.from_dict(wire), expected_sender="alice",
                      expected_recipient="bob"), bob.last_verify_error


def test_mismos_bytes_firmados(engine):
    crypto, _ = engine
    fields = dict(payload={"b": [1, 2.5, None, True], "a": "ñ"}, timestamp="2026-11-30T12:00:00.000000Z",
                  signature="", public_key="ab" * 32, sender_id="alice", nonce="cd" * 16, recipient="bob")
    assert crypto.SignedMessage(**fields).get_signable_content() == \
        tup_trust.SignedMessage(**fields).get_signable_content()
    assert crypto.MSG_DOMAIN == tup_trust.MSG_DOMAIN and crypto.DATA_DOMAIN == tup_trust.DATA_DOMAIN


def test_carpeta_de_claves_del_engine_sigue_valiendo(engine, tmp_path, signers):
    """Keys, seen nonces and revocations written by the engine are honored by tup-trust."""
    crypto, _ = engine
    alice = new_signer(tup_trust.CryptoSigner, tmp_path / "a", "alice", signers)
    mallory = new_signer(tup_trust.CryptoSigner, tmp_path / "m", "mallory", signers)
    old_bob = new_signer(crypto.CryptoSigner, tmp_path / "b", "bob", signers)
    old_bob.register_trusted_key("alice", alice.get_public_key())
    old_bob.register_trusted_key("mallory", mallory.get_public_key())
    msg = alice.sign({"cmd": "pagar"})
    assert old_bob.verify(crypto.SignedMessage.from_dict(msg.to_dict()))
    old_bob.revoke_key(mallory.get_public_key(), "robada")
    old_bob.replay_guard.close()

    bob = new_signer(tup_trust.CryptoSigner, tmp_path / "b", "bob", signers)
    assert bob.get_public_key() == old_bob.get_public_key()  # same PEM files
    bob.register_trusted_key("alice", alice.get_public_key())
    bob.register_trusted_key("mallory", mallory.get_public_key())
    assert bob.verify(tup_trust.SignedMessage.from_dict(msg.to_dict())) is False
    assert "replay" in bob.last_verify_error
    assert bob.verify(mallory.sign({"x": 1})) is False
    assert "revocada" in bob.last_verify_error


def test_logs_se_verifican_y_continuan_entre_ambos(engine, tmp_path):
    _, audit = engine
    key = Ed25519PrivateKey.generate()
    path = str(tmp_path / "audit.jsonl")
    old = audit.HashChainLog(path, signing_key=key)
    for i in range(3):
        old.append({"event": "sent", "at": datetime.now(timezone.utc).isoformat(), "n": i, "t": "ñ 👋"})
    pub = old.public_key_hex
    assert tup_trust.HashChainLog.verify(path, public_key_hex=pub) == (True, 3, None)

    new = tup_trust.HashChainLog(path, signing_key=key)  # continues the engine's chain
    assert new.head() == old.head()
    new.append({"event": "received", "v": [0.1, -2.5, 1e16]})
    assert audit.HashChainLog.verify(path, public_key_hex=pub) == (True, 4, None)
    assert tup_trust.HashChainLog.verify(path, public_key_hex=pub, expected_head=new.head()["hash"]) \
        == (True, 4, None)
