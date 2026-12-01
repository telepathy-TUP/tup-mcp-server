"""The reference implementation reproduces the published test vectors of spec/FORMAT.md."""

import importlib.util
import json
from pathlib import Path

import pytest

from tup_trust import CryptoSigner, HashChainLog, SignedMessage

SPEC = Path(__file__).resolve().parents[2] / "spec"


@pytest.fixture(scope="module")
def builder():
    path = SPEC / "make_vectors.py"
    if not path.exists():
        pytest.skip("spec/ is not next to tup-trust")
    spec = importlib.util.spec_from_file_location("make_vectors", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def vectors(builder):
    return json.loads((SPEC / "vectors.json").read_text(encoding="utf-8"))


def test_los_vectores_publicados_se_reproducen(builder):
    assert builder.render(builder.build_vectors()) == (SPEC / "vectors.json").read_text(encoding="utf-8")


def test_el_mensaje_del_vector_verifica_con_la_clave_fijada(tmp_path, vectors):
    bob = CryptoSigner(keys_dir=str(tmp_path / "bob"), sender_id="bob")
    try:
        assert bob.initialize()
        bob.register_trusted_key("alice", vectors["keys"]["alice"]["public_key_hex"])
        msg = SignedMessage.from_dict(vectors["signed_message"]["message"])
        assert msg.get_signable_content().hex() == vectors["signed_message"]["signed_bytes_hex"]
        # Its timestamp is fixed, so the anti-replay window is left out here.
        assert bob.verify(msg, expected_sender="alice", expected_recipient="bob", check_replay=False)
        msg.payload["text"] = "Hola, Carol"
        assert bob.verify(msg, check_replay=False) is False
    finally:
        bob.replay_guard.close()


def test_el_log_del_vector_verifica_con_su_clave_y_su_cabeza(tmp_path, vectors):
    log = vectors["audit_log"]
    path = tmp_path / "audit.jsonl"
    path.write_text("".join(line + "\n" for line in log["lines"]), encoding="utf-8")
    assert HashChainLog.verify(str(path), public_key_hex=vectors["keys"]["bob"]["public_key_hex"],
                               expected_head=log["head"]["hash"]) == (True, 3, None)
    assert HashChainLog.verify(str(path), public_key_hex=vectors["keys"]["alice"]["public_key_hex"])[0] is False
