"""
Signatures checked against pinned keys, anti-replay and revocation (CryptoSigner).

Ported from tup-telepathy 3.0.0: telepathy/tests/test_crypto_trust.py, the private-key
and anti-replay tests of test_phase2_security.py and test_response_sanitize.py, and the
red-team attacks A07-A21 of redteam/attack_lab.py (A22 needs the engine's SecurityResponder).
"""

import copy
import dataclasses
import json
import os
import secrets
import stat
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from tup_trust import MSG_DOMAIN, CryptoSigner, ReplayGuard, SignedMessage

L = 2 ** 252 + 27742317777372353535851937790883648493  # order of the Ed25519 base point


@pytest.fixture
def make(tmp_path):
    """Creates initialized signers and closes their anti-replay files afterwards."""
    created = []

    def factory(name, keys_dir=None, **kwargs):
        signer = CryptoSigner(keys_dir=str(keys_dir or tmp_path / name), sender_id=name, **kwargs)
        assert signer.initialize()
        created.append(signer)
        return signer

    yield factory
    for signer in created:
        signer.replay_guard.close()


@pytest.fixture
def alice(make):
    return make("alice")


@pytest.fixture
def bob(make, alice):
    bob = make("bob")
    bob.register_trusted_key("alice", alice.get_public_key())
    return bob


@pytest.fixture
def mallory(make):
    return make("mallory")


def utc(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sign_raw(signer, payload, timestamp=None, public_key=None, recipient=""):
    """A message with chosen fields, signed with the signer's real key."""
    msg = SignedMessage(payload=payload, timestamp=timestamp or utc(datetime.now(timezone.utc)),
                        signature="", public_key=public_key or signer.get_public_key(),
                        sender_id=signer.sender_id, nonce=secrets.token_hex(16), recipient=recipient)
    return resign(signer, msg)


def resign(signer, msg):
    msg.signature = signer.key_manager.private_key.sign(msg.get_signable_content()).hex()
    return msg


# --- pinned keys --------------------------------------------------------------

def test_mensaje_legitimo_de_emisor_fijado_es_valido(alice, bob):
    assert bob.verify(alice.sign({"cmd": "hola"}))


def test_firmado_por_otra_clave_se_rechaza(alice, mallory):
    assert alice.verify(mallory.sign({"cmd": "transfer"})) is False


def test_suplantar_sender_id_con_clave_propia_se_rechaza(bob, mallory):
    forged = dataclasses.replace(mallory.sign({"cmd": "transfer"}), sender_id="alice")
    resign(mallory, forged)
    assert bob.verify(forged) is False
    assert "no registrada" in bob.last_verify_error


def test_cambiar_sender_id_invalida_la_firma(alice, bob):
    bob.register_trusted_key("otro", alice.get_public_key())
    msg = alice.sign({"x": 1})
    msg.sender_id = "otro"
    assert bob.verify(msg) is False
    assert bob.last_verify_error == "firma inválida"


def test_payload_manipulado_se_rechaza(alice, bob):
    msg = alice.sign({"value": 42})
    msg.payload["value"] = 999
    assert bob.verify(msg) is False


def test_expected_sender(alice, bob):
    assert bob.verify(alice.sign({"x": 1}), expected_sender="carol") is False
    assert bob.verify(alice.sign({"x": 2}), expected_sender="alice") is True


def test_clave_revocada_se_rechaza(alice, bob):
    bob.revoke_key(alice.get_public_key(), "comprometida")
    assert bob.verify(alice.sign({"x": 1})) is False
    assert "revocada" in bob.last_verify_error


def test_revocacion_persiste_en_disco(tmp_path, make, alice, bob):
    bob.revoke_key(alice.get_public_key(), "comprometida")
    bob.replay_guard.close()
    bob2 = make("bob", keys_dir=tmp_path / "bob")
    bob2.register_trusted_key("alice", alice.get_public_key())
    assert bob2.verify(alice.sign({"x": 1})) is False


def test_mensaje_sin_sender_id_se_rechaza(alice):
    msg = alice.sign({"x": 1})
    msg.sender_id = ""
    assert alice.verify(msg) is False


def test_rotacion_de_clave(alice, bob):
    old_key = alice.get_public_key()
    new_key = alice.rotate_key()
    assert new_key != old_key
    msg = alice.sign({"x": 1})
    assert msg.public_key == new_key
    assert bob.verify(msg) is False  # bob has not pinned the new key yet
    bob.register_trusted_key("alice", new_key)
    assert bob.verify(alice.sign({"x": 2})) is True
    assert alice.verify(alice.sign({"x": 3})) is True


def test_verify_data_no_acepta_clave_arbitraria(alice, mallory):
    sig, ts = mallory.sign_data(b"payload")
    assert alice.verify_data(b"payload", sig, ts, public_key_hex=mallory.get_public_key()) is False
    sig, ts = alice.sign_data(b"payload")
    assert alice.verify_data(b"payload", sig, ts) is True


def test_roundtrip_dict(alice, bob):
    restored = SignedMessage.from_dict(alice.sign({"x": [1, 2, 3]}).to_dict())
    assert bob.verify(restored)


def test_roundtrip_json(alice, bob):
    wire = json.dumps(alice.sign({"texto": "ñandú 👋", "v": [0.1, -2.5]}).to_dict())
    assert bob.verify(SignedMessage.from_dict(json.loads(wire)))


def test_mensaje_v12_tiene_dominio_y_destinatario(alice):
    msg = alice.sign({"x": 1}, recipient="bob")
    assert msg.version == "1.2"
    assert msg.get_signable_content().startswith(MSG_DOMAIN)
    assert b"recipient" not in alice.sign({"x": 1}).get_signable_content()


@pytest.mark.skipif(os.name == "nt", reason="Windows ignores POSIX modes; the folder ACL applies")
def test_clave_privada_solo_legible_por_el_duenio(alice):
    mode = stat.S_IMODE(os.stat(alice.key_manager.private_key_path).st_mode)
    assert mode & 0o077 == 0, oct(mode)


def test_sin_keys_dir_usa_tup_trust_home(isolated_home):
    signer = CryptoSigner(sender_id="solo")
    try:
        assert signer.initialize()
        assert (isolated_home / "keys" / "private_key.pem").exists()
    finally:
        signer.replay_guard.close()


# --- anti-replay -------------------------------------------------------------

def test_cada_mensaje_lleva_nonce_unico(alice):
    a, b = alice.sign({"x": 1}), alice.sign({"x": 1})
    assert a.nonce and b.nonce and a.nonce != b.nonce


def test_replay_del_mismo_mensaje_se_rechaza(alice, bob):
    msg = alice.sign({"cmd": "transfer"})
    assert bob.verify(msg) is True
    assert bob.verify(msg) is False
    assert "replay" in bob.last_verify_error


def test_replay_tras_serializar_se_rechaza(alice, bob):
    msg = alice.sign({"cmd": "transfer"})
    copy_ = SignedMessage.from_dict(msg.to_dict())
    assert bob.verify(msg) is True
    assert bob.verify(copy_) is False


def test_cambiar_nonce_invalida_la_firma(alice, bob):
    msg = alice.sign({"cmd": "transfer"})
    assert bob.verify(msg) is True
    msg.nonce = "00" * 16
    assert bob.verify(msg) is False
    assert bob.last_verify_error == "firma inválida"


@pytest.mark.parametrize("offset", [timedelta(minutes=-10), timedelta(hours=-2),
                                    timedelta(minutes=10), timedelta(days=1)])
def test_timestamp_fuera_de_ventana_se_rechaza(alice, bob, offset):
    # A07 (captured long ago) and A08 (pre-signed for later)
    msg = sign_raw(alice, {"x": 1}, timestamp=utc(datetime.now(timezone.utc) + offset))
    assert bob.verify(msg) is False
    assert "ventana" in bob.last_verify_error


def test_mensaje_sin_nonce_se_rechaza(alice, bob):
    msg = alice.sign({"x": 1})
    msg.nonce = ""
    resign(alice, msg)
    assert bob.verify(msg) is False
    assert "nonce" in bob.last_verify_error


def test_mensaje_falso_no_quema_el_nonce_legitimo(alice, bob):
    msg = alice.sign({"x": 1})
    assert bob.verify(dataclasses.replace(msg, signature="00" * 64)) is False
    assert bob.verify(msg) is True


def test_check_replay_false_permite_reverificar(alice, bob):
    msg = alice.sign({"x": 1})
    assert bob.verify(msg, check_replay=False)
    assert bob.verify(msg, check_replay=False)


def test_replay_guard_olvida_nonces_fuera_de_ventana():
    guard = ReplayGuard(window_seconds=60)
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ts = t0.isoformat()
    assert guard.check("a", "n1", ts, now=t0) == (True, "")
    assert guard.check("a", "n1", ts, now=t0)[0] is False
    assert guard.check("b", "n1", ts, now=t0)[0] is True  # another sender's nonce does not collide
    ok, reason = guard.check("a", "n1", ts, now=t0 + timedelta(seconds=120))
    assert ok is False and "ventana" in reason
    assert len(guard) == 0


def test_replay_persistente_y_compactacion(tmp_path):
    path = str(tmp_path / "n.jsonl")
    now = datetime.now(timezone.utc)
    guard = ReplayGuard(300, persist_path=path)
    assert guard.check("a", "n1", now.isoformat())[0]
    guard.close()
    with open(path, "a", encoding="utf-8") as f:
        f.write("basura\n")
        f.write('["a", "viejo", "%s"]\n' % (now - timedelta(hours=1)).isoformat())
    guard2 = ReplayGuard(300, persist_path=path)
    assert guard2.check("a", "n1", now.isoformat()) == (False, "nonce repetido (replay)")
    assert len(guard2) == 1  # neither the old nonce nor the garbage line is loaded
    guard2.close()


# --- red team (redteam/attack_lab.py of tup-telepathy) -------------------------

def test_a10_revocacion_no_se_evade_con_mayusculas(alice, bob):
    key = alice.get_public_key()
    bob.register_trusted_key("alice", key.upper())
    bob.revoke_key(key, "robada")
    assert bob.verify(sign_raw(alice, {"x": 1}, public_key=key.upper())) is False


def test_a11_maleabilidad_s_mas_l_se_rechaza(alice, bob):
    msg = alice.sign({"x": 1})
    sig = bytes.fromhex(msg.signature)
    s = int.from_bytes(sig[32:], "little") + L
    if s >= 2 ** 256:
        pytest.skip("S + L does not fit in 32 bytes for this signature")
    msg.signature = (sig[:32] + s.to_bytes(32, "little")).hex()
    assert bob.verify(msg) is False


@pytest.mark.parametrize("bad", [
    {"signature": None}, {"signature": 12345}, {"signature": "zz" * 64},
    {"public_key": None}, {"public_key": ["a"]}, {"nonce": None}, {"timestamp": None},
    {"timestamp": "ayer"}, {"sender_id": None}, {"payload": float("nan")},
])
def test_a12_campos_basura_se_rechazan_sin_excepcion(alice, bob, bad):
    data = alice.sign({"x": 1}).to_dict()
    data.update(bad)
    assert bob.verify(SignedMessage(**data)) is False


def test_a13_payload_muy_anidado_se_rechaza_rapido(alice, bob):
    deep = cur = {}
    for _ in range(5000):
        cur["a"] = {}
        cur = cur["a"]
    msg = alice.sign({"x": 1})
    msg.payload = deep
    started = time.perf_counter()
    assert bob.verify(msg) is False
    assert time.perf_counter() - started < 2


def test_a14_replay_concurrente_acepta_una_sola_vez(alice, bob):
    msg = alice.sign({"cmd": "pagar"})
    results = []
    barrier = threading.Barrier(16)

    def go():
        barrier.wait()
        results.append(bob.verify(copy.deepcopy(msg)))

    threads = [threading.Thread(target=go) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(results) == 1


def test_a15_reenviar_a_otro_destinatario_se_rechaza(make, alice, bob):
    carol = make("carol")
    carol.register_trusted_key("alice", alice.get_public_key())
    msg = alice.sign({"cmd": "transferir", "monto": 500}, recipient="bob")
    assert bob.verify(msg, expected_recipient="bob") is True
    assert carol.verify(copy.deepcopy(msg), expected_recipient="carol") is False


def test_a16_replay_tras_reiniciar_el_receptor(tmp_path, make, alice, bob):
    msg = alice.sign({"cmd": "abrir_compuerta"})
    assert bob.verify(msg) is True
    bob2 = make("bob", keys_dir=tmp_path / "bob")  # the process restarts with the same folder
    bob2.register_trusted_key("alice", alice.get_public_key())
    assert bob2.verify(copy.deepcopy(msg)) is False
    assert "replay" in bob2.last_verify_error


def test_a17_verify_data_sin_ambiguedad_entre_campos(alice, bob):
    sig, ts = alice.sign_data(b"monto=10|destino=bob")
    assert bob.verify_data(b"destino=bob", sig, ts + "|monto=10", alice.get_public_key()) is False


def test_a18_firma_de_mensaje_no_vale_como_firma_de_datos(alice, bob):
    msg = alice.sign({"nota": "a|b"})
    signed = msg.get_signable_content()
    i = signed.index(b"|")
    fake_ts, fake_data = signed[:i].decode(errors="replace"), signed[i + 1:]
    assert bob.verify_data(fake_data, bytes.fromhex(msg.signature), fake_ts,
                           alice.get_public_key()) is False


def test_a19_verify_data_ata_el_emisor(make, alice, bob):
    bob.register_trusted_key("operador", make("operador").get_public_key())
    sig, ts = alice.sign_data(b"cmd=parar_bomba")
    key = alice.get_public_key()
    assert bob.verify_data(b"cmd=parar_bomba", sig, ts, key, expected_sender="operador") is False
    assert bob.verify_data(b"cmd=parar_bomba", sig, ts, key, expected_sender="alice") is True


def test_a20_anti_replay_lleno_rechaza_lo_nuevo_y_no_expulsa(make, alice):
    bob = make("bob", replay_max_per_sender=1000)
    bob.register_trusted_key("alice", alice.get_public_key())
    first = alice.sign({"cmd": "pagar"})
    assert bob.verify(first)
    accepted = sum(bob.verify(alice.sign({"i": i})) for i in range(2000))
    assert accepted == 999
    assert "lleno" in bob.last_verify_error
    assert len(bob.replay_guard) <= 1000
    assert bob.verify(copy.deepcopy(first)) is False  # never evicted, so never replayable


def test_a21_lista_de_revocacion_corrupta_falla_cerrada(tmp_path, make, alice, bob):
    bob.revoke_key(alice.get_public_key(), "robada")
    bob.replay_guard.close()
    (tmp_path / "bob" / "revocation_list.json").write_text("{corrupto", encoding="utf-8")
    bob2 = make("bob", keys_dir=tmp_path / "bob")
    bob2.register_trusted_key("alice", alice.get_public_key())
    assert bob2.verify(alice.sign({"x": 1})) is False
    assert bob2.revocation_list.load_failed is True
