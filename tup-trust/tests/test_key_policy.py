"""Key revocation list and key rotation (key_policy), with their files on disk."""

import json

from tup_trust import CryptoSigner, KeyRevocationList, KeyRotationPolicy

KEY_A = "aa" * 32
KEY_B = "bb" * 32


def test_revocacion_normaliza_y_persiste(tmp_path):
    path = str(tmp_path / "crl.json")
    crl = KeyRevocationList(path)
    assert crl.revoke(KEY_A.upper(), "robada") is True
    assert crl.revoke(KEY_A, "otra vez") is False  # already revoked
    assert crl.is_revoked(KEY_A) and crl.is_revoked(" " + KEY_A.upper())
    assert not crl.is_revoked(KEY_B)
    again = KeyRevocationList(path)
    assert again.is_revoked(KEY_A) and not again.is_revoked(KEY_B)
    assert json.loads(open(path, encoding="utf-8").read())[KEY_A]["reason"] == "robada"


def test_revocacion_ilegible_rechaza_todo(tmp_path):
    for content in ("{corrupto", "[1, 2]"):
        path = tmp_path / "crl.json"
        path.write_text(content, encoding="utf-8")
        crl = KeyRevocationList(str(path))
        assert crl.load_failed is True
        assert crl.is_revoked(KEY_A) and crl.is_revoked(KEY_B)


def test_rotacion_archiva_y_marca_la_sucesora(tmp_path):
    policy = KeyRotationPolicy(keys_dir=str(tmp_path))
    first = policy.register_key(KEY_A)
    second = policy.register_key(KEY_B)
    assert policy.get_active_key().public_key_hex == KEY_B
    archived = KeyRotationPolicy(keys_dir=str(tmp_path))  # reloaded from key_archive.json
    old = archived.get_key_by_id(first.key_id)
    assert old.status == "ROTATED" and old.successor_key == second.key_id
    assert archived.revoke_key(KEY_A, "vieja") is True
    assert archived.get_key_by_id(first.key_id).status == "REVOKED"


def test_should_rotate(tmp_path):
    policy = KeyRotationPolicy(keys_dir=str(tmp_path))
    assert policy.should_rotate()[0] is True  # no active key yet
    policy.register_key(KEY_A)
    rotate, message = policy.should_rotate()
    assert rotate is False and "valid" in message


def test_rotar_la_clave_del_firmador_deja_historial(tmp_path):
    signer = CryptoSigner(keys_dir=str(tmp_path / "k"), sender_id="alice")
    try:
        assert signer.initialize()
        old = signer.get_public_key()
        new = signer.rotate_key()
        history = signer.rotation_policy.get_rotation_history()
        assert len(history) == 1 and history[0].reason == "scheduled_rotation"
        assert signer.rotation_policy.get_active_key().public_key_hex == new
        assert signer.is_trusted_key(old, "alice")  # old signatures stay valid unless revoked
    finally:
        signer.replay_guard.close()


def test_rotacion_de_emergencia_revoca_la_anterior(tmp_path):
    signer = CryptoSigner(keys_dir=str(tmp_path / "k"), sender_id="alice")
    try:
        assert signer.initialize()
        old = signer.get_public_key()
        record = signer.rotation_policy.emergency_rotate(signer.key_manager, "filtrada")
        assert record.public_key_hex == signer.get_public_key() != old
        archived = [k for k in signer.rotation_policy._key_archive if k.public_key_hex == old]
        assert archived and archived[0].status == "REVOKED"
    finally:
        signer.replay_guard.close()


def test_sin_ruta_usa_tup_trust_home(isolated_home):
    crl = KeyRevocationList()
    policy = KeyRotationPolicy()
    assert crl.crl_path.startswith(str(isolated_home))
    assert policy.keys_dir.startswith(str(isolated_home))
