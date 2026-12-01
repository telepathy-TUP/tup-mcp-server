"""
Hash-chained audit log (HashChainLog).

Ported from tup-telepathy 3.0.0 (telepathy/tests/test_audit_log.py and the red-team
attacks B01-B05), plus signed logs and the stricter parsing of tup-trust.
"""

import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tup_trust import GENESIS, HashChainLog, compute_record_hash


def read_lines(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_lines(path, records):
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def text_lines(path):
    with open(path, encoding="utf-8") as f:
        return f.read().splitlines()


def write_text_lines(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


@pytest.fixture
def chain3(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = HashChainLog(path)
    for i in range(3):
        log.append({"event": f"e{i}", "value": i})
    return path


@pytest.fixture
def signed6(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = str(tmp_path / "signed.jsonl")
    log = HashChainLog(path, signing_key=key)
    for i in range(6):
        log.append({"evento": f"e{i}", "texto": "ñandú 👋"})
    return path, log


# --- chain ---------------------------------------------------------------------

def test_crea_directorios_y_encadena(tmp_path):
    path = tmp_path / "a" / "b" / "audit.jsonl"
    log = HashChainLog(str(path))
    r1 = log.append({"event": "uno"})
    r2 = log.append({"event": "dos"})
    assert r1["prev_hash"] == GENESIS
    assert r2["prev_hash"] == r1["hash"]
    assert len(r1["hash"]) == 64
    assert HashChainLog.verify(str(path)) == (True, 2, None)


def test_continua_la_cadena_entre_procesos(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    HashChainLog(path).append({"event": "uno"})
    log = HashChainLog(path)  # a new instance, as after a restart: no return to GENESIS
    r2 = log.append({"event": "dos"})
    assert r2["prev_hash"] != GENESIS
    assert log.head() == {"count": 2, "hash": r2["hash"]}
    assert HashChainLog.verify(path) == (True, 2, None)


def test_detecta_registro_modificado(chain3):
    recs = read_lines(chain3)
    recs[1]["value"] = 999
    write_lines(chain3, recs)
    ok, n, err = HashChainLog.verify(chain3)
    assert not ok and n == 1 and "línea 2" in err and "alterado" in err


def test_detecta_registro_modificado_con_hash_recalculado(chain3):
    recs = read_lines(chain3)
    recs[1]["value"] = 999
    recs[1]["hash"] = compute_record_hash(recs[1])
    write_lines(chain3, recs)
    ok, n, err = HashChainLog.verify(chain3)
    assert not ok and "línea 3" in err and "prev_hash" in err


def test_detecta_registro_borrado(chain3):
    recs = read_lines(chain3)
    write_lines(chain3, [recs[0], recs[2]])
    assert HashChainLog.verify(chain3)[0] is False


def test_detecta_reordenamiento(chain3):
    recs = read_lines(chain3)
    write_lines(chain3, [recs[0], recs[2], recs[1]])
    assert HashChainLog.verify(chain3)[0] is False


def test_detecta_json_corrupto(chain3):
    with open(chain3, "a", encoding="utf-8") as f:
        f.write("{no es json\n")
    ok, n, err = HashChainLog.verify(chain3)
    assert not ok and n == 3 and "JSON" in err


def test_acepta_formato_heredado(tmp_path):
    # Same algorithm as the original playbooks.py: sha256(json.dumps(sort_keys))[:16]
    rec = {"timestamp": "2026-01-04T12:13:04", "playbook": "p", "prev_hash": "GENESIS"}
    rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()[:16]
    path = str(tmp_path / "legacy.jsonl")
    write_lines(path, [rec])
    assert HashChainLog.verify(path) == (True, 1, None)
    assert HashChainLog.verify(path, allow_legacy=False)[0] is False
    HashChainLog(path).append({"event": "nuevo"})  # and it can be continued
    assert HashChainLog.verify(path) == (True, 2, None)


def test_archivo_inexistente_no_verifica(tmp_path):
    ok, n, err = HashChainLog.verify(str(tmp_path / "nada.jsonl"))
    assert not ok and "no existe" in err


def test_lineas_con_crlf_siguen_verificando(chain3):
    with open(chain3, encoding="utf-8") as f:
        content = f.read()
    with open(chain3, "w", encoding="utf-8", newline="") as f:
        f.write(content.replace("\n", "\r\n"))  # as saved by some Windows editors
    assert HashChainLog.verify(chain3) == (True, 3, None)


# --- signed logs ---------------------------------------------------------------

def test_log_firmado_verifica_con_su_clave(signed6):
    path, log = signed6
    assert HashChainLog.verify(path, public_key_hex=log.public_key_hex) == (True, 6, None)


def test_b01_editar_un_registro_se_detecta(signed6):
    path, log = signed6
    lines = text_lines(path)
    lines[2] = lines[2].replace('"e2"', '"eX"', 1)  # only the value, not hex digits of the hashes
    write_text_lines(path, lines)
    ok, n, err = HashChainLog.verify(path, public_key_hex=log.public_key_hex)
    assert not ok and n == 2 and "alterado" in err


def test_b02_borrar_un_registro_se_detecta(signed6):
    path, log = signed6
    lines = text_lines(path)
    del lines[3]
    write_text_lines(path, lines)
    assert HashChainLog.verify(path, public_key_hex=log.public_key_hex)[0] is False


def test_b03_truncar_el_final_solo_se_detecta_con_la_cabeza(signed6):
    path, log = signed6
    head = log.head()["hash"]
    write_text_lines(path, text_lines(path)[:3])
    assert HashChainLog.verify(path, public_key_hex=log.public_key_hex) == (True, 3, None)
    ok, n, err = HashChainLog.verify(path, expected_head=head, public_key_hex=log.public_key_hex)
    assert not ok and "cabeza" in err


def test_b04_reescribir_todo_con_otra_clave_se_detecta(tmp_path, signed6):
    path, log = signed6
    forged_path = str(tmp_path / "forged.jsonl")
    forged = HashChainLog(forged_path, signing_key=Ed25519PrivateKey.generate())
    for _ in range(6):
        forged.append({"evento": "todo_normal"})
    assert HashChainLog.verify(forged_path) == (True, 6, None)  # internally consistent...
    ok, n, err = HashChainLog.verify(forged_path, public_key_hex=log.public_key_hex)
    assert not ok and "firma" in err  # ...but not signed with the pinned key


def test_b05_linea_basura_al_final_no_impide_arrancar(signed6):
    path, log = signed6
    with open(path, "a", encoding="utf-8") as f:
        f.write("{basura no json\n")
    HashChainLog(path, signing_key=log.signing_key).append({"evento": "post"})
    ok, n, err = HashChainLog.verify(path, public_key_hex=log.public_key_hex)
    assert not ok and n == 6 and "línea 7" in err


def test_firma_ausente_se_detecta(signed6):
    path, log = signed6
    recs = read_lines(path)
    del recs[4]["sig"]
    write_lines(path, recs)
    ok, n, err = HashChainLog.verify(path, public_key_hex=log.public_key_hex)
    assert not ok and n == 4 and "firma" in err


# --- stricter JSON than the engine ---------------------------------------------

@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf")])
def test_append_rechaza_nan_e_infinitos(tmp_path, value):
    path = tmp_path / "audit.jsonl"
    log = HashChainLog(str(path))
    with pytest.raises(ValueError):
        log.append({"event": "x", "value": [1.0, value]})
    assert not path.exists() or path.read_text(encoding="utf-8") == ""
    log.append({"event": "y"})  # the chain is not affected
    assert HashChainLog.verify(str(path)) == (True, 1, None)


def test_verify_rechaza_claves_repetidas(chain3):
    # Python keeps the last value, so the hash still matches; another reader might show the first.
    lines = text_lines(chain3)
    lines[1] = lines[1].replace('{"event": "e1"', '{"event": "pagado", "event": "e1"', 1)
    write_text_lines(chain3, lines)
    ok, n, err = HashChainLog.verify(chain3)
    assert not ok and n == 1 and "repetida" in err


def test_verify_rechaza_utf8_invalido_aunque_el_valor_no_cambie(tmp_path):
    # With errors='replace', the byte 0xFF would read as U+FFFD, the same value the record had.
    path = tmp_path / "audit.jsonl"
    log = HashChainLog(str(path))
    log.append({"event": "a"})
    log.append({"event": "b", "text": "x�y"})
    data = path.read_bytes()
    assert HashChainLog.verify(str(path)) == (True, 2, None)
    path.write_bytes(data.replace("�".encode("utf-8"), b"\xff"))
    ok, n, err = HashChainLog.verify(str(path))
    assert not ok and n == 1 and "línea 2" in err and "UTF-8" in err


def test_verify_rechaza_bom(chain3):
    with open(chain3, "rb") as f:
        data = f.read()
    with open(chain3, "wb") as f:
        f.write(b"\xef\xbb\xbf" + data)
    ok, n, err = HashChainLog.verify(chain3)
    assert not ok and n == 0 and "línea 1" in err


def test_verify_rechaza_nan(tmp_path):
    rec = {"event": "x", "value": float("nan"), "prev_hash": GENESIS}
    rec["hash"] = compute_record_hash(rec)  # what the engine's append would have written
    path = tmp_path / "nan.jsonl"
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    ok, n, err = HashChainLog.verify(str(path))
    assert not ok and n == 0 and "NaN" in err
