# tup_trust/audit_log.py
"""
Log de auditoría append-only con cadena de hash verificable.

Cada línea es un JSON con `prev_hash` (hash de la línea anterior, o
"GENESIS") y `hash` = sha256 del registro sin el campo `hash`. Modificar,
borrar o reordenar una línea rompe la cadena y `HashChainLog.verify()` lo
detecta.

Extraído de tup-telepathy 3.0.0 (telepathy/security/audit_log.py) con el mismo
formato (spec/FORMAT.md). Diferencias: append() rechaza NaN e infinitos, y
verify() rechaza esos números, las claves repetidas y el UTF-8 inválido, porque
no son JSON estándar y otro verificador podría leer otra cosa.

Alcance honesto: esto detecta manipulación, no la impide.
- Sin firma, quien pueda reescribir el archivo entero puede recalcular la cadena.
  Con `signing_key`, además necesita la clave privada.
- Borrar el final del log solo se detecta comparando con una cabeza guardada
  fuera (`head()` / `verify(expected_head=...)`).

Formato compatible con `playbook_executions.jsonl` de la versión anterior: allí el
hash se truncaba a 16 caracteres; verify() acepta esos registros heredados.
"""

import hashlib
import json
import os
import re
import threading
from typing import Any, Dict, Optional, Tuple

GENESIS = "GENESIS"
_LEGACY_HASH_LEN = 16
_INVALID_UTF8 = re.compile('[\udc80-\udcff]')  # bytes que no eran UTF-8 válido (surrogateescape)


def compute_record_hash(record: Dict[str, Any], strict: bool = False) -> str:
    """
    sha256 del registro (sin los campos 'hash' y 'sig'), JSON con claves ordenadas.
    Con strict=True lanza ValueError si hay NaN o infinitos (no son JSON estándar); el hash
    de un registro sin ellos es el mismo en los dos modos.
    """
    body = {k: v for k, v in record.items() if k not in ('hash', 'sig')}
    return hashlib.sha256(json.dumps(body, sort_keys=True, allow_nan=not strict).encode('utf-8')).hexdigest()


def _no_duplicates(pairs):
    """object_pairs_hook de json: una clave repetida podría mostrar a cada lector un valor distinto."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"clave repetida {key[:40]!r}")
        obj[key] = value
    return obj


def _no_constant(name: str):
    """parse_constant de json: NaN e Infinity no son JSON estándar."""
    raise ValueError(f"número no estándar {name}")


def parse_record(line: str) -> Any:
    """JSON estricto de una línea del log: sin claves repetidas, NaN ni infinitos."""
    return json.loads(line, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)


def _last_hash_in_file(path: str) -> Tuple[str, int]:
    """
    (hash, nº de registros) del último registro LEGIBLE, para continuar la cadena.

    Una línea basura al final (ataque B05) ya no impide arrancar: se continúa desde
    el último registro válido y la línea dañada queda en el archivo, donde verify()
    la señala. Borrar evidencia nunca es la respuesta a un archivo dañado.
    """
    if not os.path.exists(path):
        return GENESIS, 0
    last, count = GENESIS, 0
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if not line.strip():
                continue
            try:
                h = json.loads(line).get('hash')
            except (json.JSONDecodeError, AttributeError):
                continue
            if isinstance(h, str) and h:
                last, count = h, count + 1
    return last, count


class HashChainLog:
    """
    Log JSONL con cadena de hash. Thread-safe dentro de un proceso.

    Con `signing_key` (Ed25519PrivateKey) cada registro lleva además `sig` =
    firma del hash. Así, reescribir el log entero recalculando hashes (ataque
    B04) ya no basta: hace falta la clave privada. Guarda la clave fuera del
    host que escribe el log si puedes (HSM, otro servidor).

    Para detectar que se borró el FINAL del log (ataque B03), guarda fuera del
    sistema la cabeza (`head()`) de vez en cuando y pásala a verify(expected_head=...).
    """

    def __init__(self, path: str, fsync: bool = False, signing_key=None):
        self.path = path
        self.fsync = fsync
        self.signing_key = signing_key
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        self._lock = threading.Lock()
        # Continuar la cadena existente en vez de reiniciar en GENESIS.
        self._last_hash, self._count = _last_hash_in_file(path)

    @property
    def last_hash(self) -> str:
        return self._last_hash

    @property
    def public_key_hex(self) -> Optional[str]:
        if self.signing_key is None:
            return None
        from cryptography.hazmat.primitives import serialization
        return self.signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def head(self) -> Dict[str, Any]:
        """Cabeza actual para anclar fuera del sistema: {'count', 'hash'}."""
        with self._lock:
            return {'count': self._count, 'hash': self._last_hash}

    def append(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """
        Añade un registro encadenado. Lanza OSError si no puede escribir y ValueError si
        el registro tiene NaN o infinitos (no son JSON estándar).
        """
        with self._lock:
            entry = dict(record)
            entry.pop('hash', None)
            entry.pop('sig', None)
            entry['prev_hash'] = self._last_hash
            # strict: ValueError con NaN o infinitos antes de escribir nada, sin serializar dos veces
            entry['hash'] = compute_record_hash(entry, strict=True)
            if self.signing_key is not None:
                entry['sig'] = self.signing_key.sign(bytes.fromhex(entry['hash'])).hex()
            with open(self.path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(entry, ensure_ascii=False) + '\n')
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            self._last_hash = entry['hash']
            self._count += 1
            return entry

    @staticmethod
    def verify(path: str, expected_head: Optional[str] = None,
               public_key_hex: Optional[str] = None,
               allow_legacy: bool = True) -> Tuple[bool, int, Optional[str]]:
        """
        Verifica la cadena completa.

        Args:
            expected_head: hash de cabeza guardado antes fuera del sistema. Si ya no
                aparece en la cadena, el log se truncó o se reescribió.
            public_key_hex: clave FIJADA del escritor. Si se da, todo registro debe
                traer una firma válida de esa clave.
            allow_legacy: aceptar hashes truncados a 16 caracteres (formato de la versión anterior).
                Ignorado si se exige firma.

        Returns:
            (ok, registros_validos, error). `error` indica la línea rota.
        """
        if not os.path.exists(path):
            return False, 0, f"no existe: {path}"
        pub = None
        if public_key_hex:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        prev = GENESIS
        count = 0
        seen_head = expected_head is None
        # surrogateescape: un byte inválido queda como U+DC80..U+DCFF y se rechaza su línea
        # (con 'replace', cambiar los bytes de un U+FFFD por basura pasaría inadvertido).
        with open(path, 'r', encoding='utf-8', errors='surrogateescape') as f:
            for lineno, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                if _INVALID_UTF8.search(line):
                    return False, count, f"línea {lineno}: UTF-8 inválido"
                try:
                    record = parse_record(line)
                except ValueError as e:  # incluye json.JSONDecodeError
                    return False, count, f"línea {lineno}: JSON inválido ({e})"
                if not isinstance(record, dict):
                    return False, count, f"línea {lineno}: no es un objeto JSON"
                stored = record.get('hash')
                if not isinstance(stored, str) or not stored:
                    return False, count, f"línea {lineno}: sin campo hash"
                if record.get('prev_hash') != prev:
                    return False, count, f"línea {lineno}: prev_hash no encadena"
                expected = compute_record_hash(record)
                if len(stored) == _LEGACY_HASH_LEN and allow_legacy and pub is None:
                    expected = expected[:_LEGACY_HASH_LEN]
                if stored != expected:
                    return False, count, f"línea {lineno}: hash no coincide (registro alterado)"
                if pub is not None:
                    try:
                        pub.verify(bytes.fromhex(record.get('sig', '')), bytes.fromhex(stored))
                    except Exception:
                        return False, count, f"línea {lineno}: firma ausente o inválida"
                if stored == expected_head:
                    seen_head = True
                prev = stored
                count += 1
        if not seen_head:
            return False, count, "la cabeza guardada no está en la cadena: log truncado o reescrito"
        return True, count, None
