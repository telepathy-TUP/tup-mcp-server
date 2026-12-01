# tup_trust/crypto.py
"""
Mensajes firmados con Ed25519, claves fijadas por emisor y anti-replay.

Extraído de tup-telepathy 3.0.0 (telepathy/security/crypto.py) con la misma lógica y
el mismo formato: un mensaje firmado con uno se verifica con el otro. El formato está
descrito en spec/FORMAT.md.

- SignedMessage: payload, timestamp, nonce, emisor, clave y destinatario firmados.
- CryptoSigner: firma, y verifica contra la clave FIJADA para el emisor (nunca contra
  la que trae el mensaje), con lista de revocación y anti-replay guardado en disco.
- KeyManager: par de claves Ed25519 en PEM (la privada con permisos 0600).
- ReplayGuard: ventana de tiempo y nonce por emisor.

IMPORTANTE: La clave privada NUNCA debe comitearse a git.
"""
import os
import contextlib
import json
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, Dict, Any, Set
from dataclasses import dataclass, asdict
import threading
import logging

from ._paths import default_keys_dir
from .key_policy import KeyRotationPolicy, KeyRevocationList

# Import condicional para compatibilidad
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey
    )
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    Ed25519PrivateKey = None
    Ed25519PublicKey = None

logger = logging.getLogger('tup_trust.crypto')


# =============================================================================
# ESTRUCTURAS DE DATOS
# =============================================================================

@dataclass
class SignedMessage:
    """
    Mensaje firmado con timestamp, nonce y firma Ed25519.

    - payload: datos (JSON serializable)
    - timestamp: ISO UTC de cuando se firmó
    - signature: firma Ed25519 en hex
    - public_key: clave pública que dice usar el emisor (verify() NO confía en ella:
      solo la acepta si está fijada para sender_id)
    - nonce: aleatorio, para anti-replay
    - recipient: destinatario previsto (opcional). Si viene, va firmado: un mensaje
      para "bob" no se puede reenviar a "carol" (ataque A15 del red team).
    """
    payload: Dict[str, Any]
    timestamp: str
    signature: str
    public_key: str
    version: str = "1.2"
    sender_id: str = ""
    nonce: str = ""
    recipient: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> 'SignedMessage':
        known = {k: data[k] for k in cls.__dataclass_fields__ if k in data}
        return cls(**known)

    def get_signable_content(self) -> bytes:
        """
        Bytes que se firman. Llevan el prefijo de dominio MSG_DOMAIN para que una
        firma de mensaje nunca sea válida como firma de datos (sign_data) ni al revés
        (ataque A18). Incluyen emisor, clave y destinatario.
        """
        content = {
            'payload': self.payload,
            'timestamp': self.timestamp,
            'version': self.version,
            'sender_id': self.sender_id,
            'public_key': self.public_key,
            'nonce': self.nonce,
        }
        if self.recipient:
            content['recipient'] = self.recipient
        return MSG_DOMAIN + json.dumps(content, sort_keys=True, separators=(',', ':'),
                                       allow_nan=False).encode('utf-8')


MSG_DOMAIN = b"TUP-MSG-v1.2\x00"
DATA_DOMAIN = b"TUP-DATA-v2\x00"


def _lp(b: bytes) -> bytes:
    """Prefijo de longitud (4 bytes big-endian): sin ambigüedad al concatenar campos."""
    return len(b).to_bytes(4, 'big') + b


def _norm_key(public_key_hex: str) -> str:
    """Clave pública canónica: hex en minúsculas (evita evadir la revocación con mayúsculas, A10)."""
    if not isinstance(public_key_hex, str):
        raise ValueError("clave pública debe ser texto hex")
    k = public_key_hex.strip().lower()
    if len(k) != 64:
        raise ValueError("clave pública Ed25519 debe tener 64 caracteres hex")
    bytes.fromhex(k)
    return k


def _parse_utc(timestamp: str) -> datetime:
    """Parsea un ISO timestamp ('...Z' o con offset) a datetime UTC aware."""
    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ReplayGuard:
    """
    Protección anti-replay: rechaza mensajes con timestamp fuera de la
    ventana permitida o con un (sender_id, nonce) ya visto.

    - Los nonces se olvidan cuando su timestamp sale de la ventana (a partir de ahí
      el control de ventana ya rechaza el mensaje).
    - Topes de memoria (A20): si un emisor o el total llegan al tope, se RECHAZA lo
      nuevo (fail-closed). Nunca se expulsa un nonce vivo: expulsar permitiría replay.
    - Persistencia opcional (A16): con `persist_path`, los nonces aceptados se
      guardan en disco y se recargan al reiniciar; sin eso, reiniciar el proceso
      reabre la ventana de replay.
    """

    def __init__(self, window_seconds: float = 300.0, max_per_sender: int = 100_000,
                 max_entries: int = 1_000_000, persist_path: Optional[str] = None):
        self.window = timedelta(seconds=window_seconds)
        self.max_per_sender = max_per_sender
        self.max_entries = max_entries
        self.persist_path = persist_path
        self._seen: Dict[Tuple[str, str], datetime] = {}
        self._per_sender: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._last_prune: Optional[datetime] = None
        self._fh = None
        if persist_path:
            self._load(persist_path)

    def _load(self, path: str) -> None:
        now = datetime.now(timezone.utc)
        cutoff = now - self.window
        kept = []
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    try:
                        sender, nonce, ts = json.loads(line)
                        t = _parse_utc(ts)
                    except Exception:
                        continue  # línea dañada: se ignora (no puede abrir un replay, solo cerrarlo)
                    if t >= cutoff and (sender, nonce) not in self._seen:
                        self._seen[(sender, nonce)] = t
                        self._per_sender[sender] = self._per_sender.get(sender, 0) + 1
                        kept.append(line if line.endswith('\n') else line + '\n')
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        tmp = path + '.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                f.writelines(kept)
            os.replace(tmp, path)  # compacta: solo nonces aún dentro de la ventana
        except OSError:
            # Windows no deja reemplazar un archivo abierto por otra instancia: se
            # sigue agregando al existente sin compactar (nunca se pierden nonces).
            with contextlib.suppress(OSError):
                os.remove(tmp)
        self._fh = open(path, 'a', encoding='utf-8')

    def check(self, sender_id: str, nonce: str, timestamp: str,
              now: datetime = None) -> Tuple[bool, str]:
        """Comprueba y, si es aceptable, registra el nonce. Devuelve (ok, motivo)."""
        if not isinstance(nonce, str) or not nonce:
            return False, "mensaje sin nonce"
        if len(nonce) > 128:
            return False, "nonce demasiado largo"
        try:
            ts = _parse_utc(timestamp)
        except (ValueError, TypeError, AttributeError):
            return False, f"timestamp inválido: {timestamp!r}"

        now = now or datetime.now(timezone.utc)
        with self._lock:
            self._prune(now)
        if abs(now - ts) > self.window:
            return False, "timestamp fuera de la ventana anti-replay"

        key = (sender_id, nonce)
        with self._lock:
            if key in self._seen:
                return False, "nonce repetido (replay)"
            if self._per_sender.get(sender_id, 0) >= self.max_per_sender:
                return False, "anti-replay lleno para este emisor (fail-closed)"
            if len(self._seen) >= self.max_entries:
                return False, "anti-replay lleno (fail-closed)"
            self._seen[key] = ts
            self._per_sender[sender_id] = self._per_sender.get(sender_id, 0) + 1
            if self._fh is not None:
                self._fh.write(json.dumps([sender_id, nonce, ts.isoformat()]) + '\n')
                self._fh.flush()
        return True, ""

    def _prune(self, now: datetime) -> None:
        # Llamar con el lock tomado. Purga como mucho una vez por segundo (O(n)).
        if self._last_prune is not None and abs(now - self._last_prune) < timedelta(seconds=1):
            return
        self._last_prune = now
        cutoff = now - self.window
        for k in [k for k, ts in self._seen.items() if ts < cutoff]:
            del self._seen[k]
            c = self._per_sender.get(k[0], 1) - 1
            if c <= 0:
                self._per_sender.pop(k[0], None)
            else:
                self._per_sender[k[0]] = c

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __len__(self) -> int:
        return len(self._seen)


# =============================================================================
# GESTOR DE CLAVES
# =============================================================================

class KeyManager:
    """
    Gestiona claves Ed25519 de forma segura.
    
    - Genera keypairs deterministas o aleatorios
    - Persiste claves de forma segura
    - Carga claves existentes
    """
    
    def __init__(self, keys_dir: str = None):
        if keys_dir is None:
            keys_dir = default_keys_dir()
        
        self.keys_dir = keys_dir
        self.private_key_path = os.path.join(keys_dir, 'private_key.pem')
        self.public_key_path = os.path.join(keys_dir, 'public_key.pem')
        
        self._private_key: Optional[Ed25519PrivateKey] = None
        self._public_key: Optional[Ed25519PublicKey] = None
        
        # Crear directorio si no existe (solo el dueño puede listarlo; en Windows el modo se ignora
        # y manda la ACL heredada de la carpeta del usuario)
        os.makedirs(keys_dir, mode=0o700, exist_ok=True)
    
    def generate_keypair(self, deterministic_seed: bytes = None) -> Tuple[bytes, bytes]:
        """
        Genera un nuevo par de claves Ed25519.
        
        Args:
            deterministic_seed: Si se proporciona, genera keypair determinista
                               (útil para reproducibilidad en tests)
        
        Returns:
            (private_key_pem, public_key_pem)
        """
        if not CRYPTO_AVAILABLE:
            logger.error("cryptography no disponible")
            raise ImportError("cryptography library required for Ed25519")
        
        # Generar clave privada
        if deterministic_seed:
            # Para reproducibilidad: derivar seed de 32 bytes
            seed = hashlib.sha256(deterministic_seed).digest()
            self._private_key = Ed25519PrivateKey.from_private_bytes(seed)
        else:
            self._private_key = Ed25519PrivateKey.generate()
        
        self._public_key = self._private_key.public_key()
        
        # Serializar
        private_pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        logger.info("Keypair Ed25519 generado")
        return private_pem, public_pem
    
    def save_keypair(self, private_pem: bytes, public_pem: bytes):
        """Guarda keypair a disco."""
        # Clave privada: sin cifrar en disco, así que se crea con permisos 0600 (solo el dueño).
        # Antes se escribía con los permisos por defecto (0644 en Linux: legible por cualquiera).
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
        fd = os.open(self.private_key_path, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(private_pem)
        with contextlib.suppress(OSError):
            os.chmod(self.private_key_path, 0o600)  # por si el archivo ya existía con otro modo
        
        # Guardar clave pública
        with open(self.public_key_path, 'wb') as f:
            f.write(public_pem)
        
        logger.info(f"Claves guardadas en {self.keys_dir}")
    
    def load_keypair(self) -> bool:
        """
        Carga keypair desde disco.
        
        Returns:
            True si se cargaron correctamente
        """
        if not CRYPTO_AVAILABLE:
            return False
        
        try:
            if os.path.exists(self.private_key_path):
                with open(self.private_key_path, 'rb') as f:
                    private_pem = f.read()
                self._private_key = serialization.load_pem_private_key(
                    private_pem, password=None
                )
                self._public_key = self._private_key.public_key()
                logger.info("Claves cargadas desde disco")
                return True
        except Exception as e:
            logger.warning(f"Error cargando claves: {e}")
        
        return False
    
    def ensure_keypair(self) -> bool:
        """
        Asegura que existe un keypair válido.
        
        - Si existe en disco, lo carga
        - Si no existe, genera uno nuevo
        
        Returns:
            True si hay keypair disponible
        """
        if self._private_key is not None:
            return True
        
        if self.load_keypair():
            return True
        
        # Generar nuevo keypair
        try:
            private_pem, public_pem = self.generate_keypair()
            self.save_keypair(private_pem, public_pem)
            return True
        except Exception as e:
            logger.error(f"Error generando keypair: {e}")
            return False
    
    @property
    def private_key(self) -> Optional[Ed25519PrivateKey]:
        return self._private_key
    
    @property
    def public_key(self) -> Optional[Ed25519PublicKey]:
        return self._public_key
    
    def get_public_key_hex(self) -> str:
        """Retorna clave pública en formato hexadecimal."""
        if self._public_key is None:
            return ""
        
        public_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        return public_bytes.hex()


# =============================================================================
# FIRMADOR CRIPTOGRÁFICO
# =============================================================================

class CryptoSigner:
    """
    Firmador Ed25519 de mensajes TUP.

    Modelo de confianza:
        verify() NO confía en la clave pública que trae el mensaje. Solo
        acepta el mensaje si esa clave está registrada como de confianza
        para su sender_id (register_trusted_key) y no figura en la lista
        de revocación (KeyRevocationList). La propia clave del firmador se
        registra automáticamente al inicializar.

    Anti-replay: nonce + ventana de tiempo, persistido en disco por defecto
    (keys_dir/replay_nonces.jsonl) para que reiniciar no reabra la ventana.

    Respuesta escalonada: si se pasa `responder` (un objeto con allows() y
    observe_verification(), como SecurityResponder de tup-telepathy), los
    rechazos se le informan y se bloquea a emisores u orígenes en cuarentena.

    Uso:
        alice = CryptoSigner(keys_dir_a, sender_id="alice"); alice.initialize()
        bob = CryptoSigner(keys_dir_b, sender_id="bob"); bob.initialize()
        bob.register_trusted_key("alice", alice.get_public_key())
        signed = alice.sign({"key": "value"}, recipient="bob")
        is_valid = bob.verify(signed)
    """

    def __init__(self, keys_dir: str = None, sender_id: str = None,
                 replay_window_seconds: float = 300.0, persist_replay: bool = True,
                 replay_max_per_sender: int = 100_000, replay_max_entries: int = 1_000_000,
                 responder=None):
        self.key_manager = KeyManager(keys_dir)
        keys_dir = self.key_manager.keys_dir
        self.replay_guard = ReplayGuard(
            replay_window_seconds, max_per_sender=replay_max_per_sender,
            max_entries=replay_max_entries,
            persist_path=os.path.join(keys_dir, 'replay_nonces.jsonl') if persist_replay else None)
        self._initialized = False
        self.sender_id = sender_id
        self.responder = responder

        self.revocation_list = KeyRevocationList(
            os.path.join(keys_dir, 'revocation_list.json'))
        self.rotation_policy = KeyRotationPolicy(keys_dir=keys_dir)

        # sender_id -> claves públicas (hex minúsculas) de confianza para ese emisor.
        self._trusted_keys: Dict[str, Set[str]] = {}
        self._trust_lock = threading.Lock()

        # Motivo del último rechazo de verify() (diagnóstico).
        self.last_verify_error: Optional[str] = None

    def initialize(self) -> bool:
        """Inicializa el firmador con keypair."""
        if not CRYPTO_AVAILABLE:
            logger.warning("Cryptography no disponible - firmas deshabilitadas")
            return False

        if self.key_manager.ensure_keypair():
            own_key = self.key_manager.get_public_key_hex()
            if not self.sender_id:
                self.sender_id = hashlib.sha256(own_key.encode()).hexdigest()[:12]
            self.register_trusted_key(self.sender_id, own_key)

            active = self.rotation_policy.get_active_key()
            if active is None or active.public_key_hex != own_key:
                self.rotation_policy.register_key(own_key)

            self._initialized = True
            logger.info("CryptoSigner inicializado")
            return True

        return False

    # -------------------------------------------------------------------------
    # Gestión de confianza
    # -------------------------------------------------------------------------

    def register_trusted_key(self, sender_id: str, public_key_hex: str) -> None:
        """Fija una clave pública como de confianza para un emisor."""
        if not sender_id or not public_key_hex:
            raise ValueError("sender_id y public_key_hex son obligatorios")
        key = _norm_key(public_key_hex)
        with self._trust_lock:
            self._trusted_keys.setdefault(sender_id, set()).add(key)

    def is_trusted_key(self, public_key_hex: str, sender_id: str = None) -> bool:
        """True si la clave está fijada (para sender_id, o para cualquiera) y no revocada."""
        try:
            key = _norm_key(public_key_hex)
        except ValueError:
            return False
        if self.revocation_list.is_revoked(key):
            return False
        with self._trust_lock:
            if sender_id is not None:
                return key in self._trusted_keys.get(sender_id, set())
            return any(key in keys for keys in self._trusted_keys.values())

    def _senders_for_key(self, key: str) -> list:
        with self._trust_lock:
            return [s for s, keys in self._trusted_keys.items() if key in keys]

    def revoke_key(self, public_key_hex: str, reason: str) -> None:
        """Revoca una clave: verify() rechazará todo lo firmado con ella."""
        key = _norm_key(public_key_hex)
        self.revocation_list.revoke(key, reason)
        self.rotation_policy.revoke_key(key, reason)

    def rotate_key(self) -> str:
        """
        Rota la clave propia (KeyRotationPolicy). La clave anterior sigue
        siendo de confianza para firmas antiguas salvo que se revoque.

        Returns:
            Nueva clave pública en hex.
        """
        if not self.is_available:
            raise RuntimeError("CryptoSigner no inicializado")
        _, new_record = self.rotation_policy.rotate_keys(self.key_manager)
        self.register_trusted_key(self.sender_id, new_record.public_key_hex)
        return new_record.public_key_hex

    def _reject(self, reason: str) -> bool:
        self.last_verify_error = reason
        logger.warning(f"Verificación rechazada: {reason}")
        return False

    @property
    def is_available(self) -> bool:
        """Verifica si la firma está disponible."""
        return CRYPTO_AVAILABLE and self._initialized

    def sign(self, payload: Dict[str, Any], recipient: str = "") -> SignedMessage:
        """
        Firma un payload con timestamp y nonce.

        Args:
            payload: Diccionario a firmar (JSON serializable, sin NaN/inf)
            recipient: destinatario previsto; recomendado para comandos (evita reenvíos)
        """
        if not self.is_available:
            raise RuntimeError("CryptoSigner no inicializado")

        msg = SignedMessage(
            payload=payload,
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            signature="",
            public_key=self.key_manager.get_public_key_hex(),
            sender_id=self.sender_id,
            nonce=secrets.token_hex(16),
            recipient=recipient or "",
        )
        msg.signature = self.key_manager.private_key.sign(msg.get_signable_content()).hex()
        return msg

    def verify(self, signed_message: SignedMessage,
               expected_sender: str = None,
               check_replay: bool = True,
               expected_recipient: str = None,
               source: str = None) -> bool:
        """
        Verifica un mensaje firmado contra la clave de confianza de su emisor.

        Args:
            signed_message: Mensaje firmado a verificar
            expected_sender: Si se indica, el mensaje debe venir de este emisor
            check_replay: Si True (por defecto), rechaza timestamps fuera de
                ventana y nonces repetidos. Cada mensaje se acepta UNA vez.
            expected_recipient: Si se indica, el mensaje debe estar dirigido a él.
                Si no, un mensaje con destinatario solo se acepta si es este firmador.
            source: origen de transporte (IP, conexión) para la respuesta escalonada.

        Returns:
            True solo si: la clave está fijada para sender_id, no está revocada,
            la firma Ed25519 es válida, el destinatario cuadra y no es un replay.
        """
        self.last_verify_error = None
        ok = self._verify(signed_message, expected_sender, check_replay, expected_recipient, source)
        if self.responder is not None:
            try:
                self.responder.observe_verification(signed_message, ok, self.last_verify_error, source=source)
            except Exception as e:  # la respuesta escalonada nunca debe tumbar la verificación
                logger.error(f"responder falló: {e}")
        return ok

    def _verify(self, m, expected_sender, check_replay, expected_recipient, source) -> bool:
        if not CRYPTO_AVAILABLE:
            logger.warning("Verificación no disponible sin cryptography")
            return False
        try:
            if not isinstance(m, SignedMessage):
                return self._reject("no es un SignedMessage")
            for name in ("sender_id", "public_key", "signature", "nonce", "timestamp", "version", "recipient"):
                if not isinstance(getattr(m, name), str):
                    return self._reject(f"campo {name} con tipo inválido")
            sender = m.sender_id
            if not sender:
                return self._reject("mensaje sin sender_id")
            if self.responder is not None:
                if not self.responder.allows(sender):
                    return self._reject(f"emisor {sender!r} en cuarentena")
                if source is not None and not self.responder.allows(f"src:{source}"):
                    return self._reject(f"origen {source!r} en cuarentena")
            if expected_sender is not None and sender != expected_sender:
                return self._reject(
                    f"emisor inesperado: {sender!r} (se esperaba {expected_sender!r})")
            try:
                key = _norm_key(m.public_key)
            except ValueError as e:
                return self._reject(f"clave pública inválida: {e}")
            if self.revocation_list.is_revoked(key):
                return self._reject(f"clave revocada para emisor {sender!r}")
            with self._trust_lock:
                trusted = key in self._trusted_keys.get(sender, set())
            if not trusted:
                return self._reject(f"clave no registrada como de confianza para {sender!r}")
            if expected_recipient is not None:
                if m.recipient != expected_recipient:
                    return self._reject(f"destinatario {m.recipient!r} (se esperaba {expected_recipient!r})")
            elif m.recipient and self.sender_id and m.recipient != self.sender_id:
                return self._reject(f"mensaje dirigido a {m.recipient!r}, no a {self.sender_id!r}")

            sig = m.signature
            if len(sig) != 128:
                return self._reject("firma con longitud inválida")
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(sig), m.get_signable_content())

            # Anti-replay solo tras firma válida: así un atacante no puede
            # "quemar" nonces ajenos enviando mensajes falsos.
            if check_replay:
                ok, reason = self.replay_guard.check(sender, m.nonce, m.timestamp)
                if not ok:
                    return self._reject(reason)
            return True

        except InvalidSignature:
            return self._reject("firma inválida")
        except RecursionError:
            return self._reject("payload demasiado anidado")
        except Exception as e:
            return self._reject(f"error verificando: {type(e).__name__}: {e}")

    # -------------------------------------------------------------------------
    # Datos en reposo (no mensajes)
    # -------------------------------------------------------------------------

    def _data_bytes(self, sender_id: str, timestamp: str, data: bytes) -> bytes:
        return DATA_DOMAIN + _lp(sender_id.encode('utf-8')) + _lp(timestamp.encode('utf-8')) + _lp(data)

    def sign_data(self, data: bytes) -> Tuple[bytes, str]:
        """
        Firma datos binarios EN REPOSO (archivos, entradas congeladas).

        Formato: dominio 'TUP-DATA-v2' + emisor + timestamp + datos, cada campo con
        prefijo de longitud (sin el separador '|' que permitía A17/A18).
        No lleva nonce: para mensajes entre pares usar sign()/verify().

        Returns:
            (signature_bytes, timestamp)
        """
        if not self.is_available:
            raise RuntimeError("CryptoSigner no inicializado")
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return self.key_manager.private_key.sign(self._data_bytes(self.sender_id, timestamp, data)), timestamp

    def verify_data(self, data: bytes, signature: bytes, timestamp: str,
                    public_key_hex: str = None, expected_sender: str = None) -> bool:
        """
        Verifica una firma de sign_data().

        Args:
            public_key_hex: clave del firmante (por defecto, la propia). Debe estar
                fijada y no revocada.
            expected_sender: emisor al que debe pertenecer esa clave. Si se omite,
                se acepta cualquier emisor para el que la clave esté fijada (el
                emisor va firmado, así que no se puede cambiar).
        """
        if not CRYPTO_AVAILABLE:
            return False
        try:
            _parse_utc(timestamp)
            key = _norm_key(public_key_hex or self.key_manager.get_public_key_hex())
            if self.revocation_list.is_revoked(key):
                return False
            senders = [expected_sender] if expected_sender is not None else self._senders_for_key(key)
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
            for s in senders:
                if not self.is_trusted_key(key, s):
                    continue
                try:
                    pub.verify(signature, self._data_bytes(s, timestamp, data))
                    return True
                except InvalidSignature:
                    continue
            return False
        except Exception as e:
            logger.debug(f"verify_data rechazado: {e}")
            return False

    def get_public_key(self) -> str:
        """Retorna clave pública en hex."""
        return self.key_manager.get_public_key_hex()


def is_crypto_available() -> bool:
    """Verifica si la criptografía está disponible."""
    return CRYPTO_AVAILABLE
