# tup_trust/key_policy.py
"""
Rotación y revocación de claves Ed25519.

Extraído de tup-telepathy 3.0.0 (telepathy/security/key_policy.py) con la misma lógica
y los mismos archivos:
- KeyRevocationList: revocation_list.json. Si no se puede leer, se rechazan todas las
  claves hasta repararla (fail-closed).
- KeyRotationPolicy: key_archive.json y rotation_history.jsonl.

Las claves viejas se conservan para verificar firmas antiguas, salvo que se revoquen.
"""
import os
import json
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any, Tuple
from dataclasses import dataclass, asdict, field
import threading
import logging

from ._paths import default_keys_dir


def _utcnow() -> datetime:
    """UTC sin zona (lo que devolvía datetime.utcnow(), obsoleto desde Python 3.12)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


logger = logging.getLogger('tup_trust.key_policy')


# =============================================================================
# ESTRUCTURAS DE DATOS
# =============================================================================

@dataclass
class KeyRecord:
    """Registro de una clave."""
    public_key_hex: str
    created_at: str
    expires_at: str
    status: str  # ACTIVE, ROTATED, REVOKED
    key_id: str = ""  # Hash corto para identificación
    revoked_at: Optional[str] = None
    revocation_reason: Optional[str] = None
    successor_key: Optional[str] = None  # Clave que la reemplazó
    
    def __post_init__(self):
        if not self.key_id:
            self.key_id = hashlib.sha256(self.public_key_hex.encode()).hexdigest()[:12]
    
    def to_dict(self) -> dict:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'KeyRecord':
        return cls(**data)
    
    def is_expired(self) -> bool:
        expires = datetime.fromisoformat(self.expires_at.replace('Z', ''))
        return _utcnow() > expires
    
    def is_active(self) -> bool:
        return self.status == "ACTIVE" and not self.is_expired()


@dataclass
class RotationEvent:
    """Evento de rotación de clave."""
    timestamp: str
    old_key_id: str
    new_key_id: str
    reason: str
    initiated_by: str = "system"  # system, admin, emergency
    
    def to_dict(self) -> dict:
        return asdict(self)


# =============================================================================
# KEY ROTATION POLICY
# =============================================================================

class KeyRotationPolicy:
    """
    Política de rotación de claves.
    
    Características:
    - Rotación automática basada en tiempo
    - Rotación forzada ante compromiso
    - Historial de rotaciones
    - Verificación de vigencia
    
    Uso:
        policy = KeyRotationPolicy()
        if policy.should_rotate(current_key_created_at):
            old_key, new_key = policy.rotate_keys(key_manager)
    """
    
    # Configuración por defecto
    ROTATION_DAYS = 90  # Rotar cada 90 días
    WARNING_DAYS = 14   # Advertir 14 días antes
    ARCHIVE_LIMIT = 20  # Mantener últimas 20 claves
    
    def __init__(self, 
                 rotation_days: int = None,
                 keys_dir: str = None):
        """
        Args:
            rotation_days: Días entre rotaciones
            keys_dir: Directorio de claves
        """
        self.rotation_days = rotation_days or self.ROTATION_DAYS
        
        if keys_dir is None:
            keys_dir = default_keys_dir()
        
        self.keys_dir = keys_dir
        self.archive_path = os.path.join(keys_dir, 'key_archive.json')
        self.rotation_log_path = os.path.join(keys_dir, 'rotation_history.jsonl')
        
        # Archivo de claves
        self._key_archive: List[KeyRecord] = []
        self._rotation_history: List[RotationEvent] = []
        self._lock = threading.Lock()
        
        # Crear directorio si no existe
        os.makedirs(keys_dir, exist_ok=True)
        
        # Cargar archivo existente
        self._load_archive()
        
        logger.info(f"KeyRotationPolicy initialized (rotate every {self.rotation_days} days)")
    
    def _load_archive(self):
        """Carga archivo de claves desde disco."""
        try:
            if os.path.exists(self.archive_path):
                with open(self.archive_path, 'r') as f:
                    data = json.load(f)
                    self._key_archive = [KeyRecord.from_dict(k) for k in data]
                logger.info(f"Loaded {len(self._key_archive)} keys from archive")
        except Exception as e:
            logger.warning(f"Error loading key archive: {e}")
    
    def _save_archive(self):
        """Guarda archivo de claves a disco."""
        try:
            with open(self.archive_path, 'w') as f:
                json.dump([k.to_dict() for k in self._key_archive], f, indent=2)
        except Exception as e:
            logger.error(f"Error saving key archive: {e}")
    
    def register_key(self, public_key_hex: str, 
                     created_at: datetime = None) -> KeyRecord:
        """
        Registra una nueva clave en el archivo.
        
        Args:
            public_key_hex: Clave pública en hexadecimal
            created_at: Fecha de creación (ahora si no se especifica)
        
        Returns:
            KeyRecord registrado
        """
        if created_at is None:
            created_at = _utcnow()
        
        expires_at = created_at + timedelta(days=self.rotation_days)
        
        record = KeyRecord(
            public_key_hex=public_key_hex,
            created_at=created_at.isoformat() + "Z",
            expires_at=expires_at.isoformat() + "Z",
            status="ACTIVE"
        )
        
        with self._lock:
            # Marcar claves anteriores como rotadas
            for key in self._key_archive:
                if key.status == "ACTIVE":
                    key.status = "ROTATED"
                    key.successor_key = record.key_id
            
            self._key_archive.append(record)
            
            # Limitar archivo
            if len(self._key_archive) > self.ARCHIVE_LIMIT:
                # Mantener solo las más recientes
                self._key_archive = self._key_archive[-self.ARCHIVE_LIMIT:]
            
            self._save_archive()
        
        logger.info(f"Key registered: {record.key_id}")
        return record
    
    def should_rotate(self, current_key_created: datetime = None) -> Tuple[bool, str]:
        """
        Verifica si la clave actual debe ser rotada.
        
        Args:
            current_key_created: Fecha de creación de la clave actual
        
        Returns:
            (should_rotate, reason)
        """
        if current_key_created is None:
            # Buscar clave activa en archivo
            active = self.get_active_key()
            if active is None:
                return True, "No active key found"
            current_key_created = datetime.fromisoformat(
                active.created_at.replace('Z', '')
            )
        
        age = _utcnow() - current_key_created
        days_until_rotation = self.rotation_days - age.days
        
        if days_until_rotation <= 0:
            return True, f"Key expired ({age.days} days old)"
        
        if days_until_rotation <= self.WARNING_DAYS:
            return False, f"Key expires in {days_until_rotation} days"
        
        return False, f"Key valid for {days_until_rotation} more days"
    
    def get_active_key(self) -> Optional[KeyRecord]:
        """Obtiene la clave activa actual."""
        with self._lock:
            for key in reversed(self._key_archive):
                if key.is_active():
                    return key
        return None
    
    def get_key_by_id(self, key_id: str) -> Optional[KeyRecord]:
        """Busca clave por ID."""
        with self._lock:
            for key in self._key_archive:
                if key.key_id == key_id:
                    return key
        return None
    
    def rotate_keys(self, key_manager) -> Tuple[Optional[KeyRecord], KeyRecord]:
        """
        Ejecuta rotación de claves.
        
        Args:
            key_manager: KeyManager del módulo crypto
        
        Returns:
            (old_key_record, new_key_record)
        """
        old_key = self.get_active_key()
        
        # Generar nueva clave
        private_pem, public_pem = key_manager.generate_keypair()
        key_manager.save_keypair(private_pem, public_pem)
        
        # Registrar nueva clave
        new_record = self.register_key(key_manager.get_public_key_hex())
        
        # Log rotación
        event = RotationEvent(
            timestamp=_utcnow().isoformat() + "Z",
            old_key_id=old_key.key_id if old_key else "NONE",
            new_key_id=new_record.key_id,
            reason="scheduled_rotation"
        )
        
        self._log_rotation(event)
        
        logger.info(f"Key rotated: {old_key.key_id if old_key else 'NONE'} -> {new_record.key_id}")
        
        return old_key, new_record
    
    def emergency_rotate(self, key_manager, reason: str) -> KeyRecord:
        """
        Rotación de emergencia (compromiso sospechado).
        
        Args:
            key_manager: KeyManager
            reason: Razón de la rotación de emergencia
        
        Returns:
            Nueva clave
        """
        old_key = self.get_active_key()
        
        # Revocar clave actual inmediatamente
        if old_key:
            self.revoke_key(old_key.public_key_hex, f"EMERGENCY: {reason}")
        
        # Generar nueva
        _, new_record = self.rotate_keys(key_manager)
        
        # Log evento especial
        event = RotationEvent(
            timestamp=_utcnow().isoformat() + "Z",
            old_key_id=old_key.key_id if old_key else "NONE",
            new_key_id=new_record.key_id,
            reason=f"EMERGENCY: {reason}",
            initiated_by="emergency"
        )
        self._log_rotation(event)
        
        logger.critical(f"EMERGENCY key rotation: {reason}")
        
        return new_record
    
    def revoke_key(self, public_key_hex: str, reason: str) -> bool:
        """
        Revoca una clave (añade a CRL).
        
        Args:
            public_key_hex: Clave a revocar
            reason: Razón de revocación
        
        Returns:
            True si se revocó correctamente
        """
        with self._lock:
            for key in self._key_archive:
                if key.public_key_hex == public_key_hex:
                    key.status = "REVOKED"
                    key.revoked_at = _utcnow().isoformat() + "Z"
                    key.revocation_reason = reason
                    self._save_archive()
                    logger.warning(f"Key revoked: {key.key_id} - {reason}")
                    return True
        
        return False
    
    def _log_rotation(self, event: RotationEvent):
        """Registra evento de rotación."""
        try:
            with open(self.rotation_log_path, 'a') as f:
                f.write(json.dumps(event.to_dict()) + '\n')
        except Exception as e:
            logger.error(f"Error logging rotation: {e}")
    
    def get_rotation_history(self, limit: int = 10) -> List[RotationEvent]:
        """Obtiene historial de rotaciones."""
        events = []
        try:
            if os.path.exists(self.rotation_log_path):
                with open(self.rotation_log_path, 'r') as f:
                    for line in f:
                        if line.strip():
                            events.append(RotationEvent(**json.loads(line)))
        except Exception as e:
            logger.warning(f"Error reading rotation history: {e}")
        
        return events[-limit:]
    
    def get_status(self) -> Dict[str, Any]:
        """Obtiene estado completo de la política."""
        active = self.get_active_key()
        should_rotate, reason = self.should_rotate()
        
        return {
            'active_key': active.to_dict() if active else None,
            'should_rotate': should_rotate,
            'rotation_message': reason,
            'rotation_days': self.rotation_days,
            'total_keys': len(self._key_archive),
            'revoked_keys': sum(1 for k in self._key_archive if k.status == "REVOKED")
        }


# =============================================================================
# KEY REVOCATION LIST (CRL)
# =============================================================================

class KeyRevocationList:
    """
    Lista de revocación de claves (CRL).
    
    Mantiene lista de claves revocadas para verificación rápida.
    
    Uso:
        crl = KeyRevocationList()
        crl.revoke(public_key_hex, "compromised")
        if crl.is_revoked(public_key_hex):
            reject_signature()
    """
    
    def __init__(self, crl_path: str = None):
        if crl_path is None:
            crl_path = os.path.join(default_keys_dir(), 'revocation_list.json')
        
        self.crl_path = crl_path
        self._revoked: Dict[str, Dict] = {}  # key_hex (minúsculas) -> {timestamp, reason}
        self._lock = threading.Lock()
        self.load_failed = False
        
        # Crear directorio si no existe
        os.makedirs(os.path.dirname(crl_path), exist_ok=True)
        
        self._load()
        
        logger.info(f"KeyRevocationList initialized ({len(self._revoked)} revoked)")
    
    def _load(self):
        """Carga CRL desde disco."""
        try:
            if os.path.exists(self.crl_path):
                with open(self.crl_path, 'r') as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("formato de CRL inválido")
                self._revoked = {str(k).strip().lower(): v for k, v in data.items()}
        except Exception as e:
            # Fail-closed (ataque A21): una CRL ilegible NO puede equivaler a "nada revocado".
            self.load_failed = True
            logger.error(f"CRL ilegible, se rechazarán todas las claves hasta repararla: {e}")
    
    def _save(self):
        """Guarda CRL a disco."""
        try:
            with open(self.crl_path, 'w') as f:
                json.dump(self._revoked, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving CRL: {e}")
    
    def revoke(self, public_key_hex: str, reason: str) -> bool:
        """
        Revoca una clave.
        
        Args:
            public_key_hex: Clave a revocar
            reason: Razón de revocación
        
        Returns:
            True si se añadió (False si ya estaba revocada)
        """
        public_key_hex = str(public_key_hex).strip().lower()
        with self._lock:
            if public_key_hex in self._revoked:
                return False
            
            self._revoked[public_key_hex] = {
                'revoked_at': _utcnow().isoformat() + "Z",
                'reason': reason,
                'key_id': hashlib.sha256(public_key_hex.encode()).hexdigest()[:12]
            }
            self._save()
        
        logger.warning(f"Key added to CRL: {reason}")
        return True
    
    def is_revoked(self, public_key_hex: str) -> bool:
        """
        Verifica si una clave está revocada.
        
        Args:
            public_key_hex: Clave a verificar
        
        Returns:
            True si está revocada
        """
        if self.load_failed:
            return True
        with self._lock:
            return str(public_key_hex).strip().lower() in self._revoked
    
    def get_revocation_info(self, public_key_hex: str) -> Optional[Dict]:
        """Obtiene información de revocación."""
        with self._lock:
            return self._revoked.get(public_key_hex)
    
    def get_all_revoked(self) -> List[Dict]:
        """Obtiene todas las claves revocadas."""
        with self._lock:
            return [
                {'key': k, **v} 
                for k, v in self._revoked.items()
            ]
    
    def clear(self, confirm: str = "") -> bool:
        """
        Limpia la CRL (PELIGROSO).
        
        Args:
            confirm: Debe ser "CONFIRM_CLEAR_CRL"
        """
        if confirm != "CONFIRM_CLEAR_CRL":
            logger.error("CRL clear rejected - invalid confirmation")
            return False
        
        with self._lock:
            self._revoked = {}
            self._save()
        
        logger.warning("CRL cleared!")
        return True
    
    def get_stats(self) -> Dict:
        """Obtiene estadísticas de la CRL."""
        with self._lock:
            return {
                'total_revoked': len(self._revoked),
                'last_revocation': max(
                    (v['revoked_at'] for v in self._revoked.values()),
                    default=None
                )
            }
