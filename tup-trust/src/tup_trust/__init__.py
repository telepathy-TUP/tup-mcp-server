"""
tup-trust: the security core of TUP.

Ed25519-signed messages checked against keys pinned per sender, anti-replay (nonce and
time window, kept on disk), key revocation and rotation, and a SHA-256 hash-chained
audit log whose records are signed. Extracted from tup-telepathy 3.0.0 with the same
formats, described in spec/FORMAT.md.
"""

from .audit_log import GENESIS, HashChainLog, compute_record_hash, parse_record
from .crypto import (
    DATA_DOMAIN,
    MSG_DOMAIN,
    CryptoSigner,
    KeyManager,
    ReplayGuard,
    SignedMessage,
    is_crypto_available,
)
from .key_policy import KeyRecord, KeyRevocationList, KeyRotationPolicy

__version__ = "0.1.0"

__all__ = [
    "CryptoSigner",
    "DATA_DOMAIN",
    "GENESIS",
    "HashChainLog",
    "KeyManager",
    "KeyRecord",
    "KeyRevocationList",
    "KeyRotationPolicy",
    "MSG_DOMAIN",
    "ReplayGuard",
    "SignedMessage",
    "compute_record_hash",
    "is_crypto_available",
    "parse_record",
]
