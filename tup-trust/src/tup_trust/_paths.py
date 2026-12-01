"""Default folder when the caller gives none: $TUP_TRUST_HOME, or ~/.tup-trust."""

import os
from pathlib import Path


def default_home() -> str:
    """$TUP_TRUST_HOME, or ~/.tup-trust. Nothing is created until a component needs it."""
    return str(Path(os.environ.get("TUP_TRUST_HOME") or (Path.home() / ".tup-trust")))


def default_keys_dir() -> str:
    """Folder for keys, nonces and revocations when CryptoSigner gets no keys_dir."""
    return os.path.join(default_home(), "keys")
