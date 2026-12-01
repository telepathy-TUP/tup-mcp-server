# tup-trust

The security core of TUP: Ed25519-signed messages checked against keys pinned per sender, anti-replay
(nonce and time window, kept on disk), key revocation and rotation, and a SHA-256 hash-chained audit log
whose records are signed.

It was extracted from the private engine tup-telepathy 3.0.0 so that TUP-MCP no longer needs that engine.
The bytes it signs and writes are the same: [spec/FORMAT.md](https://github.com/telepathy-TUP/tup-mcp-server/blob/main/spec/FORMAT.md) describes them, and the
tests check them against the vectors in [spec/vectors.json](https://github.com/telepathy-TUP/tup-mcp-server/blob/main/spec/vectors.json) and, where the engine is
installed, against the engine itself.

**Status:** version 0.1.0, not on PyPI. Install it from this folder. Licensed under Apache-2.0.

## Install

Python 3.11 or later. The only dependency is `cryptography` (41 or later).

```bash
pip install ./tup-trust          # from the root of the TUP-MCP repository
pip install "./tup-trust[dev]"   # with pytest, to run the tests
```

## Use

```python
import json, os, tempfile
from tup_trust import CryptoSigner, HashChainLog, SignedMessage

home = tempfile.mkdtemp()
alice = CryptoSigner(os.path.join(home, "alice"), sender_id="alice")
bob = CryptoSigner(os.path.join(home, "bob"), sender_id="bob")
alice.initialize()   # creates the key pair the first time, loads it afterwards
bob.initialize()

# Bob pins Alice's public key. He gets it from her out of band, never from the message.
bob.register_trusted_key("alice", alice.get_public_key())

wire = json.dumps(alice.sign({"text": "hola"}, recipient="bob").to_dict())

msg = SignedMessage.from_dict(json.loads(wire))
bob.verify(msg, expected_sender="alice")   # True
bob.verify(msg, expected_sender="alice")   # False: the same message twice is a replay
bob.last_verify_error                      # 'nonce repetido (replay)'

log = HashChainLog(os.path.join(home, "bob", "audit.jsonl"),
                   signing_key=bob.key_manager.private_key)
log.append({"event": "received", "sender": "alice", "message": json.loads(wire)})
head = log.head()   # keep it somewhere the log's writer cannot change
HashChainLog.verify(log.path, expected_head=head["hash"],
                    public_key_hex=bob.get_public_key())   # (True, 1, None)
```

Pinned keys live in memory. The application stores them and pins them again when it starts (TUP-MCP keeps
them in `trusted_keys.json`).

## What `CryptoSigner.verify()` checks

It returns `True` only if all of these hold, in this order. Otherwise it returns `False`, and
`last_verify_error` says why.

1. The members have the right types and `sender_id` is not empty.
2. The sender is `expected_sender`, if you give one.
3. `public_key` is a valid key. It is not on the revocation list, and it is pinned for that `sender_id`.
   The key a message carries is never trusted by itself.
4. The recipient is `expected_recipient`, if you give one. If you don't, a message addressed to someone else
   is rejected.
5. The Ed25519 signature is valid for the signed bytes (FORMAT.md 3.2).
6. The message is fresh. Its time is within ±300 seconds, and the pair (sender, nonce) is seen only once.
   This runs only after the signature is valid, so forged messages cannot use up other people's nonces.

## Files

`CryptoSigner(keys_dir)` keeps these files in `keys_dir`. The default is `$TUP_TRUST_HOME/keys`, or
`~/.tup-trust/keys`.

| File | Content |
|---|---|
| `private_key.pem` | Ed25519 private key, PKCS#8, **not encrypted**. Created with mode 0600 on Linux and macOS |
| `public_key.pem` | The public key |
| `replay_nonces.jsonl` | Nonces seen within the window, so that a restart does not open a replay |
| `revocation_list.json` | Revoked keys. If it cannot be read, every key counts as revoked |
| `key_archive.json`, `rotation_history.jsonl` | Earlier keys and the rotation history |

## Differences from the engine

- Its own default folder: `~/.tup-trust`, or `$TUP_TRUST_HOME`.
- `HashChainLog.append()` refuses NaN and infinities before writing anything, and raises `ValueError`.
  `HashChainLog.verify()` rejects those values, duplicate keys and invalid UTF-8.
  `compute_record_hash(record, strict=True)` refuses them too. For any other record it gives the same hash.
- No module-level instances, no demo code, no emojis in the log messages.
- Only the parts TUP-MCP uses: crypto, audit_log and key_policy. `CryptoSigner(responder=...)` accepts any
  object with `allows()` and `observe_verification()`, such as the engine's SecurityResponder.

## Limits

- The private key sits unencrypted on disk. On Windows the file mode is not applied, so the folder's
  permissions protect it.
- Replay state is loaded when a signer starts. Two processes that verify for the same agent at the same
  time do not see each other's nonces.
- Messages more than 300 seconds old, or from more than 300 seconds in the future, are rejected. Clocks
  must be roughly in sync.
- The revocation list is local. Nothing distributes it to other machines.
- The audit log shows that records were deleted from its end only if you saved a head elsewhere. Whoever
  holds the log's signing key can rewrite it.
- It has not been audited by a third party.

## Tests

```bash
cd tup-trust
python -m pytest
```

On Windows 11 with Python 3.11.9, in a fresh environment without the engine: 83 passed and 6 skipped. With
the engine installed: 88 passed and 1 skipped. The 5 tests in `test_engine_compat.py` run only where
tup-telepathy is installed. They sign and verify across the two, use a keys folder the engine created, and
continue its audit logs. The other skipped test checks the private key's file mode, which Windows does not
apply.

## License

Apache-2.0. See [LICENSE](https://github.com/telepathy-TUP/tup-mcp-server/blob/main/tup-trust/LICENSE) and [NOTICE](https://github.com/telepathy-TUP/tup-mcp-server/blob/main/tup-trust/NOTICE). Copyright 2025-2026 Zhofri Guaman.

---

## Resumen en español

tup-trust es el núcleo de seguridad de TUP: mensajes firmados con Ed25519 y verificados contra claves fijadas
por emisor, anti-replay (nonce y ventana de tiempo, guardados en disco), revocación y rotación de claves, y un
registro de auditoría encadenado con SHA-256 y firmado. Sale del motor privado tup-telepathy 3.0.0 con los
mismos formatos (ver [spec/FORMAT.md](https://github.com/telepathy-TUP/tup-mcp-server/blob/main/spec/FORMAT.md)), para que TUP-MCP ya no dependa de ese motor.

- Se instala desde esta carpeta con `pip install ./tup-trust`. Todavía no está en PyPI.
- La clave privada se guarda sin cifrar. En Windows la protegen los permisos de la carpeta.
- Las claves fijadas viven en memoria: la aplicación las guarda y las vuelve a fijar al arrancar.
- Licencia Apache-2.0.
