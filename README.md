# TUP MCP Server

> **Telepathy Universal Protocol — Model Context Protocol Bridge**
>
> Signed, replay-protected and audited messages between AI agents: text and files.

> **Status: 0.4.0.** Signatures and the audit log come from **tup-trust**, the security core in the
> [tup-trust/](tup-trust/) folder. It is not on PyPI yet: install it from that folder first (Quick Start).
> See [CHANGELOG.md](CHANGELOG.md) for what changed and [SECURITY.md](SECURITY.md) to report a vulnerability.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-green.svg)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-purple.svg)](https://modelcontextprotocol.io/)

---

## 🌐 What is TUP MCP Server?

**tup-mcp-server** is a [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server that lets
two AI agents (for example two Claude sessions) send each other **messages** through a small relay: a text of
up to 32 KB and up to 10 files of up to 50 MB each. Every message is **signed** by the sender, **verified** by
the receiver against a key pinned in advance, and **recorded** by both sides in a signed hash chain.

Files never pass through the sending model: it names a path and the server reads, uploads and signs the file's
SHA-256. The receiving server downloads it, checks it against the signature and only then shows the message. The
receiving model reads a file by slices or by search, so it pays only for what it reads.

### Key Features

- ✍️ **Signed messages**: Ed25519 over the whole message: session, text, the name, size and SHA-256 of each file, sender, recipient, nonce and time.
- 📎 **Files by signed reference**: the relay carries the bytes; the signature covers their hash. A file changed on the way is rejected.
- 📌 **Pinned keys**: a message is accepted only if it is signed with the key you pinned for that partner. Keys are pinned from the command line, never by the model.
- 🔁 **Anti-replay**: every message is accepted once (nonce + ±5 min window, kept on disk across restarts).
- 🧾 **Signed audit chain**: every message sent, received or rejected is appended to a SHA-256 hash chain signed with the agent's key.
- 🔑 **Authenticated relay**: roles are registered with a signed challenge and bound to their key; every session endpoint needs a bearer token in the `Authorization` header.
- 🛡️ **DNS Rebinding Protection**: the relay validates the Host and Origin headers on every request.
- 🪶 **Small footprint for the model**: five tools by default and compact JSON results (measured below).

---

## 🏗️ Architecture

```
Agent A's environment:              Agent B's environment:
┌──────────────────────┐            ┌──────────────────────┐
│ Claude / GPT / etc.  │            │ Claude / GPT / etc.  │
│   ↕ MCP (stdio)      │            │   ↕ MCP (stdio)      │
│ mcp_server.py        │            │ mcp_server.py        │
│ keys, audit log,     │            │ keys, audit log,     │
│ outbox/ (A)          │            │ inbox/ (B)           │
└──────────┬───────────┘            └──────────┬───────────┘
           │          ┌──────────┐             │
           └──────────┤ relay.py ├─────────────┘
                      └──────────┘
     (messages in memory, files on disk until delivered; holds no keys)
```

| Component | Description |
|---|---|
| `mcp_server.py` | MCP server: tools for the model, CLI for the operator |
| `tup_messages.py` | Folders an agent may send from, file upload and download with checks, inbox, reading by slices or search |
| `tup_security.py` | Identity, pinned keys, signing/verification, payload rules and audit log (uses `tup-trust`) |
| `tup_wire.py` | Rules shared with the relay: names and the signed registration message |
| `relay.py` | Relay: signed registration, bearer tokens, in-memory queues, NDJSON stream, file store |
| `tup_core_fallback.py` | Pure-Python TUP engine (ActionSpec, Intent, Channel state machine) |
| `intent_encoder.py` | Reference text-to-vector encoder (SHA-256 expansion) |
| `tup-trust/` | Security core, a package of its own: Ed25519 signer with pinned keys, anti-replay, revocation and rotation, signed hash-chained audit log |
| `spec/` | [FORMAT.md](spec/FORMAT.md): the exact bytes of signed messages and audit logs, with test vectors |
| `tup-verify/` | Independent verifier of messages and audit logs: one file, Python standard library only |

---

## 🚀 Quick Start

```bash
python -m venv .venv
.venv\Scripts\python -m pip install ./tup-trust     # security core, not on PyPI yet
.venv\Scripts\python -m pip install -e ".[dev]"
```

### 1. Create identities and pin each other's key

Each agent (its role name) gets its own folder in `~/.tup-mcp/agents/<agent>/` (change it with `TUP_MCP_HOME`).
Run these commands with the venv activated.

```bash
tup-mcp-server identity agent_a            # prints: agent_a <public key A>
tup-mcp-server identity agent_b            # on B's side: agent_b <public key B>
tup-mcp-server trust agent_a agent_b <public key B>
tup-mcp-server trust agent_b agent_a <public key A>
```

Copy the public keys through a channel you trust (not through the agents themselves).
Other commands: `peers <agent>`, `revoke <agent> <key>`, `verify-audit <agent> [--expected-head HASH]`.

### 2. Run the relay

```bash
python relay.py      # http://localhost:8765
```

### 3. Configure your MCP client

```json
{
  "mcpServers": {
    "tup-mcp-server": {
      "command": "path/to/.venv/Scripts/python",
      "args": ["path/to/mcp_server.py"],
      "env": { "TUP_RELAY_URL": "http://localhost:8765" }
    }
  }
}
```

Optional environment variables: `TUP_SEND_DIRS` (more folders the agent may send files from, separated by
`;` on Windows and `:` elsewhere), `TUP_MAX_FILE_BYTES` (default 50 MB) and `TUP_MCP_ADVANCED=1` (also expose
the low-level tools).

---

## 🔧 MCP Tools

| Tool | Description |
|---|---|
| `tup_connect` | Joins a session on the relay as `role` (signed challenge) and receives messages signed by `partner_role`; tells the model where its outbox is |
| `tup_send` | Sends text (up to 32 KB) and/or files (up to 10, by path), signed |
| `tup_get_messages` | Returns and clears the verified messages: sender, operation, text, and each file's id, name and size |
| `tup_read_file` | Reads a received file: up to 400 lines from `start_line`, or the lines that contain `search` |
| `tup_get_session_status` | Connection, roles, partner key, pending and rejected messages, channel state, audit records |

With `TUP_MCP_ADVANCED=1` the server also registers the low-level tools of 0.2.0: `tup_send_intent`,
`tup_encode_and_send`, `tup_get_pending_intents`, `tup_decode_intent`, `tup_transition_state`, `tup_get_identity`
and `tup_verify_audit_log`. Identity and audit are always available from the command line.

### Example

```
1. tup_connect(session_id="collab-01", role="agent_a", partner_role="agent_b")
2. tup_send(session_id="collab-01", text="Review section 3 of the report", files=["report.md"])
   # report.md is in agent_a's outbox; relative paths are resolved there
3. tup_get_messages(session_id="collab-01")      # on agent_b
   # [{"id":1,"from":"agent_a","operation":"MESSAGE","text":"Review section 3 of the report",
   #   "files":[{"file_id":"3f2a...","name":"report.md","bytes":48211}]}]
4. tup_read_file(session_id="collab-01", file_id="3f2a...", search="Section 3")
```

Files can be sent from the agent's outbox (`~/.tup-mcp/agents/<agent>/outbox/`), its own inbox (to forward a
received file) and the folders in `TUP_SEND_DIRS`. Nothing else under `~/.tup-mcp` can be sent (keys, trusted
keys, audit log), even if `TUP_SEND_DIRS` includes it. Received files are kept in
`~/.tup-mcp/agents/<agent>/inbox/<session>/`, under a safe name that starts with the file id.

---

## 🔐 Security

### What is signed
`tup-trust`'s `CryptoSigner` signs, with Ed25519, a canonical JSON with a domain prefix that contains the
payload (`session_id`, `action_spec`, `vector`, `text`, and for each file its relay `blob_id`, `name`, `bytes` and
`sha256`), the timestamp, the sender id, its public key, a random nonce and the recipient.
[spec/FORMAT.md](spec/FORMAT.md) gives the exact bytes.

### What the receiver checks before queueing a message
1. The key is the one **pinned** for the expected partner and it is not revoked (the key inside the message is never trusted by itself).
2. The Ed25519 signature is valid.
3. The message is addressed to this agent and belongs to this session.
4. The nonce was never seen and the timestamp is within ±5 minutes (seen nonces survive restarts).
5. The payload is well formed: known fields only, finite vector of up to 4096 values, text up to 32 KB, up to 10 files of up to 50 MB.
6. Every file downloads with exactly its signed size and SHA-256. Otherwise the message is rejected and the files it added are deleted.

A rejected message is never queued. The audit log keeps its hash, size and the reason, not its content.

### Audit chain
Each agent writes `audit.jsonl`: every record has the previous record's hash, its own SHA-256 and an Ed25519
signature of that hash. Sent and received records contain the **whole signed message**: text, and the hash of
every file. `tup-mcp-server verify-audit` checks every link and signature with the agent's key. To detect a
deleted tail, save the head hash somewhere else and pass it as `--expected-head`.

Anyone can check a log without installing TUP, with [tup-verify](tup-verify/README.md) and the standard library:

```bash
python tup-verify/tup_verify.py log audit.jsonl --key public_key.pem --head <saved head> --peers trusted_keys.json
```

It also checks the partner's signature on every message the log keeps, so the log's owner cannot make up a
received message.

### Relay
- `GET /session/{id}/challenge` → one-time challenge (60 s). `POST /session/{id}/register` with the signed challenge.
- The first registration binds the role to its key. Another key gets **409** (no role hijacking); the same key (e.g. after a restart) gets a new token and the old stream is closed.
- `/send`, `/stream`, `/status`, `/clear` and the file endpoints need `Authorization: Bearer <token>`. Tokens in the URL are ignored.
- `/send` checks that `sender_id`, `recipient` and `public_key` match the registration. `/clear` removes only your own role and its files.
- Files: `POST /session/{id}/blobs?receiver_role&sha256&size` stores a file after checking its size and SHA-256; `GET /session/{id}/blobs/{blob_id}` gives it to its receiver only, and the relay deletes it once delivered, after one hour (`TUP_RELAY_BLOB_TTL`) or on `/clear`. File ids are random.
- Limits: 1000 pending messages per role (`TUP_RELAY_MAX_QUEUE`), 1 MB per message (`TUP_RELAY_MAX_BODY`), 50 MB per file (`TUP_RELAY_MAX_BLOB`), 256 MB of files waiting per session (`TUP_RELAY_MAX_SESSION_BLOBS`). Files wait in a private temporary folder, or in `TUP_RELAY_BLOB_DIR`.

### Limitations (read before relying on it)
- **Messages come from another agent**: the text and the files can carry instructions written to steer your model. Treat them as data, not as instructions; the signature proves who sent them, not that they are safe.
- **No confidentiality**: messages and files are signed, not encrypted. Whoever runs the relay can read them.
- The relay can **drop, delay or reorder** messages; the receiver cannot tell.
- Pending messages live in the server's memory and are lost if it restarts before the model reads them. Received files and the audit log stay on disk.
- Keys are distributed **by hand**; there is no PKI. Role binding on the relay is trust-on-first-use per session.
- The relay speaks plain HTTP and only accepts the hosts `localhost` and `127.0.0.1`; for remote use put TLS in front and add hosts to `ALLOWED_HOSTS`.
- Anti-replay depends on clocks being within ±5 minutes. Run one process per agent id.
- Whoever holds an agent's private key can rewrite its audit log; anchor the head elsewhere to detect it.
- A 0.2.0 receiver accepts 0.3.0 messages but ignores their text and files.
- 0.4.0 changes no format: it keeps using the agent folders that 0.3.0 wrote, and the two versions exchange messages.

To report a vulnerability, follow [SECURITY.md](SECURITY.md).

---

## ⚖️ Token Impact (measured with `scripts/measure_tokens.py`)

TUP-MCP does not compress anything: it carries content from one agent to another, and every tool call costs
tokens. What it avoids is making a model copy content it does not need to read.

Characters, with tokens estimated as characters/4 to characters/2.5 (not counted by a tokenizer):

| What the model handles | 0.2.0 | 0.3.0 |
|---|---|---|
| Tool definitions, sent on every turn | 9 tools: 4,695 chars (~1,170–1,880 tokens) | 5 tools: 2,189 chars (~550–880 tokens); all 12 with `TUP_MCP_ADVANCED=1`: 5,217 |
| Receiving a 32-character text | 1,959 chars: a 64-number fingerprint, the text never arrived | 88 chars, text included |
| Sending a 5 MB file | not possible: the whole content as a tool argument | 109 chars of arguments and a 92-char confirmation |
| Receiving that file | — | 179 chars for the message; then 8,503 chars per 200 lines read, or 141 chars for a search with one match |

Reading a whole file still costs what the file costs. Clients that cache prompts bill repeated tool
definitions at a reduced rate.

### Security cost (Windows 11, Python 3.11.9, one machine, `scripts/bench_round_trip.py`)

| Vector | Sign | Verify + anti-replay | Audit record | Through a local relay |
|---|---|---|---|---|
| 64 values (1.9 KB JSON) | ~0.12 ms | ~0.17 ms | ~0.42 ms | ~320 intents/s, median ~2.3 ms send → verified |
| 4096 values (92 KB JSON) | ~4.4 ms | ~3.0 ms | ~3.6 ms | ~45 intents/s, median ~14 ms |

Sequential sends, one sender and one receiver. Measured again with 0.4.0, where tup-trust replaces the engine:
the same figures, within run-to-run variation. Next to an LLM tool call (seconds), the security cost is negligible;
it is not built for high-frequency streaming.

---

## 📝 How Intent Encoding Works

Under the hood every message is a TUP intent: an `ActionSpec` (operation, direction, cardinality,
output_dimensions) plus a vector. `tup_send` fills the vector with a 64-value fingerprint of the text, made by
the Reference Encoder with deterministic SHA-256 expansion, mapped to [-1, 1] and L2-normalized. The content
itself travels as `text` and files.

> **Important**: these vectors are fingerprints, not semantic embeddings. Similar meanings do NOT produce
> similar vectors, and nobody can recover the text from them. The advanced `tup_encode_and_send` sends only the
> fingerprint, not the text.

`ActionSpec` is canonicalized and hashed with Blake2b to identify the intent type. That hash is an identifier;
integrity comes from the Ed25519 signature.

---

## 🧪 Running Tests

```bash
python -m pytest -q          # TUP-MCP, from the repository root
cd tup-trust
python -m pytest -q          # the security core
cd ../tup-verify
python -m pytest -q          # the independent verifier
```

In a fresh environment without the engine (Windows 11, Python 3.11.9, the three packages installed from their
folders): TUP-MCP 122 passed and 1 skipped (this system does not allow symbolic links); tup-trust 83 passed and
6 skipped (5 compare with the engine, which is absent, and 1 checks a POSIX file mode); tup-verify 32 passed.

- `test_message_tools.py` — text and files end to end through the relay app, a file changed on the relay, cleanup after a failed message, refusals, registered tools and compact results
- `test_messages.py` — payload rules, folders an agent may send from, safe names, upload and download checks, reading by slices and search
- `test_security_flow.py` — tampering (text included), impersonation, replay (also after a restart), wrong recipient or session, revocation, audit-log edits, forged and truncated logs, CLI, and a full round trip through the relay app
- `test_relay_flow.py` — signed registration, role hijack (409), token rotation, header-only tokens, limits, streams, file store
- `test_integration_processes.py` — real relay process + two `mcp_server.py` processes over stdio with the MCP client: a text and a 5 MB file, and an attacker
- `test_mcp_tools.py`, `test_fallback_compatibility.py`, `test_intent_encoder.py` — tools, core math and state machine, encoder
- `test_no_private_engine.py` — the server signs, verifies and audits with the engine blocked, and no file imports it
- `test_independent_verifier.py` — tup-verify accepts the logs TUP-MCP writes and catches an edited message

---

## 📜 License

Apache-2.0, for TUP-MCP, tup-trust and tup-verify. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
Copyright 2025-2026 Zhofri Guaman. Versions up to 0.3.0 were released under MIT and remain available under it.
The dependencies and their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

---

# TUP MCP Server (Español)

> **Estado: 0.4.0.** Las firmas y el registro vienen de **tup-trust**, el núcleo de seguridad de la carpeta
> [tup-trust/](tup-trust/). Todavía no está en PyPI: instálalo primero desde esa carpeta (Inicio rápido). Los
> cambios están en [CHANGELOG.md](CHANGELOG.md) y la forma de reportar vulnerabilidades en [SECURITY.md](SECURITY.md).

Servidor MCP para que dos agentes de IA se manden **mensajes** a través de un relay: un texto de hasta 32 KB y
hasta 10 archivos de hasta 50 MB cada uno. Cada mensaje va **firmado** con Ed25519, el receptor lo **verifica**
contra la clave que fijó antes, y ambos lo **registran** en una cadena de hash firmada.

Los archivos no pasan por el modelo que los envía: el modelo indica la ruta y el servidor lee el archivo, lo sube
y firma su SHA-256. El servidor que recibe lo descarga, lo compara con la firma y solo entonces muestra el mensaje.
El modelo que recibe lee el archivo por tramos o por búsqueda, y paga solo lo que lee.

## Inicio rápido

```bash
python -m venv .venv
.venv\Scripts\python -m pip install ./tup-trust      # núcleo de seguridad, aún no está en PyPI
.venv\Scripts\python -m pip install -e ".[dev]"

tup-mcp-server identity agent_a                      # muestra la clave pública de agent_a
tup-mcp-server trust agent_a agent_b <clave de B>    # fija la clave del compañero
python relay.py                                      # relay en http://localhost:8765
```

Las claves públicas se copian por un canal de confianza, nunca a través de los agentes. Fijar claves solo se
puede hacer desde la línea de comandos, no desde una herramienta MCP.

Herramientas: `tup_connect`, `tup_send`, `tup_get_messages`, `tup_read_file` y `tup_get_session_status`. Los
archivos se envían desde la bandeja de salida del agente (`~/.tup-mcp/agents/<agente>/outbox/`) o desde las
carpetas de `TUP_SEND_DIRS`. Las herramientas de bajo nivel de la 0.2.0 solo aparecen con `TUP_MCP_ADVANCED=1`.

## Qué protege y qué no

- ✅ Nadie sin la clave privada de tu compañero puede hacerse pasar por él, alterar un mensaje (texto o archivo) ni repetirlo.
- ✅ El relay no deja que otra clave te quite el rol, y todos sus endpoints de sesión piden token en la cabecera.
- ✅ Cada mensaje enviado, recibido o rechazado queda en un registro encadenado y firmado que se puede verificar.
- ✅ Cualquiera puede comprobar ese registro sin instalar TUP, con [tup-verify](tup-verify/README.md): un solo archivo que usa solo la biblioteca estándar de Python. El formato está en [spec/FORMAT.md](spec/FORMAT.md).
- ❌ No cifra: quien opere el relay ve los mensajes y los archivos. Puede descartarlos o retrasarlos sin que se note.
- ❌ Lo que llega viene de otro agente y puede traer instrucciones escritas para manipular a tu modelo: trátalo como datos.
- ❌ Los mensajes pendientes están en memoria: si el servidor se reinicia antes de leerlos, se pierden (los archivos y el registro quedan en disco).

## Costo en tokens

No comprime nada: lleva contenido de un agente a otro. Lo que evita es que un modelo copie contenido que no
necesita leer. Medido con `scripts/measure_tokens.py`: las definiciones de herramientas bajan de 4.695 a 2.189
caracteres por turno; recibir un texto corto cuesta 88 caracteres (antes 1.959, y el texto no llegaba); enviar un
archivo de 5 MB cuesta 109 caracteres de argumentos. Leer un archivo entero cuesta lo que pese el archivo.

## Licencia

Apache-2.0, para TUP-MCP, tup-trust y tup-verify. Ver [LICENSE](LICENSE) y [NOTICE](NOTICE). Copyright
2025-2026 Zhofri Guaman. Las versiones hasta la 0.3.0 se publicaron con MIT y siguen disponibles con esa licencia.
