# TUP MCP Server

Reference implementation of the Telepathy Universal Protocol (TUP) as a
[Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-green.svg)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-purple.svg)](https://modelcontextprotocol.io/)

> **Status: experimental.** This reference implementation is meant for local experimentation. It does not
> authenticate or encrypt messages. Do not use it on untrusted networks or with sensitive data.
> See [Security status](#security-status).

## Overview

`tup-mcp-server` lets two agents exchange structured **Intents** through a small relay. An intent is an operation
descriptor (`ActionSpec`) plus a numeric vector. Agents do not share prompts or memory: each one runs its own
server instance, and only intents travel between them.

The included Reference Encoder turns text into a deterministic fingerprint vector. It is not a semantic embedding,
so the receiving agent cannot recover the text from it.

## Architecture

```
Agent A                              Agent B
┌──────────────────────┐            ┌──────────────────────┐
│ MCP client           │            │ MCP client           │
│   ↕ MCP (stdio)      │            │   ↕ MCP (stdio)      │
│ mcp_server.py        │            │ mcp_server.py        │
└──────────┬───────────┘            └──────────┬───────────┘
           │          ┌──────────┐             │
           └──────────┤ relay.py ├─────────────┘
                      └──────────┘
              (in-memory queues, localhost only)
```

| Component | Description |
|---|---|
| `mcp_server.py` | MCP server exposing the TUP tools |
| `relay.py` | HTTP relay with per-role queues and a streaming endpoint |
| `tup_core_fallback.py` | Pure-Python TUP engine: ActionSpec, Intent and the Channel state machine |
| `intent_encoder.py` | Reference text-to-vector encoder (SHA-256 expansion) |

At startup `mcp_server.py` looks for an optional compatible engine module named `telepathy_tup` and uses
`tup_core_fallback.py` when none is installed. The commercial engine is not distributed through PyPI: do not
install a package with that name from a public index.

## Quick start

Requirements: Python 3.10 or later.

```bash
git clone https://github.com/telepathy-TUP/tup-mcp-server.git
cd tup-mcp-server
pip install -e ".[dev]"
```

1. Start the relay. It listens on `http://localhost:8001`:

   ```bash
   python relay.py
   ```

2. Add the server to your MCP client configuration, for example Claude Desktop:

   ```json
   {
     "mcpServers": {
       "tup-mcp-server": {
         "command": "python",
         "args": ["path/to/tup-mcp-server/mcp_server.py"]
       }
     }
   }
   ```

   The server uses MCP over stdio by default. `python mcp_server.py --transport sse --port 8002` starts it in SSE
   mode instead.

3. In each agent, call `tup_connect` with the relay URL, a shared session id, its own role and its partner's role.

## MCP tools

| Tool | Description |
|---|---|
| `tup_connect(relay_url, session_id, role, partner_role)` | Registers the role on the relay and starts listening for intents |
| `tup_encode_and_send(session_id, intent_text, operation, direction="FORWARD", output_dimensions=64)` | Encodes text with the Reference Encoder and sends the intent |
| `tup_send_intent(session_id, vector, operation, direction, cardinality, output_dimensions, transformation_matrix=None)` | Sends a pre-built vector, for example your own embeddings |
| `tup_get_pending_intents(session_id)` | Returns and clears the received intents |
| `tup_decode_intent(session_id)` | Takes the oldest pending intent and compares its vector with the encoding of its operation name |
| `tup_get_session_status(session_id)` | Connection, roles, channel state, chain length, pending count and engine in use |
| `tup_transition_state(session_id, new_state_hex, transition_sig="")` | Moves the channel state machine |

Example:

```
tup_connect(relay_url="http://localhost:8001", session_id="collab-01", role="agent_a", partner_role="agent_b")
tup_encode_and_send(session_id="collab-01", intent_text="Review the authentication module", operation="REVIEW")
tup_get_pending_intents(session_id="collab-01")      # on agent_b
```

## Intent encoding

The Reference Encoder expands the text with SHA-256, maps 4-byte chunks to floats in [-1, 1] and L2-normalizes
the result.

- The same text always produces the same vector.
- Similar texts do **not** produce similar vectors, and the text cannot be recovered from the vector.
- `tup_decode_intent` reports a similarity close to 1.0 only when the text was exactly the operation name. Use the
  `operation` field for meaning, or send your own embeddings with `tup_send_intent`.

`ActionSpec` has four fields: `operation` (any string, such as `REVIEW`), `direction` (`FORWARD` or `BACKWARD`),
`cardinality` and `output_dimensions`. Its canonical form is hashed with Blake2b to identify the intent type. This
hash is an identifier, not a security mechanism.

## Matrix validation

When `tup_send_intent` receives a `transformation_matrix`, it rejects the intent unless the matrix passes four
checks: condition number at most 10¹⁰, round trip `A·A⁻¹ ≈ I` (tolerance 1e-8), orthogonality where applicable,
and eigenvalues with |λ| ≤ 1. The matrix is only validated; it is not applied to the vector or sent. The
eigenvalue check does not guarantee bounded iteration for every matrix, for example defective matrices with
|λ| = 1.

## Security status

This version separates sessions and roles on a local machine. It does **not** provide authenticated or
confidential messaging:

- **Relay tokens.** `POST /session/{id}/register` returns a session token that `/send` and `/stream` require.
  Tokens travel as URL query parameters. Registering an existing role again gives the caller a new token and
  invalidates the previous one. `/status` and `/clear` do not require a token.
- **Intent checksum.** The `signature` field is a Blake2b-64 checksum without a key, and receivers do not check
  it. It does not prove who sent an intent or that it was not modified.
- **Hash chain.** Each server keeps an in-memory list of ActionSpec hashes. It does not cover vectors and is not
  persisted, so it is not an audit log.
- **Network scope.** The relay accepts only `localhost` and `127.0.0.1` in the Host and Origin headers (DNS
  rebinding protection) and uses plain HTTP. Queues live in memory and are lost when the relay restarts.
- **No encryption.** Anyone who can reach the relay can read intents in transit.

## Token impact

Token savings have not been measured. Sending an operation and a vector instead of text can reduce tokens only
when the receiving agent already has the context it needs; it does not help when the full content must reach the
other agent. The seven MCP tools also add a fixed schema overhead to the model's context.

## Running tests

```bash
python -m pytest -v
```

- `test_fallback_compatibility.py`: core math, state machine and hashing
- `test_mcp_tools.py`: tool execution, matrix rejection, encoding and decoding
- `test_relay_flow.py`: session tokens, DNS rebinding protection and rejected requests
- `test_intent_encoder.py`: determinism, normalization and edge cases

## Project structure

```
tup-mcp-server/
├── pyproject.toml          # package configuration and dependencies
├── mcp_config.json         # example MCP client configuration
├── mcp_server.py           # MCP server
├── relay.py                # HTTP relay
├── tup_core_fallback.py    # pure-Python TUP engine
├── intent_encoder.py       # reference encoder
└── tests/
```

## Commercial engine

A proprietary TUP engine and commercial support are available on request:
[telepathy-tup.com](https://www.telepathy-tup.com) ([contact](https://www.telepathy-tup.com/contact)).

## License

MIT. See [LICENSE](LICENSE). The optional commercial engine is proprietary and licensed separately.

---

# TUP MCP Server (Español)

Implementación de referencia del Telepathy Universal Protocol (TUP) como servidor MCP.

> **Estado: experimental.** Pensado para experimentar en local. No autentica ni cifra los mensajes, así que no
> debe usarse en redes no confiables ni con datos sensibles.

Dos agentes intercambian **Intents** (una operación y un vector) a través de un relay. No comparten prompts ni
memoria: cada uno ejecuta su propia instancia del servidor. El Reference Encoder genera huellas deterministas, no
embeddings semánticos, por lo que el receptor no puede reconstruir el texto.

## Inicio rápido

```bash
git clone https://github.com/telepathy-TUP/tup-mcp-server.git
cd tup-mcp-server
pip install -e ".[dev]"
python relay.py          # relay en http://localhost:8001
```

Agregue `mcp_server.py` a la configuración de su cliente MCP y llame a `tup_connect` con la URL del relay, el id
de sesión, su rol y el de su compañero.

## Estado de seguridad

- Los tokens del relay viajan en la URL, y volver a registrar un rol entrega un token nuevo a quien lo solicite.
  `/status` y `/clear` no piden token.
- El campo `signature` es un checksum sin clave que el receptor no verifica.
- La cadena de hashes solo guarda hashes del ActionSpec, en memoria.
- El relay solo acepta `localhost`, usa HTTP sin cifrar y guarda las colas en memoria.

## Impacto en tokens

El ahorro de tokens no está medido. Solo puede existir cuando el agente receptor ya tiene el contexto que necesita.

## Licencia

MIT. Ver [LICENSE](LICENSE). El motor comercial opcional es propietario y se licencia por separado.
