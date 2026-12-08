# Changelog

Notable changes to the packages in this repository. Versions follow [Semantic Versioning](https://semver.org/):
before 1.0, a minor version may change behavior.

## [Unreleased]

### Added

- `examples/two_agents.py`: in one command and about 15 seconds, two agents exchange a signed text and a 1 MB
  file through a relay on your machine, an impostor is turned away twice, and both audit logs verify. It needs
  only `pip install tup-mcp-server`. `examples/README.md` explains what it shows and how to connect two Claude
  Code sessions the same way.
- A test that runs the example.

## tup-verify 0.1.1 - 2026-12-05

The verifier's code is the same as in 0.1.0.

### Changed

- Published from this repository, with signed provenance that points to a commit in it.
- The README says how to install the package from PyPI. The README of 0.1.0 still said it was not on PyPI.

## [0.5.0] - 2026-12-05

TUP-MCP is on PyPI: `pip install tup-mcp-server` also installs tup-trust, the security core. tup-trust 0.1.0 and
tup-verify 0.1.0 are on PyPI too. The relay can run on a network, behind a reverse proxy that terminates TLS. The
message and audit-log formats did not change.

### Added

- Releases are published to PyPI from GitHub Actions with Trusted Publishing, without API tokens, and each file
  carries signed provenance.
- Relay settings from the environment: `TUP_RELAY_HOST`, `TUP_RELAY_PORT` (or `PORT`),
  `TUP_RELAY_ALLOWED_HOSTS`, `TUP_RELAY_DATA_DIR`, `TUP_RELAY_RATE_LIMIT`, `TUP_RELAY_RATE_BURST` and
  `TUP_RELAY_KEEPALIVE`.
- A request limit per token: 600 per minute, up to 60 at once. Past it the relay answers 429 with
  `Retry-After`. A new token for the same role does not reset the count.
- The relay keeps its state in SQLite, in `~/.tup-relay` or `TUP_RELAY_DATA_DIR`: pending messages, the key
  bound to each role, a SHA-256 of each token and the list of files waiting. After a restart, tokens still work
  and pending messages are delivered in order. A second relay on the same folder refuses to start.
- An empty line every 15 s on idle streams, so that proxies do not close them. Clients already skip empty lines.
- A role reads through one stream at a time: a new stream ends the previous one. Before, a connection that died
  without the relay noticing could keep taking messages after the agent reconnected, and they were lost.
- Acknowledgements. On a stream opened with `?ack=true`, the relay sends each message with an id and keeps it
  until the receiver confirms it, with `POST /session/{id}/ack?up_to=n` or with `after=n` on its next stream, so
  a message written to a connection that died comes again. The MCP server uses them and confirms what it
  processed, at most once a second; with a relay of 0.4.0 it reads plain lines, as before. Without `ack`, the
  relay deletes each message as it sends it, as before.
- A `Dockerfile` for the relay alone, without tup-trust or the MCP server. It runs as an unprivileged user,
  keeps its state in a `/data` volume and has a health check. Measured with Docker Desktop on Windows 11: 56 MB
  to download, 232 MB on disk, about 1 s to start; pending messages, files and tokens survive `docker stop` and
  `docker start`.
- README: running the relay on a network, with Docker and with TLS through Caddy or nginx.
- Tests: settings, the rate limit, keepalive lines, one stream per role, acknowledgements, state kept across a
  restart, one relay per data folder, a real relay process killed and started again on the same folder, the MCP
  server reconnecting when the stream goes silent, and a message sent while the connection was dead arriving
  after the reconnect.

### Changed

- tup-trust is a regular dependency (`tup-trust>=0.1,<0.2`), installed from PyPI. In a clone,
  `pip install -e ./tup-trust` still installs the local copy.
- The code is the `tup_mcp_server` package instead of seven top-level modules (`mcp_server`, `relay`,
  `tup_security` and others), which could clash with other installed packages. Installed with pip, the commands
  are `tup-mcp-server` and `tup-relay`, and `python -m tup_mcp_server` starts the MCP server. In a clone,
  `python mcp_server.py` and `python relay.py` still work, so existing MCP client settings keep working. The
  relay image runs `python -m tup_mcp_server.relay`.
- The MCP server reconnects to the relay when the stream sends nothing for 60 s, not even an empty line, and gives
  up a connection attempt after 10 s and tries again. Before, a connection that died without notice left it waiting
  forever, receiving nothing.
- `python relay.py` reloads the code when it changes only with `TUP_RELAY_DEV=1`.
- Files waiting on the relay are kept in `blobs/` inside the data folder instead of a temporary folder, and keep
  their expiry across a restart.
- The relay also answers to the host `::1`.
- When it stops, the relay gives open streams 5 seconds and then closes them.
- The benchmark also measures intents sent one at a time, and confirms what it receives as the MCP server does.
  With its queue in SQLite, the relay delivers ~310 intents/s of 64 values (median ~2.3 ms) and ~40–47 intents/s
  of 4096 values (median ~14 ms); confirmations change neither figure. In alternating runs, the in-memory relay
  of 0.4.0 did ~330 and ~48 (~2.1 and ~13.3 ms).

## [0.4.0] - 2026-11-30

Signatures and the audit log now come from tup-trust, a package of its own in this repository. The message and
audit-log formats did not change: 0.4.0 keeps using the agent folders that 0.3.0 wrote, and the two versions
exchange messages.

### Added

- **tup-trust 0.1.0**, the security core as a package of its own. It has the Ed25519 signer with keys pinned
  per sender, anti-replay kept on disk, key revocation and rotation, and the signed SHA-256 hash-chained
  audit log. It signs and writes the same bytes as 0.3.0.
- **spec/FORMAT.md**: the exact bytes of signed messages and audit logs, with test vectors in
  `spec/vectors.json`.
- **tup-verify 0.1.0**, an independent verifier of messages and audit logs. It is one file and uses only the
  Python standard library.
- `SECURITY.md`, this changelog, `NOTICE` files and `THIRD_PARTY_NOTICES.md`.
- Tests: tup-verify accepts the logs TUP-MCP writes, and catches an edited message.

### Changed

- **License: Apache-2.0** for the three packages. TUP-MCP was MIT; versions up to 0.3.0 remain available
  under MIT.
- The audit log refuses NaN and infinities when writing. When verifying, it also rejects duplicate keys and
  invalid UTF-8.
- The default relay port is 8765 (it was 8001).
- Building needs setuptools 77 or later.

### Removed

- The optional import of a package called `telepathy_tup`. Any package published under that name would have
  run inside the server.
- Mentions in `intent_encoder.py` and in a tool description of a product that is not offered.

## [0.3.0] - 2026-11-29

### Added

- Messages with text, up to 32 KB, and files, up to 10 of up to 50 MB each, signed by reference. The relay
  stores each file. The signature covers its name, size and SHA-256. The receiver downloads and checks the
  file before it shows the message.
- Tools `tup_send`, `tup_get_messages` and `tup_read_file`. `tup_read_file` reads by slices or by search.
- `scripts/measure_tokens.py`, which measures what the model reads and writes.

### Changed

- Tool definitions are shorter: 2,189 characters per turn instead of 4,695.
- The low-level tools of 0.2.0 are registered only with `TUP_MCP_ADVANCED=1`.

## [0.2.0] - 2026-11-28

### Added

- Ed25519 signatures with keys pinned per partner, anti-replay, and a signed hash-chained audit log that
  keeps the whole message.
- Relay registration signed with the agent's key, and bearer tokens in the header for every session
  endpoint.
- An integration test with a relay and two MCP servers in separate processes.
- A benchmark of the security cost.

### Changed

- `mcp` is pinned below 2, and the missing dependencies and modules are declared.
- The README describes the real security model, its limits and the measured cost. An unmeasured
  token-saving figure was removed.

## [0.1.0] - 2026-07-21

- First version: an MCP server with a pure-Python TUP engine, an HTTP relay with streaming, the SSE transport,
  session tokens and a reference intent encoder. Fixes followed until 2026-07-23.
