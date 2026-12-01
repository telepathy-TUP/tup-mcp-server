# Changelog

Notable changes to the packages in this repository. Versions follow [Semantic Versioning](https://semver.org/):
before 1.0, a minor version may change behavior.

## [0.4.0] - 2026-11-30

TUP-MCP no longer needs the private engine tup-telepathy. The message and audit-log formats did not change:
0.4.0 keeps using the agent folders that 0.3.0 wrote, and the two versions exchange messages.

### Added

- **tup-trust 0.1.0**, the security core as a package of its own. It has the Ed25519 signer with keys pinned
  per sender, anti-replay kept on disk, key revocation and rotation, and the signed SHA-256 hash-chained
  audit log. It signs and writes the same bytes as tup-telepathy 3.0.0.
- **spec/FORMAT.md**: the exact bytes of signed messages and audit logs, with test vectors in
  `spec/vectors.json`.
- **tup-verify 0.1.0**, an independent verifier of messages and audit logs. It is one file and uses only the
  Python standard library.
- `SECURITY.md`, this changelog, `NOTICE` files and `THIRD_PARTY_NOTICES.md`.
- Tests:
  - the server signs, verifies and audits with the engine blocked;
  - tup-verify accepts the logs TUP-MCP writes, and catches an edited message.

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
- Mentions in `intent_encoder.py` and in a tool description of a semantic-compression product that is not
  offered.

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
