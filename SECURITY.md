# Security policy

This policy covers the three packages in this repository: TUP MCP Server (`tup-mcp-server`), the security
core `tup-trust` and the verifier `tup-verify`.

## Supported versions

| Package | Supported |
|---|---|
| tup-mcp-server 0.4.x | Yes |
| tup-trust 0.1.x | Yes |
| tup-verify 0.1.x | Yes |
| tup-mcp-server 0.3.x and earlier | No. Please upgrade |

## Reporting a vulnerability

Write to **telepathy@telepathy-tup.com** with "SECURITY" in the subject. Please do not open a public issue.

Include, if you can:

- the package and version;
- what an attacker can do, and what they need first: a key, access to the relay, a position on the network;
- the steps or a proof of concept, ideally against a relay running on your own machine;
- whether you want to be credited, and under what name.

What you can expect:

- **Acknowledgement** within 3 business days.
- **Assessment** within 10 business days: whether we consider it a vulnerability, and how severe it is.
- **Fix** for a confirmed vulnerability, coordinated with you before anything is made public. We aim to publish
  the fix and an advisory within 90 days of the report, and sooner if the issue is being exploited.

## Scope

In scope:

- a receiver accepting a message that was forged, altered, replayed, or addressed to someone else;
- impersonating an agent, or taking over its role on the relay;
- reading or deleting another session's messages or files through the relay without its token;
- changing an audit log so that verification does not notice, within the guarantees of
  [spec/FORMAT.md](spec/FORMAT.md);
- tup-trust and tup-verify giving different verdicts on the same input.

Known limitations, documented in the [README](README.md), are not vulnerabilities:

- The relay operator can read, drop or delay messages: they are signed, not encrypted.
- The included relay speaks plain HTTP and, by default, listens only on localhost. TLS comes from a reverse proxy
  in front of it.
- A message is lost if the receiving MCP server restarts before the model reads it, or if one of its files cannot
  be downloaded. Clients of 0.4.0 and earlier also lose the messages the relay writes to a connection that
  dropped.
- Registering on the relay needs no token, and registrations do not expire. Limit registration per IP at the
  proxy.
- Whoever holds an agent's private key can rewrite that agent's audit log.
- Deleting the last records of a log is detected only with a head saved elsewhere.

## Safe harbor

We will not pursue legal action over research done in good faith under this policy. That means testing
against your own installation, not accessing or changing other people's data, and giving us reasonable time
to fix the issue before you disclose it.

---

## Resumen en español

Para reportar una vulnerabilidad, escribe a **telepathy@telepathy-tup.com** con "SECURITY" en el asunto, sin
abrir un issue público. Respondemos en 3 días hábiles y evaluamos en 10. Coordinamos la publicación del
arreglo contigo, en un plazo de 90 días como máximo. Las limitaciones documentadas en el README, como que el
relay puede leer los mensajes porque no se cifran, no se consideran vulnerabilidades.
