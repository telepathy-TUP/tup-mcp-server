# TUP signed messages and audit logs: format, version 1

**Status:** draft, 2026-11-30.
**Reference implementation:** tup-trust 0.1.0 (`tup-trust/`).
**Independent verifier:** tup-verify 0.1.0 (`tup-verify/`), which does not use tup-trust.
**Compatibility:** the same bytes as tup-telepathy 3.0.0 (signed message version `1.2`, audit log format 2.0).
**Test vectors:** [`vectors.json`](vectors.json), built by [`make_vectors.py`](make_vectors.py). Every value quoted below comes from that file.

> **Resumen en español.** Este documento describe, byte por byte, el mensaje firmado de TUP y el
> registro de auditoría encadenado. Con él, cualquiera puede escribir su propio verificador sin
> instalar TUP ni confiar en nosotros. Un mensaje es un JSON con ocho campos, firmado con Ed25519
> sobre una forma canónica del JSON precedida por el dominio `TUP-MSG-v1.2\0` (sección 3). El
> registro es un archivo JSON Lines donde cada línea guarda el hash SHA-256 de la anterior y,
> opcionalmente, la firma Ed25519 de su propio hash (sección 5). Lo más delicado es la forma
> canónica del JSON (sección 2): es la de Python, no la del RFC 8785. Los vectores de prueba de
> `vectors.json` permiten comprobar cualquier implementación.

## 1. Conventions

- The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.
- Ed25519 is PureEdDSA as in RFC 8032 (no context string, no prehash). SHA-256 is as in FIPS 180-4.
- Hex is lowercase. `||` is byte concatenation. `0x00` is a single zero byte.
- Text is UTF-8. Times are UTC.
- The **canonical form of a public key** is the 64-character lowercase hex of its 32 bytes. Implementations
  compare keys only in canonical form, after trimming surrounding whitespace and lowercasing. tup-trust
  accepts upper-case hex on input.

## 2. Canonical JSON

Messages are signed, and audit records hashed, over a JSON serialization of their content. That serialization
is the output of Python's `json.dumps` with the parameters below. It is **not** RFC 8785 (JCS): key order,
number formatting and string escaping differ. Implementations in other languages MUST reproduce it exactly and
SHOULD test their encoder against `canonical_json` in `vectors.json`.

### 2.1 Message form

Used for signed messages (section 3):

```python
json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
```

### 2.2 Record form

Used for audit records (section 5). It is the same as the message form except that a space follows every
comma and every colon:

```python
json.dumps(value, sort_keys=True)   # separators ", " and ": ", ensure_ascii=True
```

### 2.3 Rules common to both forms

1. **Objects.** Members are sorted by key, comparing keys by Unicode **code point**. JCS compares UTF-16
   code units instead, which orders characters above U+FFFF differently. Sorting applies at every level.
   An object MUST NOT have duplicate keys.
2. **Arrays** keep their order.
3. **Strings** are written between `"`. `"` becomes `\"` and `\` becomes `\\`. U+0008, U+0009, U+000A,
   U+000C and U+000D become `\b`, `\t`, `\n`, `\f` and `\r`. Every other character outside U+0020..U+007E
   is written as `\uXXXX` with lowercase hex. That covers the remaining control characters, U+007F and all
   non-ASCII text. Characters above U+FFFF are written as a UTF-16 surrogate pair, for example `👋` is
   `👋`. `/` is not escaped. The result is pure ASCII.
4. **Integers** (JSON numbers without a fraction or exponent) are written in decimal, of any size, with no
   leading zeros and `-` for negatives. Implementations MUST parse them without loss: `9007199254740993`
   (2^53 + 1) and `12345678901234567890` are in the vectors.
5. **Floating-point numbers.** JSON numbers with a fraction or an exponent are parsed as IEEE 754 doubles
   and written the way Python's `repr()` writes them:
   - Take the shortest digit string `d1 d2 … dn` that converts back to the same double, and the
     decimal-point position `p` such that the value is `0.d1d2…dn × 10^p`.
   - If `p ≤ -4` or `p > 16`, write `d1`, then `.` and `d2…dn` if `n > 1`, then `e`, a sign (`+` or `-`)
     and the exponent `p - 1` with at least two digits: `1e-07`, `1e+16`, `5e-324`, `1.7976931348623157e+308`.
   - Otherwise write a plain decimal with at least one digit after the point: `0.1`, `100.0`,
     `1234567890123456.0`, `0.0001`.
   - Negative zero is `-0.0`. NaN and infinities MUST NOT appear.

   The number's type comes from its JSON text: `1.0` and `1e2` are doubles (written `1.0` and `100.0`),
   while `1` is an integer.
6. **Literals** are `true`, `false` and `null`.
7. There is no whitespace other than the separators of 2.1 or 2.2.

For example, JavaScript's `JSON.stringify` writes `1e16` as `10000000000000000`, `1.0` as `1` and `-0.0` as
`0`. It also loses integers above 2^53, writes non-ASCII text unescaped and has no key sorting of its own.

**Vector** `canonical_json`: the value includes text with `ñ`, `👋`, U+2028, quotes and backslashes, control
characters, the numbers above, nested keys `Z`, `a`, `b`, `é`, `｡` (U+FF61) and `😀` (U+1F600), and empty
containers. Its record form is:

```
{"control": "\u0000\u001f\u007f\n\t", "empty": [{}, []], "floats": [0.1, -2.5, 1e-07, 1e+16, 1234567890123456.0, 5e-324, 1.7976931348623157e+308, -0.0, 100.0], "ints": [0, -1, 9007199254740993, 12345678901234567890], "nested": {"Z": 1, "a": null, "b": true, "é": "x", "｡": "halfwidth stop", "😀": "emoji key"}, "text": "ñ 👋   \"quote\" back\\slash /slash"}
```

Its SHA-256 is `7b53df4d93ffb0b1522d0bfaa8a97d2ce4091e947cb839442d59e391583829ff`.

## 3. Signed message

### 3.1 Fields

A signed message is a JSON object with these eight members, all REQUIRED:

| Member | Type | Rule |
|---|---|---|
| `payload` | any JSON value | The data. TUP-MCP uses an object (section 4). MUST NOT contain NaN or infinities |
| `timestamp` | string | UTC time of signing. Writers use `YYYY-MM-DDTHH:MM:SS.ffffffZ`; readers accept ISO 8601 with `Z` or an offset |
| `signature` | string | 128 hex: the Ed25519 signature of the signed bytes (3.2) |
| `public_key` | string | 64 hex: the key the sender says it used. It is **not** trusted by itself (3.3) |
| `version` | string | Writers set `"1.2"`. It is signed; receivers do not otherwise check it |
| `sender_id` | string | Name of the sender. MUST NOT be empty |
| `nonce` | string | 1 to 128 characters. Writers use 32 hex characters (128 random bits) |
| `recipient` | string | Intended recipient, or `""` for none |

Other members are not covered by the signature. Verifiers MUST ignore them; tup-trust drops them when it
loads a message.

### 3.2 Signed bytes

```
content = { "payload", "timestamp", "version", "sender_id", "public_key", "nonce" }
          plus "recipient" only when recipient is not ""
signed  = "TUP-MSG-v1.2" || 0x00 || UTF-8( message_form(content) )
signature = hex( Ed25519-Sign(private key, signed) )
```

The values are copied exactly as they appear in the message; for instance `public_key` is not normalized
before signing. The domain prefix is `5455502d4d53472d76312e3200` in hex. It keeps a message signature from
ever being valid as a signature of another format (section 7).

### 3.3 Verification

**Checks anyone can do offline**, with nothing but the message:

1. The eight members are present, the seven besides `payload` are strings, and `sender_id` is not empty.
2. `public_key` is 64 hex characters and `signature` is 128 hex characters.
3. The signature verifies under the canonical `public_key` for the signed bytes of 3.2, with the strict
   rules of 3.4.

That proves the message was signed with the key it names. It does not prove who holds that key.

**Checks a receiver does** (tup-trust `CryptoSigner.verify`), in this order:

1. The member types above, and a non-empty `sender_id`.
2. If the receiver expects a particular sender, `sender_id` equals it.
3. The canonical `public_key` is not in the receiver's revocation list. If that list cannot be read, every
   key counts as revoked.
4. The canonical `public_key` is pinned for `sender_id` in the receiver's own list. The key in the message
   is never trusted on its own.
5. If the receiver expects a recipient, `recipient` equals it. Otherwise a message that names a recipient
   is accepted only if it names this receiver.
6. The signature is valid (3.4).
7. Anti-replay, only after a valid signature, so that forged messages cannot use up a sender's nonces:
   - `|now − timestamp| ≤ 300 s`;
   - the pair (`sender_id`, `nonce`) was not seen within that window;
   - accepted nonces are written to disk and reloaded after a restart;
   - once a sender has 100,000 live nonces, or the total reaches 1,000,000, new messages are rejected; a
     live nonce is never evicted.

Each message is accepted at most once.

### 3.4 Ed25519 strictness

Verifiers MUST reject a signature whose scalar `S` is not below the group order
`L = 2^252 + 27742317777372353535851937790883648493`, and a public key or `R` that is not the canonical
encoding of a curve point (encoded `y ≥ p`, `x = 0` with the sign bit set, or no square root). The equation is
the cofactorless `[S]B = R + [k]A`, with `k = SHA-512(R || A || signed) mod L`.

tup-verify applies the encoding checks itself before it calls either `cryptography` or its pure-Python
code, so both give the same answer. tup-trust relies on `cryptography`, which rejects `S ≥ L` (red-team test
A11), and only ever produces canonical keys.

### 3.5 Example

Vector `signed_message`. The test keys are Ed25519 seeds `00 01 … 1f` (alice) and `20 21 … 3f` (bob):

```
alice public key  03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8
bob public key    29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7
```

The message form of the content, which follows the 13-byte domain prefix in the signed bytes:

```
{"nonce":"00112233445566778899aabbccddeeff","payload":{"action_spec":{"cardinality":4,"direction":"FORWARD","operation":"MESSAGE","output_dimensions":4},"attachments":[{"blob_id":"0123456789abcdef0123456789abcdef","bytes":5,"name":"informe.pdf","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}],"session_id":"s1","text":"Hola, Bob 👋","vector":[0.1,-0.25,1e-07,3.0]},"public_key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8","recipient":"bob","sender_id":"alice","timestamp":"2026-11-30T12:00:00.000000Z","version":"1.2"}
```

Its signature with alice's key:

```
b137655981bfa2b044d008028c7fc909091d32caf6698f6f885dd71e879cab80b60912ceffbe8f190fef6c1405da8de27b730e563a1593f5791b9a8db627130c
```

Vector `signed_message_without_recipient` shows that an empty `recipient` is left out of the content.

## 4. TUP-MCP payload (profile `tup-mcp/1`)

The payload of the messages TUP-MCP sends with `tup_send`:

| Member | Rule |
|---|---|
| `session_id` | String. MUST equal the receiver's session |
| `action_spec` | Object with exactly `operation` (string), `direction` (string), `cardinality` (integer) and `output_dimensions` (integer). `tup_send` uses `"MESSAGE"` or the given operation, `"FORWARD"`, 64 and 64 |
| `vector` | 1 to 4096 finite numbers: a fingerprint of the text (`tup_send` sends 64) |
| `text` | OPTIONAL string, at most 32 KiB in UTF-8 |
| `attachments` | OPTIONAL list of at most 10 objects with exactly `blob_id` (32 hex), `name` (1 to 255 characters), `bytes` (integer from 0 to the limit, 50 MiB by default) and `sha256` (64 hex: the file's SHA-256) |

No other members are allowed, and booleans are not accepted where integers are expected. The message's
`recipient` MUST be the receiving role. The receiver downloads every attachment from the relay and accepts the
message only if each file has the signed size and SHA-256.

## 5. Audit log

### 5.1 File

- UTF-8 text with one JSON object per line (JSON Lines), with no byte order mark.
- Lines end with LF. Readers also accept CRLF and CR, as Python's universal newlines do.
- Blank lines are ignored, but they count for line numbers.
- How a line is written does not change its hash, which depends only on the parsed value. The reference
  writer uses `json.dumps(record, ensure_ascii=False)`, with the members in insertion order.
- Records are only appended. One process writes a given file at a time.

### 5.2 Record

A record is any JSON object with the event's own members, plus three reserved members that the writer sets
(any values passed for them are replaced):

| Member | Rule |
|---|---|
| `prev_hash` | `"GENESIS"` in the first record; otherwise the `hash` of the previous record |
| `hash` | 64 hex: `SHA-256( UTF-8( record_form(record without "hash" and "sig") ) )`. `prev_hash` is included |
| `sig` | OPTIONAL. 128 hex: `Ed25519-Sign(writer's key, the 32 bytes of hash)`. The raw bytes are signed, not the hex text |

Writers MUST NOT emit duplicate keys, NaN or infinities; tup-trust's `append()` refuses non-finite numbers.
A record signature has no domain prefix: every other signed format here starts with one and is longer than
32 bytes, so a record signature cannot be taken for any of them.

### 5.3 Head

The **head** of a log is `{"count": n, "hash": <hash of the last record>}`. Deleting the last records leaves a
shorter chain that is still valid, so truncation can only be detected against a head saved somewhere else:
another machine, a timestamping service or a Bitcoin anchor.

### 5.4 Verification

The inputs are the file and, optionally, the writer's pinned public key and a saved head. For each non-blank
line, in order:

1. Parse it as strict JSON: invalid UTF-8, duplicate keys, `NaN` and `Infinity` are errors. It MUST be an object.
2. `hash` is a non-empty string.
3. `prev_hash` equals the previous record's `hash`, or `"GENESIS"` for the first record.
4. Recompute the hash (5.2). It MUST equal `hash`. Legacy logs (format 1.0) stored only the first 16 hex
   characters; when no key is required, a 16-character `hash` is compared with the first 16 characters.
5. If a key is required, `sig` MUST be a valid Ed25519 signature (3.4) of the 32 bytes of `hash` under that key.
6. If `hash` equals the saved head, mark the head as seen.

After the last line, if a saved head was given and never seen, the log was truncated or rewritten. The result
is whether the log is valid, how many records were valid before the first failure, and that failure with its
line number.

| Tampering | Detected? |
|---|---|
| Editing a record | Yes: its hash no longer matches |
| Inserting or deleting a record in the middle | Yes: `prev_hash` no longer links |
| Rewriting the whole file with recomputed hashes | Only when a key is required and the attacker does not hold the private key |
| Deleting the last records | Only with a saved head |
| A garbage line, or invalid JSON | Yes |
| A duplicate key that would show a reader a different value | Yes, as invalid JSON |

### 5.5 Example

Vector `audit_log`: three records written by bob and signed with bob's key. The record form hashed for the
first record is:

```
{"agent": "bob", "at": "2026-11-30T11:59:00.000000Z", "event": "trust", "peer": "alice", "prev_hash": "GENESIS", "public_key": "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"}
```

Its hash is `e8c2cc8619e1431a40e6639d3ba042a337231f46a4bd62b088cc8cab8f5c895d`, and the head of the log is
`{"count": 3, "hash": "196a1d8dc707eb62c63dedb0eb46e259df635b782941bf36c70e7fb5d2d46353"}`. The `lines`
member of the vector holds the exact text of each line.

## 6. TUP-MCP audit events (profile `tup-mcp/1`)

Every record has `event`, `at` (UTC, `YYYY-MM-DDTHH:MM:SS.ffffffZ`) and `agent` (the writer's role).

| `event` | Other members |
|---|---|
| `sent` | `session_id`, `recipient`, and `message`: the whole signed message sent |
| `received` | `session_id`, `sender`, and `message`: the whole signed message received, written after every check passed |
| `rejected` | `session_id`; `claimed_sender`: the `sender_id` the message claimed, cut to 64 characters, or `null`; `reason`; `sha256`: of the raw received line; `size`: its length in characters. The content of a rejected message is never stored |
| `trust` | `peer` and `public_key`: a key pinned from the command line |
| `revoke` | `public_key`, and `reason` cut to 200 characters |
| `transition` | `session_id`, `from_state` and `to_state` as hex strings, and `error` or `null`. Only with `TUP_MCP_ADVANCED` |

Because `sent` and `received` records keep the whole signed message, an auditor who holds the partner's
pinned key can check every received message again:

- its signature (the offline checks of 3.3);
- that its `sender_id` equals the record's `sender`, and its `recipient` the record's `agent`;
- that its key is the one pinned for that sender.

The owner of a log can sign their own records, but cannot make up a received message without the partner's
private key. That is the evidence one organization can show another. `tup-verify log --peers` does these
checks.

## 7. Other signed byte strings

In both formats, `lp(x)` is the 4-byte big-endian length of the bytes of `x`, followed by those bytes (UTF-8
for text).

**Relay registration (TUP-MCP).** An agent proves to the relay that it holds its key by signing a one-time
challenge. The relay then binds the role to that key for the session:

```
"TUP-RELAY-REGISTER-v1" || 0x00 || lp(session_id) || lp(role) || lp(challenge)
```

See vector `relay_registration`.

**Data at rest (tup-trust `sign_data`).** It has no nonce, so it is not for messages:

```
"TUP-DATA-v2" || 0x00 || lp(sender_id) || lp(timestamp) || lp(data)
```

See vector `data_signature`.

## 8. Security considerations

- **Pinned keys.** Trust comes from the receiver's own list, filled by an out-of-band channel. TUP-MCP pins
  keys only from the command line, never from an MCP tool, so an incoming message cannot talk the model
  into trusting a key.
- **Revocation is local.** Each receiver keeps its own list; nothing distributes revocations.
- **Time.** Timestamps are the signer's claim, checked against the receiver's clock within ±300 s. Clocks
  more than five minutes apart stop delivery.
- **Anti-replay state** belongs to one keys folder. Two processes verifying with the same folder do not see
  each other's new nonces until they restart.
- **The log detects tampering; it does not prevent it.** Without a required key, anyone who can write the
  file can rebuild a consistent chain. With one, a rewrite needs the writer's private key, and a stolen key
  allows rewriting the whole log. Saving the head outside the host limits what a stolen key can change.
- **Canonical JSON.** A verifier that serializes differently reports valid records as altered: a false alarm,
  never a forgery. Duplicate keys are the dangerous case, because two parsers can read different values from
  the same line; that is why they are rejected.
- **Privacy.** The log keeps the whole content of accepted messages: their text and the hashes of their
  files. Treat it as sensitive. Rejected messages keep only a hash, a size and the reason.
- **No external audit.** The code has unit tests and an internal red team, not an independent security audit.

## 9. Versioning

- **Signed messages.** The version is `1.2`, both in the `version` member and in the domain prefix. A new
  version changes both.
- **Audit log.** Records have no version member. This is format 2.0: full SHA-256 and an optional signature.
  Format 1.0 stored 16-character hashes and had no signature.
- **This document** is version 1, of 2026-11-30.
