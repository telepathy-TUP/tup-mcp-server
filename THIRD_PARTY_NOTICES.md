# Third-party notices

## Code included in this repository

- **RFC 8032, section 6.** The Ed25519 functions in `tup-verify/tup_verify.py` follow the RFC's Python
  illustration. They are used under the Revised BSD License of the IETF Trust, which is reproduced in that file
  and at the end of `tup-verify/LICENSE`.

## Dependencies

pip installs these packages separately; none is bundled with this repository's packages. The table lists the
runtime dependencies of `tup-mcp-server` and `tup-trust`, with the versions tested on 2026-11-30. `tup-verify`
needs none: it uses `cryptography` only if it is already installed.

None of them is copyleft, except certifi. Its MPL-2.0 applies only to changes made to certifi's own files.

| Package | Version tested | License |
|---|---|---|
| annotated-doc | 0.0.4 | MIT |
| annotated-types | 0.7.0 | MIT |
| anyio | 4.12.1 | MIT |
| attrs | 25.4.0 | MIT |
| certifi | 2024.7.4 | MPL-2.0 |
| cffi | 2.0.0 | MIT |
| click | 8.1.8 | BSD-3-Clause |
| colorama (Windows) | 0.4.6 | BSD-3-Clause |
| cryptography | 46.0.3 | Apache-2.0 OR BSD-3-Clause |
| fastapi | 0.128.0 | MIT |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httpx | 0.28.1 | BSD-3-Clause |
| httpx-sse | 0.4.3 | MIT |
| idna | 3.7 | BSD-3-Clause |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| mcp | 1.28.1 | MIT |
| numpy | 1.26.4 | BSD-3-Clause. Its binary wheels also bundle libraries under their own terms; see numpy's LICENSE.txt |
| pycparser | 2.23 | BSD-3-Clause |
| pydantic | 2.12.5 | MIT |
| pydantic-core | 2.41.5 | MIT |
| pydantic-settings | 2.14.2 | MIT |
| pyjwt | 2.13.0 | MIT |
| python-dotenv | 1.2.1 | BSD-3-Clause |
| python-multipart | 0.0.22 | Apache-2.0 |
| pywin32 (Windows) | 312 | PSF-2.0 |
| referencing | 0.37.0 | MIT |
| rpds-py | 0.30.0 | MIT |
| sse-starlette | 3.4.6 | BSD-3-Clause |
| starlette | 0.50.0 | BSD-3-Clause |
| typing-extensions | 4.15.0 | PSF-2.0 |
| typing-inspection | 0.4.2 | MIT |
| uvicorn | 0.51.0 | BSD-3-Clause |
