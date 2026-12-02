"""
Messages with real content for TUP-MCP: inline text, and files sent by signed reference.

- Text (up to tup_security.MAX_TEXT_BYTES) travels inside the signed intent.
- A file never passes through the model. The sending server reads it from a folder the
  agent may send from, uploads it to the relay (which checks its SHA-256 and size), and
  the signed intent names its blob_id, name, size and SHA-256. The receiving server
  downloads it and keeps it only if it matches what was signed.
- Received files live in <home>/agents/<role>/inbox/<session>/ as "<file_id>_<name>",
  where file_id is the first 16 hex characters of the SHA-256. The model reads them by
  slices or by search, so it pays only for what it reads.

Folders an agent may send from: its outbox (<home>/agents/<role>/outbox/, where relative
paths are resolved) and the folders listed in TUP_SEND_DIRS (separated by os.pathsep).
Nothing else under the TUP-MCP home can be sent (keys, trusted keys, audit log), even if
TUP_SEND_DIRS includes it, except the agent's own inbox.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import httpx

from . import tup_security
from . import tup_wire

READ_MAX_LINES = 400          # lines per tup_read_file call
READ_MAX_CHARS = 40_000       # characters per tup_read_file call
SEARCH_MAX_MATCHES = 50
_MATCH_MAX_CHARS = 300
_CHUNK = 256 * 1024
_FILE_ID_RE = re.compile(r"[0-9a-f]{16}")


class TransferError(Exception):
    """A file could not be uploaded, downloaded or verified."""


@dataclass
class ReceivedFile:
    file_id: str
    name: str
    bytes: int
    sha256: str
    path: Path


@dataclass
class ReceivedMessage:
    number: int
    sender: str
    operation: str
    text: Optional[str]
    files: list[ReceivedFile]
    intent: Any  # tup_core.Intent, for the advanced tools

    def summary(self) -> dict:
        """What the model reads: no vector, no signature, no full hashes."""
        out: dict[str, Any] = {"id": self.number, "from": self.sender, "operation": self.operation}
        if self.text is not None:
            out["text"] = self.text
        if self.files:
            out["files"] = [{"file_id": f.file_id, "name": f.name, "bytes": f.bytes} for f in self.files]
        return out


# ---------------------------------------------------------------------- folders

def agent_dir(role: str) -> Path:
    return tup_security.mcp_home() / "agents" / role


def outbox_dir(role: str) -> Path:
    return agent_dir(role) / "outbox"


def inbox_dir(role: str, session_id: str) -> Path:
    if not tup_wire.valid_name(session_id):
        raise ValueError(f"invalid session id {session_id!r}")
    return agent_dir(role) / "inbox" / session_id


def _send_roots(role: str) -> list[Path]:
    extra = [p.strip() for p in os.environ.get("TUP_SEND_DIRS", "").split(os.pathsep) if p.strip()]
    return [outbox_dir(role), agent_dir(role) / "inbox"] + [Path(p) for p in extra]


def resolve_send_path(role: str, path: str) -> Path:
    """Real path of a file `role` may send, or ValueError saying why not."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("empty file path")
    outbox = outbox_dir(role)
    outbox.mkdir(parents=True, exist_ok=True)
    candidate = Path(path.strip()).expanduser()
    if not candidate.is_absolute():
        candidate = outbox / candidate
    try:
        real = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(f"file not found: {path}") from None
    if not real.is_file():
        raise ValueError(f"not a regular file: {path}")

    roots = [r.resolve() for r in _send_roots(role)]
    if not any(real.is_relative_to(r) for r in roots):
        raise ValueError(f"{path} is outside the folders this agent may send from "
                         f"(its outbox {outbox} or TUP_SEND_DIRS)")
    home = tup_security.mcp_home().resolve()
    own = [outbox.resolve(), (agent_dir(role) / "inbox").resolve()]
    if real.is_relative_to(home) and not any(real.is_relative_to(r) for r in own):
        raise ValueError("files of the TUP-MCP folder (keys, trusted keys, audit log) cannot be sent")
    size = real.stat().st_size
    if size > tup_security.MAX_FILE_BYTES:
        raise ValueError(f"{path} has {size} bytes; the limit is {tup_security.MAX_FILE_BYTES}")
    return real


def safe_name(name: str) -> str:
    """A received file name reduced to safe characters, never a path."""
    base = re.split(r"[\\/]", name)[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base)[:100].strip("._")
    return cleaned or "file"


def received_path(folder: Path, attachment: dict) -> Path:
    """Where a received attachment is stored: <file_id>_<safe name>."""
    return folder / f"{attachment['sha256'][:16]}_{safe_name(attachment['name'])}"


def find_received_file(role: str, session_id: str, file_id: str) -> Optional[Path]:
    """Path of a received file by its file_id (also after a server restart)."""
    if not isinstance(file_id, str) or not _FILE_ID_RE.fullmatch(file_id):
        return None
    folder = inbox_dir(role, session_id)
    if not folder.is_dir():
        return None
    for candidate in sorted(folder.glob(f"{file_id}_*")):
        if candidate.is_file() and not candidate.name.endswith(".part"):
            return candidate
    return None


# ---------------------------------------------------------------------- transfer

def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


async def upload_file(client: httpx.AsyncClient, relay_url: str, session_id: str, token: str,
                      receiver_role: str, path: Path) -> dict:
    """Uploads one file to the relay. Returns the attachment entry to sign."""
    size = path.stat().st_size
    digest = await asyncio.to_thread(sha256_of, path)

    async def chunks():
        with open(path, "rb") as f:
            while chunk := f.read(_CHUNK):
                yield chunk

    try:
        r = await client.post(f"{relay_url}/session/{session_id}/blobs",
                              params={"receiver_role": receiver_role, "sha256": digest, "size": size},
                              content=chunks(), headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as e:
        raise TransferError(f"could not upload {path.name}: {e}") from e
    if r.status_code != 200:
        raise TransferError(f"the relay refused {path.name} ({r.status_code}): {r.text[:200]}")
    return {"blob_id": r.json()["blob_id"], "name": path.name[:tup_security.MAX_FILE_NAME],
            "bytes": size, "sha256": digest}


async def download_file(client: httpx.AsyncClient, relay_url: str, session_id: str, token: str,
                        attachment: dict, folder: Path) -> ReceivedFile:
    """Downloads one signed attachment; keeps it only if size and SHA-256 match the signed ones."""
    folder.mkdir(parents=True, exist_ok=True)
    file_id = attachment["sha256"][:16]
    final = received_path(folder, attachment)
    part = final.with_name(final.name + ".part")
    expected = attachment["bytes"]
    hasher, received = hashlib.sha256(), 0
    try:
        url = f"{relay_url}/session/{session_id}/blobs/{attachment['blob_id']}"
        async with client.stream("GET", url, headers={"Authorization": f"Bearer {token}"}) as r:
            if r.status_code != 200:
                raise TransferError(f"the relay returned {r.status_code} for {attachment['name']!r}")
            with open(part, "wb") as f:
                async for chunk in r.aiter_bytes():
                    received += len(chunk)
                    if received > expected:
                        raise TransferError(f"{attachment['name']!r} is larger than its signed size")
                    hasher.update(chunk)
                    f.write(chunk)
        if received != expected:
            raise TransferError(f"{attachment['name']!r} does not have its signed size")
        if hasher.hexdigest() != attachment["sha256"]:
            raise TransferError(f"{attachment['name']!r} does not match its signed SHA-256")
        os.replace(part, final)
    except httpx.HTTPError as e:
        part.unlink(missing_ok=True)
        raise TransferError(f"could not download {attachment['name']!r}: {e}") from e
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return ReceivedFile(file_id, attachment["name"], expected, attachment["sha256"], final)


# ---------------------------------------------------------------------- reading

def is_binary(path: Path) -> bool:
    with open(path, "rb") as f:
        return b"\x00" in f.read(8192)


def read_lines(path: Path, start_line: int = 1, line_count: int = 200) -> dict:
    """Lines start_line.. of a text file, within READ_MAX_LINES and READ_MAX_CHARS."""
    if is_binary(path):
        return {"binary": True, "bytes": path.stat().st_size, "path": str(path)}
    start = max(1, int(start_line))
    wanted = max(1, min(int(line_count), READ_MAX_LINES))
    chosen, chars, total, last = [], 0, 0, start - 1
    done = cut = False
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            total = number  # keep counting to report total_lines
            if number < start or done:
                continue
            room = READ_MAX_CHARS - chars
            if len(line) > room:
                if not chosen:  # a single huge line: return its beginning
                    chosen.append(line[:room])
                    last, cut = number, True
                done = True
                continue
            chosen.append(line)
            chars += len(line)
            last = number
            done = len(chosen) >= wanted
    out = {"start_line": start, "end_line": last, "total_lines": total, "text": "".join(chosen)}
    if cut:
        out["line_cut"] = True
    if last < total or cut:
        out["more"] = True
    return out


def search_lines(path: Path, query: str, max_matches: int = SEARCH_MAX_MATCHES) -> dict:
    """Lines that contain `query` (case-insensitive), as 'number: text'."""
    if is_binary(path):
        return {"binary": True, "bytes": path.stat().st_size, "path": str(path)}
    needle = query.casefold()
    matches, total, truncated = [], 0, False
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            total = number
            if needle in line.casefold():
                if len(matches) >= max_matches:
                    truncated = True
                    continue
                matches.append(f"{number}: {line.rstrip()[:_MATCH_MAX_CHARS]}")
    out = {"query": query, "matches": matches, "total_lines": total}
    if truncated:
        out["more"] = True
    return out
