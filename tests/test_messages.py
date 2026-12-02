"""
Tests for messages with real content: the signed payload with text and attachments,
the folders an agent may send from, file transfer through the real relay app (in
process) checked against the signed hash and size, and reading received files by
slices or by search.
"""

import hashlib
import os

import httpx
import pytest

from tup_mcp_server import relay
from tup_mcp_server import tup_messages
from tup_mcp_server import tup_security
from tup_mcp_server.tup_messages import TransferError

SESSION = "msg-session"
SPEC = {"operation": "SHARE", "direction": "FORWARD", "cardinality": 2, "output_dimensions": 2}
RELAY_URL = "http://localhost"


def attachment(**overrides):
    item = {"blob_id": "ab" * 16, "name": "report.md", "bytes": 10, "sha256": "cd" * 32}
    item.update(overrides)
    return item


def payload(**extra):
    p = {"session_id": SESSION, "action_spec": dict(SPEC), "vector": [0.6, 0.8]}
    p.update(extra)
    return p


def outbox_file(role, name, data: bytes):
    outbox = tup_messages.outbox_dir(role)
    outbox.mkdir(parents=True, exist_ok=True)
    (outbox / name).write_bytes(data)
    return tup_messages.resolve_send_path(role, name)


# ---------------------------------------------------------------- signed payload

def test_payload_with_text_and_attachments_is_accepted():
    assert tup_security.check_payload(payload(text="hola ñandú", attachments=[attachment()]), SESSION) is None
    assert tup_security.check_payload(payload(), SESSION) is None  # what 0.2.0 senders send


@pytest.mark.parametrize("extra, reason", [
    ({"surprise": 1}, "unknown payload fields"),
    ({"text": 5}, "invalid text"),
    ({"text": "x" * (tup_security.MAX_TEXT_BYTES + 1)}, "invalid text"),
    ({"text": "ñ" * (tup_security.MAX_TEXT_BYTES // 2 + 1)}, "invalid text"),  # counted in bytes
    ({"attachments": {}}, "invalid attachments"),
    ({"attachments": [attachment()] * (tup_security.MAX_ATTACHMENTS + 1)}, "invalid attachments"),
    ({"attachments": [attachment(extra=1)]}, "invalid attachment"),
    ({"attachments": [attachment(blob_id="../x")]}, "bad blob_id"),
    ({"attachments": [attachment(sha256="CD" * 32)]}, "bad sha256"),
    ({"attachments": [attachment(name="")]}, "bad name"),
    ({"attachments": [attachment(bytes=-1)]}, "size"),
    ({"attachments": [attachment(bytes=True)]}, "size"),
    ({"attachments": [attachment(bytes=tup_security.MAX_FILE_BYTES + 1)]}, "size"),
])
def test_malformed_content_is_rejected(extra, reason):
    problem = tup_security.check_payload(payload(**extra), SESSION)
    assert problem and reason in problem


def test_signature_covers_text_and_attachments():
    alice, bob = tup_security.get_agent("alice"), tup_security.get_agent("bob")
    bob.trust("alice", alice.public_key)

    def signed():
        return alice.sign_intent(SESSION, "bob", dict(SPEC), [0.6, 0.8],
                                 text="pay 10", attachments=[attachment()])

    message = signed()
    message["payload"]["text"] = "pay 1000"
    assert bob.open_intent(SESSION, "alice", message)[0] is None

    message = signed()
    message["payload"]["attachments"][0]["sha256"] = "ee" * 32
    assert bob.open_intent(SESSION, "alice", message)[0] is None

    accepted, reason = bob.open_intent(SESSION, "alice", signed())
    assert reason is None
    assert accepted["text"] == "pay 10" and accepted["attachments"] == [attachment()]


# ---------------------------------------------------------------- folders

def test_relative_paths_are_resolved_in_the_outbox():
    path = outbox_file("alice", "a.txt", b"hola")
    assert path == (tup_messages.outbox_dir("alice") / "a.txt").resolve()


def test_files_outside_the_allowed_folders_are_refused(tmp_path, monkeypatch):
    outside = tmp_path / "elsewhere" / "secret.txt"
    outside.parent.mkdir()
    outside.write_text("s", encoding="utf-8")
    outbox = tup_messages.outbox_dir("alice")
    outbox.mkdir(parents=True)

    with pytest.raises(ValueError, match="outside the folders"):
        tup_messages.resolve_send_path("alice", str(outside))
    with pytest.raises(ValueError, match="outside the folders"):
        tup_messages.resolve_send_path("alice", os.path.relpath(outside, outbox))  # ..\..\..

    monkeypatch.setenv("TUP_SEND_DIRS", str(outside.parent))
    assert tup_messages.resolve_send_path("alice", str(outside)) == outside.resolve()


def test_keys_and_audit_log_cannot_be_sent_even_if_the_home_is_allowed(monkeypatch):
    alice = tup_security.get_agent("alice")
    alice.record("test")
    monkeypatch.setenv("TUP_SEND_DIRS", str(tup_security.mcp_home()))
    secrets = [alice.audit_path] + [p for p in (alice.dir / "keys").rglob("*") if p.is_file()]
    assert len(secrets) >= 2
    for secret in secrets:
        with pytest.raises(ValueError, match="cannot be sent"):
            tup_messages.resolve_send_path("alice", str(secret))


def test_missing_folders_large_and_empty_paths_are_refused(monkeypatch):
    outbox_file("alice", "big.bin", b"0" * 101)
    (tup_messages.outbox_dir("alice") / "folder").mkdir()
    with pytest.raises(ValueError, match="not found"):
        tup_messages.resolve_send_path("alice", "nope.txt")
    with pytest.raises(ValueError, match="not a regular file"):
        tup_messages.resolve_send_path("alice", "folder")
    with pytest.raises(ValueError, match="empty"):
        tup_messages.resolve_send_path("alice", "  ")
    monkeypatch.setattr(tup_security, "MAX_FILE_BYTES", 100)
    with pytest.raises(ValueError, match="limit"):
        tup_messages.resolve_send_path("alice", "big.bin")


def test_a_link_that_leaves_the_outbox_is_refused(tmp_path):
    outbox = tup_messages.outbox_dir("alice")
    outbox.mkdir(parents=True)
    target = tmp_path / "private.txt"
    target.write_text("x", encoding="utf-8")
    try:
        (outbox / "innocent.txt").symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("this system does not allow creating symbolic links")
    with pytest.raises(ValueError, match="outside the folders"):
        tup_messages.resolve_send_path("alice", "innocent.txt")


@pytest.mark.parametrize("name, expected", [
    ("report.md", "report.md"),
    ("../../etc/passwd", "passwd"),
    ("..\\..\\Windows\\win.ini", "win.ini"),
    ("a b?c.txt", "a_b_c.txt"),
    ("....", "file"),
])
def test_received_names_are_made_safe(name, expected):
    assert tup_messages.safe_name(name) == expected


def test_find_received_file_ignores_bad_ids_and_partial_files():
    folder = tup_messages.inbox_dir("bob", SESSION)
    folder.mkdir(parents=True)
    (folder / "0123456789abcdef_a.txt.part").write_text("half", encoding="utf-8")
    assert tup_messages.find_received_file("bob", SESSION, "0123456789abcdef") is None
    assert tup_messages.find_received_file("bob", SESSION, "../../keys") is None
    (folder / "0123456789abcdef_a.txt").write_text("whole", encoding="utf-8")
    found = tup_messages.find_received_file("bob", SESSION, "0123456789abcdef")
    assert found.read_text(encoding="utf-8") == "whole"
    with pytest.raises(ValueError):
        tup_messages.inbox_dir("bob", "../other")


# ---------------------------------------------------------------- transfer

@pytest.fixture
async def relay_pair(tmp_path, monkeypatch):
    """alice and bob registered in the real relay app, in process."""
    for name in ("SESSIONS", "TOKENS", "CHALLENGES"):
        getattr(relay, name).clear()
    monkeypatch.setenv("TUP_RELAY_BLOB_DIR", str(tmp_path / "relay-blobs"))
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=relay.app), base_url=RELAY_URL)
    tokens = {}
    for role in ("alice", "bob"):
        agent = tup_security.get_agent(role)
        challenge = (await client.get(f"/session/{SESSION}/challenge")).json()["challenge"]
        r = await client.post(f"/session/{SESSION}/register",
                              json=agent.sign_registration(SESSION, role, challenge))
        tokens[role] = r.json()["session_token"]
    yield client, tokens
    await client.aclose()
    for blob_id in list(relay.BLOBS):
        relay._drop_blob(blob_id)
    for name in ("SESSIONS", "TOKENS", "CHALLENGES"):
        getattr(relay, name).clear()


async def test_file_goes_through_the_relay_and_matches_what_was_signed(relay_pair):
    client, tokens = relay_pair
    data = os.urandom(700_000)
    path = outbox_file("alice", "big report.bin", data)

    entry = await tup_messages.upload_file(client, RELAY_URL, SESSION, tokens["alice"], "bob", path)
    assert entry["sha256"] == hashlib.sha256(data).hexdigest()
    assert entry["bytes"] == len(data) and entry["name"] == "big report.bin"

    folder = tup_messages.inbox_dir("bob", SESSION)
    received = await tup_messages.download_file(client, RELAY_URL, SESSION, tokens["bob"], entry, folder)
    assert received.path.read_bytes() == data
    assert received.path.name == f"{entry['sha256'][:16]}_big_report.bin"
    assert tup_messages.find_received_file("bob", SESSION, received.file_id) == received.path


async def test_a_file_that_does_not_match_what_was_signed_is_not_kept(relay_pair):
    client, tokens = relay_pair
    path = outbox_file("alice", "a.txt", b"original content")
    folder = tup_messages.inbox_dir("bob", SESSION)

    async def uploaded():
        return await tup_messages.upload_file(client, RELAY_URL, SESSION, tokens["alice"], "bob", path)

    async def download(entry):
        return await tup_messages.download_file(client, RELAY_URL, SESSION, tokens["bob"], entry, folder)

    with pytest.raises(TransferError, match="SHA-256"):
        await download(dict(await uploaded(), sha256="0" * 64))
    with pytest.raises(TransferError, match="larger"):
        entry = await uploaded()
        await download(dict(entry, bytes=entry["bytes"] - 1))
    with pytest.raises(TransferError, match="does not have its signed size"):
        entry = await uploaded()
        await download(dict(entry, bytes=entry["bytes"] + 1))
    with pytest.raises(TransferError, match="404"):
        await download(dict(entry, blob_id="0" * 32))
    assert list(folder.iterdir()) == []  # nothing half-written stays in the inbox


async def test_upload_errors_are_reported(relay_pair):
    client, tokens = relay_pair
    path = outbox_file("alice", "a.txt", b"content")
    with pytest.raises(TransferError, match="404"):
        await tup_messages.upload_file(client, RELAY_URL, SESSION, tokens["alice"], "carol", path)
    with pytest.raises(TransferError, match="403"):
        await tup_messages.upload_file(client, RELAY_URL, SESSION, "bad-token", "bob", path)


# ---------------------------------------------------------------- reading

def test_reading_by_slices_and_by_search(tmp_path):
    doc = tmp_path / "doc.txt"
    doc.write_text("".join(f"line {i} {'TOKEN' if i % 100 == 0 else ''}\n" for i in range(1, 1001)),
                   encoding="utf-8")

    part = tup_messages.read_lines(doc, start_line=10, line_count=3)
    assert part == {"start_line": 10, "end_line": 12, "total_lines": 1000,
                    "text": "line 10 \nline 11 \nline 12 \n", "more": True}
    tail = tup_messages.read_lines(doc, start_line=999, line_count=50)
    assert tail["end_line"] == 1000 and "more" not in tail
    capped = tup_messages.read_lines(doc, start_line=1, line_count=10_000)
    assert capped["end_line"] == tup_messages.READ_MAX_LINES

    found = tup_messages.search_lines(doc, "token")
    assert found["matches"][0] == "100: line 100 TOKEN"
    assert len(found["matches"]) == 10 and "more" not in found
    assert tup_messages.search_lines(doc, "line", max_matches=5)["more"] is True


def test_huge_lines_and_binary_files(tmp_path, monkeypatch):
    monkeypatch.setattr(tup_messages, "READ_MAX_CHARS", 100)
    minified = tmp_path / "min.json"
    minified.write_text("x" * 1000, encoding="utf-8")
    part = tup_messages.read_lines(minified)
    assert part["text"] == "x" * 100 and part["line_cut"] and part["more"]

    binary = tmp_path / "img.bin"
    binary.write_bytes(b"\x89PNG\x00\x01")
    assert tup_messages.read_lines(binary)["binary"] is True
    assert tup_messages.search_lines(binary, "PNG")["binary"] is True
