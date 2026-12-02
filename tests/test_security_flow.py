"""
Security tests: signatures with pinned keys, anti-replay, recipient and session
binding, revocation, signed text, the signed audit chain, trust management, the CLI,
and a full alice -> relay -> bob round trip through the real relay app (in process).
"""

import json
from unittest.mock import patch

import httpx
import pytest

from tup_mcp_server import mcp_server
from tup_mcp_server import relay
from tup_mcp_server import tup_security

SESSION = "sec-session"
SPEC = {"operation": "REVIEW", "direction": "FORWARD", "cardinality": 2, "output_dimensions": 2}
RealAsyncClient = httpx.AsyncClient  # patching mcp_server.httpx.AsyncClient patches httpx itself


@pytest.fixture
def alice():
    return tup_security.get_agent("alice")


@pytest.fixture
def bob(alice):
    bob = tup_security.get_agent("bob")
    bob.trust("alice", alice.public_key)
    alice.trust("bob", bob.public_key)
    return bob


def as_receiver(session_id, role, partner):
    """Makes this process act as `role` in `session_id` (no relay needed)."""
    mcp_server.SESSION_CONFIGS[session_id] = {
        "relay_url": "http://relay.test", "role": role, "partner_role": partner, "session_token": "t"}


def signed_line(agent, session_id=SESSION, recipient="bob", vector=(0.6, 0.8), text=None):
    return json.dumps(agent.sign_intent(session_id, recipient, dict(SPEC), list(vector), text=text))


def audit_records(agent):
    return [json.loads(line) for line in agent.audit_path.read_text(encoding="utf-8").splitlines()]


def last_rejection(agent):
    return [r for r in audit_records(agent) if r["event"] == "rejected"][-1]


async def test_valid_intent_is_verified_queued_and_audited(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    assert await mcp_server._handle_incoming_line(SESSION, signed_line(alice)) is True

    queued = mcp_server.PENDING_MESSAGES[SESSION]
    assert len(queued) == 1 and queued[0].intent.vector == [0.6, 0.8]

    received = [r for r in audit_records(bob) if r["event"] == "received"]
    assert len(received) == 1
    assert received[0]["message"]["payload"]["vector"] == [0.6, 0.8]  # the chain covers the vector
    assert mcp_server.CHANNELS[SESSION].hash_chain[-1] == received[0]["hash"]
    assert bob.verify_audit() == (True, 2, None)  # trust record + received record


async def test_tampered_vector_is_rejected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    message = json.loads(signed_line(alice))
    message["payload"]["vector"][0] = 0.61
    assert await mcp_server._handle_incoming_line(SESSION, json.dumps(message)) is False
    assert mcp_server.PENDING_MESSAGES[SESSION] == []
    assert "firma inválida" in last_rejection(bob)["reason"]


async def test_tampered_operation_is_rejected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    message = json.loads(signed_line(alice))
    message["payload"]["action_spec"]["operation"] = "DELETE_EVERYTHING"
    assert await mcp_server._handle_incoming_line(SESSION, json.dumps(message)) is False


async def test_signed_text_reaches_the_model_and_the_audit_chain(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    text = "Revisa el módulo de autenticación antes del viernes."
    assert await mcp_server._handle_incoming_line(SESSION, signed_line(alice, text=text)) is True
    assert await mcp_server.tup_get_messages(SESSION) == [
        {"id": 1, "from": "alice", "operation": "REVIEW", "text": text}]
    assert await mcp_server.tup_get_messages(SESSION) == []  # each message is returned once
    received = [r for r in audit_records(bob) if r["event"] == "received"][0]
    assert received["message"]["payload"]["text"] == text


async def test_tampered_text_is_rejected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    message = json.loads(signed_line(alice, text="Paga 10 dólares"))
    message["payload"]["text"] = "Paga 10.000 dólares"
    assert await mcp_server._handle_incoming_line(SESSION, json.dumps(message)) is False
    assert mcp_server.PENDING_MESSAGES[SESSION] == []
    assert "firma inválida" in last_rejection(bob)["reason"]


async def test_intent_from_unexpected_sender_is_rejected(alice, bob):
    mallory = tup_security.get_agent("mallory")
    as_receiver(SESSION, "bob", "alice")
    assert await mcp_server._handle_incoming_line(SESSION, signed_line(mallory)) is False
    assert "emisor inesperado" in last_rejection(bob)["reason"]


async def test_impersonation_with_another_key_is_rejected(alice, bob, tmp_path):
    # Same agent id "alice", different key (another machine or an attacker)
    fake_alice = tup_security.AgentSecurity("alice", home=tmp_path / "attacker")
    try:
        as_receiver(SESSION, "bob", "alice")
        assert await mcp_server._handle_incoming_line(SESSION, signed_line(fake_alice)) is False
        assert "no registrada como de confianza" in last_rejection(bob)["reason"]
    finally:
        fake_alice.close()


async def test_replayed_intent_is_rejected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    line = signed_line(alice)
    assert await mcp_server._handle_incoming_line(SESSION, line) is True
    assert await mcp_server._handle_incoming_line(SESSION, line) is False
    assert "replay" in last_rejection(bob)["reason"]
    assert len(mcp_server.PENDING_MESSAGES[SESSION]) == 1


async def test_replay_is_still_rejected_after_restart(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    line = signed_line(alice)
    assert await mcp_server._handle_incoming_line(SESSION, line) is True
    tup_security.reset_agents()  # bob's process restarts: seen nonces are reloaded from disk
    assert await mcp_server._handle_incoming_line(SESSION, line) is False


async def test_intent_for_another_recipient_is_rejected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    assert await mcp_server._handle_incoming_line(SESSION, signed_line(alice, recipient="carol")) is False
    assert "carol" in last_rejection(bob)["reason"]


async def test_intent_from_another_session_is_rejected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    assert await mcp_server._handle_incoming_line(SESSION, signed_line(alice, session_id="other")) is False
    assert "another session" in last_rejection(bob)["reason"]


async def test_revoked_key_is_rejected(alice, bob):
    bob.revoke(alice.public_key, "laptop stolen")
    assert bob.is_pinned("alice") is False
    as_receiver(SESSION, "bob", "alice")
    assert await mcp_server._handle_incoming_line(SESSION, signed_line(alice)) is False
    assert "revocada" in last_rejection(bob)["reason"]


async def test_garbage_is_rejected_without_storing_its_content(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    secret = "x" * 500
    assert await mcp_server._handle_incoming_line(SESSION, secret) is False
    record = last_rejection(bob)
    assert record["reason"] == "invalid JSON"
    assert record["size"] == 500 and len(record["sha256"]) == 64
    assert secret not in bob.audit_path.read_text(encoding="utf-8")
    assert mcp_server.REJECTED_COUNTS[SESSION] == 1


async def test_editing_the_audit_log_is_detected(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    await mcp_server._handle_incoming_line(SESSION, signed_line(alice))
    lines = bob.audit_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[-1])
    record["message"]["payload"]["vector"][1] = 9.9
    lines[-1] = json.dumps(record, ensure_ascii=False)
    bob.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, _, error = bob.verify_audit()
    assert ok is False and "alterado" in error


async def test_rewriting_the_audit_log_without_the_key_is_detected(alice, bob, tmp_path):
    # An attacker rebuilds a valid-looking chain with their own key: the pinned key check fails
    from tup_trust import HashChainLog
    as_receiver(SESSION, "bob", "alice")
    await mcp_server._handle_incoming_line(SESSION, signed_line(alice))
    forged = HashChainLog(str(tmp_path / "forged.jsonl"),
                          signing_key=tup_security.get_agent("mallory").signer.key_manager.private_key)
    for record in audit_records(bob):
        forged.append({k: v for k, v in record.items() if k not in ("hash", "sig", "prev_hash")})
    bob.audit_path.write_text((tmp_path / "forged.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    ok, _, error = bob.verify_audit()
    assert ok is False and "firma" in error


async def test_truncated_audit_log_is_detected_with_saved_head(alice, bob):
    as_receiver(SESSION, "bob", "alice")
    await mcp_server._handle_incoming_line(SESSION, signed_line(alice))
    head = bob.audit_head()["hash"]
    lines = bob.audit_path.read_text(encoding="utf-8").splitlines()
    bob.audit_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    assert bob.verify_audit()[0] is True  # the shorter chain is still internally valid...
    assert bob.verify_audit(expected_head=head)[0] is False  # ...but the saved head is gone


def test_trust_persists_across_restarts(alice):
    bob = tup_security.get_agent("bob")
    bob.trust("alice", alice.public_key.upper())  # keys are normalized
    tup_security.reset_agents()
    bob_again = tup_security.get_agent("bob")
    assert bob_again.is_pinned("alice")
    assert bob_again.trusted_peers() == {"alice": [alice.public_key]}
    assert bob_again.public_key == bob.public_key  # same key loaded from disk


def test_invalid_ids_and_keys_are_refused(alice):
    for bad in ("../escape", "a/b", "CON", "", "x" * 65, "dot.name"):
        with pytest.raises(ValueError):
            tup_security.get_agent(bad)
    with pytest.raises(ValueError):
        alice.trust("bob", "not-hex")
    with pytest.raises(ValueError):
        alice.trust("alice", alice.public_key)


def test_corrupt_trusted_keys_file_fails_closed(alice, isolated_agents):
    alice.trust("bob", tup_security.get_agent("bob").public_key)
    alice.trusted_path.write_text("{not json", encoding="utf-8")
    tup_security.reset_agents()
    with pytest.raises(ValueError):
        tup_security.get_agent("alice")


def test_cli_identity_trust_peers_and_verify(capsys):
    assert mcp_server.main(["identity", "alice"]) == 0
    alice_id, alice_key = capsys.readouterr().out.split()
    assert alice_id == "alice" and len(alice_key) == 64

    assert mcp_server.main(["trust", "bob", "alice", alice_key]) == 0
    assert mcp_server.main(["peers", "bob"]) == 0
    assert f"alice {alice_key} trusted" in capsys.readouterr().out

    assert mcp_server.main(["verify-audit", "bob"]) == 0
    assert capsys.readouterr().out.startswith("OK: 1 valid records")

    assert mcp_server.main(["trust", "bob", "alice", "zz"]) == 2


async def test_connect_refuses_unpinned_partner_without_calling_the_relay():
    with patch("tup_mcp_server.mcp_server.httpx.AsyncClient") as client_class:
        res = await mcp_server.tup_connect("s1", "alice", "bob")
    assert res.startswith("Error: no trusted public key is pinned for 'bob'")
    assert "tup-mcp-server trust alice bob" in res
    client_class.assert_not_called()


async def test_connect_validates_names():
    assert "invalid role" in await mcp_server.tup_connect("s1", "../x", "bob")
    assert "must be different" in await mcp_server.tup_connect("s1", "bob", "bob")


async def test_full_round_trip_through_the_relay(alice, bob, monkeypatch):
    """alice signs and sends through the real relay app; bob verifies what the relay delivers."""
    for name in ("SESSIONS", "TOKENS", "CHALLENGES"):
        getattr(relay, name).clear()
    monkeypatch.setenv("TUP_RELAY_URL", "http://localhost")
    transport = httpx.ASGITransport(app=relay.app)

    def asgi_client(*args, **kwargs):
        return RealAsyncClient(transport=transport)

    async def no_listener(*args, **kwargs):
        return None

    with patch("tup_mcp_server.mcp_server.httpx.AsyncClient", side_effect=asgi_client), \
         patch("tup_mcp_server.mcp_server.listen_to_relay_stream", side_effect=no_listener):
        # bob registers on the relay with his key (as his own process would)
        async with RealAsyncClient(transport=transport, base_url="http://localhost") as c:
            challenge = (await c.get(f"/session/{SESSION}/challenge")).json()["challenge"]
            r = await c.post(f"/session/{SESSION}/register",
                             json=bob.sign_registration(SESSION, "bob", challenge))
            assert r.status_code == 200

        # alice connects (signed challenge) and sends a signed intent
        connected = await mcp_server.tup_connect(SESSION, "alice", "bob")
        assert connected.startswith("Connected to relay http://localhost"), connected
        sent = await mcp_server.tup_encode_and_send(SESSION, "Review the auth module", "REVIEW",
                                                    output_dimensions=16)
        assert "successfully sent" in sent, sent

    # What the relay will stream to bob
    delivered = relay.SESSIONS[SESSION]["bob"].queue.get_nowait()
    line = json.dumps(delivered)

    as_receiver(SESSION, "bob", "alice")  # now this process plays bob
    assert await mcp_server._handle_incoming_line(SESSION, line) is True
    intent = mcp_server.PENDING_MESSAGES[SESSION][0].intent
    assert intent.action_spec.operation == "REVIEW" and len(intent.vector) == 16

    # Both sides have a valid signed audit chain with the full message
    assert alice.verify_audit()[0] and bob.verify_audit()[0]
    sent_record = [r for r in audit_records(alice) if r["event"] == "sent"][0]
    assert sent_record["message"] == delivered
