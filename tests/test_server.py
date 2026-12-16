import json
import time

import pytest
from fastapi.testclient import TestClient

from secureapi import server
from secureapi.client import SecureClient
from secureapi.ledger import START_BALANCE
from secureapi.protocol import b64d, b64e
from secureapi.server import app, ledger


@pytest.fixture(autouse=True)
def fresh_ledger():
    ledger.reset()


def make_client():
    client = SecureClient(base_url="", http=TestClient(app))
    client.connect()
    return client


def transfer_message(amount=10):
    return json.dumps({"action": "transfer", "to": "Dara", "amount": amount})


def test_handshake_creates_session():
    assert make_client().session_id


def test_secure_round_trip():
    assert make_client().send("hello") == "Server received: hello"


def test_tampered_ciphertext_is_rejected():
    client = make_client()
    payload = client.build_request("hello")
    data = bytearray(b64d(payload["ciphertext"]))
    data[0] ^= 1
    payload["ciphertext"] = b64e(bytes(data))
    assert client.send_request(payload).status_code == 400


def test_changed_request_id_is_rejected():
    client = make_client()
    payload = client.build_request("hello")
    payload["request_id"] = "something-else"
    assert client.send_request(payload).status_code == 400


def test_unknown_session_is_rejected():
    client = make_client()
    payload = client.build_request("hello")
    payload["session_id"] = "not-a-real-session"
    assert client.send_request(payload).status_code == 401


def test_replayed_request_is_rejected():
    client = make_client()
    payload = client.build_request("hello")
    assert client.send_request(payload).status_code == 200
    second = client.send_request(payload)
    assert second.status_code == 409
    assert second.json()["detail"] == "Replay detected"


def test_expired_request_is_rejected():
    client = make_client()
    payload = client.build_request("hello", timestamp=int(time.time()) - 120)
    response = client.send_request(payload)
    assert response.status_code == 400
    assert response.json()["detail"] == "Request expired"


def test_secure_transfer_updates_the_ledger():
    client = make_client()
    reply = client.transfer("Dara", 10)
    assert reply == f"Transfer of $10 to Dara accepted. Balance: ${START_BALANCE - 10}"
    assert client.get_ledger()["balance"] == START_BALANCE - 10


def test_secure_overdraft_is_refused():
    client = make_client()
    assert client.transfer("Dara", START_BALANCE + 1).startswith("Transfer refused")
    assert client.get_ledger()["balance"] == START_BALANCE


def test_secure_replay_does_not_charge_twice():
    client = make_client()
    payload = client.build_request(transfer_message())
    assert client.send_request(payload).status_code == 200
    assert client.send_request(payload).status_code == 409
    assert client.get_ledger()["balance"] == START_BALANCE - 10


def test_secure_tampering_does_not_change_the_balance():
    client = make_client()
    payload = client.build_request(transfer_message())
    data = bytearray(b64d(payload["ciphertext"]))
    data[0] ^= 1
    payload["ciphertext"] = b64e(bytes(data))
    assert client.send_request(payload).status_code == 400
    assert client.get_ledger()["balance"] == START_BALANCE


def test_insecure_api_charges_twice_on_replay():
    client = make_client()
    client.insecure_transfer("Dara", 10)
    client.insecure_transfer("Dara", 10)
    assert client.get_ledger()["balance"] == START_BALANCE - 20


def test_insecure_api_accepts_any_modified_amount():
    client = make_client()
    client.insecure_transfer("Dara", 500)
    assert client.get_ledger()["balance"] == START_BALANCE - 500

def test_rejected_request_is_logged():
    client = make_client()
    payload = client.build_request("hello")
    data = bytearray(b64d(payload["ciphertext"]))
    data[0] ^= 1
    payload["ciphertext"] = b64e(bytes(data))
    client.send_request(payload)
    events = TestClient(app).get("/events").json()["events"]
    assert any(e["event_type"] == "TAG_INVALID" for e in events)


def test_accepted_request_is_logged():
    client = make_client()
    client.send("hello")
    events = TestClient(app).get("/events").json()["events"]
    assert any(e["event_type"] == "REQUEST_ACCEPTED" for e in events)


def test_debug_reset_clears_the_event_log():
    client = make_client()
    client.send("hello")
    TestClient(app).post("/debug/reset")
    events = TestClient(app).get("/events").json()
    assert events["events"] == []
    assert events["counts"] == {"total": 0, "ok": 0, "rejected": 0}


def test_event_counts_reflect_mixed_results():
    client = make_client()
    client.send("hello")
    payload = client.build_request("hello")
    client.send_request(payload)
    client.send_request(payload)
    counts = TestClient(app).get("/events").json()["counts"]
    assert counts["ok"] >= 1
    assert counts["rejected"] >= 1

def test_replay_event_records_the_request_id():
    TestClient(app).post("/debug/reset")
    client = make_client()
    payload = client.build_request("hello")
    client.send_request(payload)
    client.send_request(payload)
    events = TestClient(app).get("/events").json()["events"]
    replay_event = next(e for e in events if e["event_type"] == "REPLAY_DETECTED")
    assert replay_event["request_id"] == payload["request_id"]


def test_accepted_request_log_does_not_leak_plaintext():
    TestClient(app).post("/debug/reset")
    make_client().send("top secret")
    events = TestClient(app).get("/events").json()["events"]
    # The unauthenticated /events feed must never expose decrypted content.
    assert not any("top secret" in event["detail"] for event in events)
    accepted = next(e for e in events if e["event_type"] == "REQUEST_ACCEPTED")
    assert "processed" in accepted["detail"]


def test_expired_session_is_rejected():
    TestClient(app).post("/debug/reset")
    client = make_client()
    payload = client.build_request("hello")
    # Age the stored entry past the 30-minute TTL.
    server.sessions[client.session_id]["created"] -= 3600
    response = client.send_request(payload)
    assert response.status_code == 401
    assert response.json()["detail"] == "Session expired"
    # The expired entry is deleted, so the next attempt looks unknown.
    assert client.session_id not in server.sessions

def test_session_uses_separate_directional_keys():
    client = make_client()
    entry = server.sessions[client.session_id]
    assert entry["request_key"] == client.request_key
    assert entry["response_key"] == client.response_key
    assert entry["request_key"] != entry["response_key"]
