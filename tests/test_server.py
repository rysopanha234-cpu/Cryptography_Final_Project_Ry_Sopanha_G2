import time

from fastapi.testclient import TestClient

from secureapi.client import SecureClient
from secureapi.protocol import b64d, b64e
from secureapi.server import app


def make_client():
    client = SecureClient(base_url="", http=TestClient(app))
    client.connect()
    return client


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