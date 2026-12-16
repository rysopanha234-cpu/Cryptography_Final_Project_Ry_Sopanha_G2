import base64
import re

import pytest
import requests
from fastapi.testclient import TestClient

import web.app as web
from secureapi.rsa_keys import generate_key_pair, public_key_fingerprint
from secureapi.server import app as api_app
from secureapi.server import public_key as server_public_key


def server_fingerprint():
    return public_key_fingerprint(server_public_key)


def other_fingerprint():
    _, other_public = generate_key_pair()
    return public_key_fingerprint(other_public)


class _DownTransport:

    def get(self, *args, **kwargs):
        raise requests.ConnectionError("backend down")

    def post(self, *args, **kwargs):
        raise requests.ConnectionError("backend down")


@pytest.fixture
def api():
    return TestClient(api_app)


@pytest.fixture
def console(api, monkeypatch):
    api.post("/debug/reset")
    monkeypatch.setattr(web, "BASE_URL", "")
    monkeypatch.setattr(web, "_http", api)
    with web._lock:
        web._clear_session_locked(clear_error=True)
        web._trusted_fingerprint = None
    yield TestClient(web.app)
    with web._lock:
        web._clear_session_locked(clear_error=True)
        web._trusted_fingerprint = None


# --- Status and pages -----------------------------------------------------

def test_status_reports_online_and_no_session(console):
    data = console.get("/status").json()
    assert data["online"] is True
    assert data["connected"] is False
    assert data["pin_verified"] is False


def test_all_three_pages_load(console):
    for path in ("/", "/messages", "/security"):
        assert console.get(path).status_code == 200


def test_request_builder_defaults_to_supported_demo_transfer(console):
    response = console.get("/messages")
    assert response.status_code == 200
    assert '"action": "transfer"' in response.text
    assert '"to": "Dara"' in response.text
    assert '"amount": 100' in response.text
    assert "no real money moves" in response.text


# --- Connection -----------------------------------------------------------

def test_connect_without_pin_establishes_unverified_session(console):
    response = console.post("/connect", json={})
    assert response.status_code == 200
    state = response.json()["state"]
    assert state["connected"] is True
    assert state["pin_verified"] is False


def test_connect_with_correct_pin_verifies_identity(console):
    expected = server_fingerprint()
    response = console.post("/connect", json={"fingerprint": expected})
    assert response.status_code == 200
    state = response.json()["state"]
    assert state["pin_verified"] is True
    assert state["server_fingerprint"] == expected


def test_connect_with_wrong_pin_fails_safely(console):
    response = console.post("/connect", json={"fingerprint": other_fingerprint()})
    assert response.status_code == 400
    assert response.json()["ok"] is False
    status = console.get("/status").json()
    assert status["connected"] is False
    assert status["pin_verified"] is False


def test_connect_with_malformed_pin_is_rejected(console):
    response = console.post("/connect", json={"fingerprint": "abc"})
    assert response.status_code == 400
    assert response.json()["ok"] is False
    assert console.get("/status").json()["connected"] is False


def test_connect_reports_unreachable_server(console, monkeypatch):
    monkeypatch.setattr(web, "_http", _DownTransport())
    response = console.post("/connect", json={})
    assert response.status_code == 400
    assert response.json()["ok"] is False
    assert "Cannot reach the API server" in response.json()["error"]


# --- B2: failed re-verification must not leave a verified session ----------

def test_failed_reverify_clears_previous_verified_session(console):
    assert console.post("/connect", json={"fingerprint": server_fingerprint()}).json()["ok"]
    assert console.get("/status").json()["pin_verified"] is True

    response = console.post("/connect", json={"fingerprint": other_fingerprint()})
    assert response.status_code == 400

    status = console.get("/status").json()
    assert status["connected"] is False
    assert status["pin_verified"] is False


# --- Sending --------------------------------------------------------------

def test_send_returns_real_decrypted_reply(console):
    console.post("/connect", json={})
    response = console.post("/send", json={"message": "hello"})
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["reply"] == "Server received: hello"

    meta = body["meta"]
    assert meta["request_id"]
    assert meta["nonce_bytes"] == 12
    # AES-GCM ciphertext length = plaintext length + 16-byte tag.
    assert meta["ciphertext_bytes"] == len("hello") + 16


def test_send_without_session_is_rejected(console):
    response = console.post("/send", json={"message": "hello"})
    assert response.status_code == 409
    assert response.json()["ok"] is False


def test_send_empty_message_is_rejected(console):
    console.post("/connect", json={})
    response = console.post("/send", json={"message": "   "})
    assert response.status_code == 400
    assert response.json()["ok"] is False


def test_send_surfaces_server_rejection(console, api):
    console.post("/connect", json={})
    # Forget the session on the server side, then send against a dead session.
    api.post("/debug/reset")
    response = console.post("/send", json={"message": "hello"})
    assert response.status_code == 400
    assert response.json()["ok"] is False


# --- B1: disconnect clears stale response state --------------------------

def test_disconnect_clears_previous_reply(console):
    console.post("/connect", json={})
    console.post("/send", json={"message": "hello"})
    assert web._last_reply == "Server received: hello"

    console.post("/disconnect")

    assert web._last_reply is None
    assert web._last_message is None
    assert console.get("/status").json()["connected"] is False

    page = console.get("/messages")
    assert page.status_code == 200
    assert "Server received: hello" not in page.text


def test_messages_page_shows_reply_while_connected(console):
    console.post("/connect", json={})
    console.post("/send", json={"message": "hello"})
    assert "Server received: hello" in console.get("/messages").text


# --- GUI accuracy ---------------------------------------------------------

def test_dashboard_uses_server_replay_window(console):
    # The replay window is shown in the session panel, so open a session.
    console.post("/connect", json={})
    page = console.get("/")
    assert "30 s past" in page.text
    assert "+5 s future" in page.text


def test_pill_distinguishes_verified_from_unverified(console):
    console.post("/connect", json={})
    assert "Encrypted · unverified" in console.get("/").text

    console.post("/connect", json={"fingerprint": server_fingerprint()})
    assert "Encrypted · verified" in console.get("/").text


def test_security_page_does_not_prefill_served_fingerprint(console):
    page = console.get("/security").text
    match = re.search(r'<textarea id="pin-input".*?>(.*?)</textarea>', page, re.DOTALL)
    assert match is not None
    assert match.group(1).strip() == ""


def test_pages_render_when_api_is_down(console, monkeypatch):
    monkeypatch.setattr(web, "_http", _DownTransport())
    page = console.get("/")
    assert page.status_code == 200
    assert "API offline" in page.text
    assert console.get("/status").json()["online"] is False


# --- API offline while a session object still exists ---------------------

def test_status_never_reports_verified_session_while_api_is_down(console, monkeypatch):
    # A verified session exists...
    console.post("/connect", json={"fingerprint": server_fingerprint()})
    assert console.get("/status").json()["pin_verified"] is True

    # ...then the API drops, exactly as the 5s poll would observe.
    monkeypatch.setattr(web, "_http", _DownTransport())
    status = console.get("/status").json()

    assert status["online"] is False
    assert status["api_online"] is False
    assert status["connected"] is False
    assert status["pin_verified"] is False
    assert status["server_fingerprint"] is None


def test_dashboard_shows_api_offline_not_encrypted(console, monkeypatch):
    console.post("/connect", json={"fingerprint": server_fingerprint()})
    monkeypatch.setattr(web, "_http", _DownTransport())
    page = console.get("/")

    assert "API offline" in page.text
    assert "Encrypted · verified" not in page.text
    assert "Encrypted · unverified" not in page.text


def test_session_is_not_resurrected_after_api_returns(console, api, monkeypatch):
    console.post("/connect", json={"fingerprint": server_fingerprint()})

    # API drops, then comes back.
    monkeypatch.setattr(web, "_http", _DownTransport())
    assert console.get("/status").json()["connected"] is False
    monkeypatch.setattr(web, "_http", api)

    status = console.get("/status").json()
    assert status["online"] is True
    assert status["connected"] is False
    assert status["pin_verified"] is False
    assert status["session_stale"] is True

    # Reconnecting restores a healthy verified session.
    console.post("/connect", json={"fingerprint": server_fingerprint()})
    status = console.get("/status").json()
    assert status["connected"] is True
    assert status["pin_verified"] is True


def test_messages_page_hides_stale_reply_when_api_down(console, monkeypatch):
    console.post("/connect", json={})
    console.post("/send", json={"message": "hello"})
    assert "Server received: hello" in console.get("/messages").text

    monkeypatch.setattr(web, "_http", _DownTransport())
    page = console.get("/messages")
    assert "Server received: hello" not in page.text
    assert "API offline" in page.text


def test_send_is_blocked_after_an_outage(console, api, monkeypatch):
    console.post("/connect", json={})
    monkeypatch.setattr(web, "_http", _DownTransport())
    console.get("/status")  # polling observes the outage
    monkeypatch.setattr(web, "_http", api)

    response = console.post("/send", json={"message": "hello"})
    assert response.status_code == 409
    assert response.json()["ok"] is False


# --- Request Builder wire metadata ---------------------------------------

def test_send_meta_exposes_consistent_wire_values(console):
    console.post("/connect", json={})
    message = "hello wire"
    response = console.post("/send", json={"message": message})
    assert response.status_code == 200
    meta = response.json()["meta"]

    new_keys = (
        "request_nonce_b64",
        "request_ciphertext_b64",
        "request_tag_b64",
        "request_body_bytes",
        "request_tag_bytes",
        "request_aad",
        "plaintext_bytes",
        "http_status",
        "response_nonce_b64",
        "response_ciphertext_b64",
        "response_tag_b64",
        "response_body_bytes",
        "response_tag_bytes",
        "response_plaintext_bytes",
    )
    for key in new_keys:
        assert key in meta, key

    assert len(base64.b64decode(meta["request_nonce_b64"])) == 12
    assert len(base64.b64decode(meta["request_tag_b64"])) == 16
    assert meta["request_body_bytes"] + 16 == meta["ciphertext_bytes"]
    assert meta["request_aad"] == (
        f"{meta['session_id']}|{meta['request_id']}|{meta['timestamp']}"
    )
    assert meta["http_status"] == 200
    assert meta["plaintext_bytes"] == len(message.encode())

    response_ciphertext = base64.b64decode(meta["response_ciphertext_b64"])
    assert len(base64.b64decode(meta["response_nonce_b64"])) == 12
    assert len(base64.b64decode(meta["response_tag_b64"])) == 16
    assert meta["response_body_bytes"] + 16 == len(response_ciphertext)
    assert meta["response_plaintext_bytes"] == len("Server received: hello wire".encode())

    # The wire meta reached the module state the Messages page renders from.
    assert web._last_meta is not None
    assert web._last_meta["request_id"] == meta["request_id"]
