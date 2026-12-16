import importlib

import pytest
from fastapi.testclient import TestClient

from secureapi.client import SecureClient
from secureapi.rsa_keys import FingerprintMismatch, public_key_fingerprint
from secureapi.server import app as real_app
from secureapi.server import public_key as real_server_public_key


@pytest.fixture
def proxy_module(monkeypatch):
    import mitm.proxy as proxy

    importlib.reload(proxy)
    real_client = TestClient(real_app)

    def fake_get(url, *args, **kwargs):
        path = url.split("127.0.0.1:8000")[-1]
        return real_client.get(path)

    def fake_post(url, *args, **kwargs):
        path = url.split("127.0.0.1:8000")[-1]
        return real_client.post(path, *args, **kwargs)

    monkeypatch.setattr(proxy.requests, "get", fake_get)
    monkeypatch.setattr(proxy.requests, "post", fake_post)
    return proxy


def make_client_via_proxy(proxy_module, fingerprint=None):
    return SecureClient(
        base_url="", http=TestClient(proxy_module.app), trusted_fingerprint=fingerprint
    )


def test_relay_mode_does_not_read_messages(proxy_module):
    proxy_module.mode = "relay"
    client = make_client_via_proxy(proxy_module)
    client.connect()
    assert client.send("hello") == "Server received: hello"
    captured = proxy_module.captured_messages
    assert not any("hello" in str(entry["detail"]) for entry in captured)


def test_swap_key_mode_reads_the_plaintext(proxy_module):
    proxy_module.mode = "swap-key"
    client = make_client_via_proxy(proxy_module)
    client.connect()
    assert client.send("top secret transfer") == "Server received: top secret transfer"
    captured = proxy_module.captured_messages
    assert any("top secret transfer" in str(entry["detail"]) for entry in captured)


def test_swap_key_mode_uses_two_independent_session_keys(proxy_module):
    proxy_module.mode = "swap-key"
    client = make_client_via_proxy(proxy_module)
    client.connect()
    client.send("check the keys")
    client_key = proxy_module.intercepted["client_key"]
    server_key = proxy_module.intercepted["server_key"]
    assert client_key is not None
    assert server_key is not None
    assert client_key != server_key


def test_pinned_client_refuses_the_substituted_key(proxy_module):
    proxy_module.mode = "swap-key"
    real_fingerprint = public_key_fingerprint(real_server_public_key)
    client = make_client_via_proxy(proxy_module, fingerprint=real_fingerprint)
    with pytest.raises(FingerprintMismatch):
        client.connect()
    assert client.session_id is None


def test_pinned_client_still_works_in_relay_mode(proxy_module):
    proxy_module.mode = "relay"
    real_fingerprint = public_key_fingerprint(real_server_public_key)
    client = make_client_via_proxy(proxy_module, fingerprint=real_fingerprint)
    client.connect()
    assert client.send("hello") == "Server received: hello"

def test_mitm_derives_directional_keys_for_both_sessions(proxy_module):
    proxy_module.mode = "swap-key"
    client = make_client_via_proxy(proxy_module)
    client.connect()
    client.send("directional key check")

    captured = proxy_module.intercepted
    assert captured["client_request_key"] == client.request_key
    assert captured["client_response_key"] == client.response_key
    assert captured["client_request_key"] != captured["client_response_key"]
    assert captured["server_request_key"] != captured["server_response_key"]
