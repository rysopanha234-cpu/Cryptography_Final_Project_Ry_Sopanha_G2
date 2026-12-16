import pytest
import requests
from fastapi.testclient import TestClient

from secureapi.client import SecureClient
from secureapi.rsa_keys import (
    FingerprintMismatch,
    format_fingerprint,
    generate_key_pair,
    normalize_fingerprint,
    public_key_fingerprint,
    verify_fingerprint,
)
from secureapi.server import app, sessions
from secureapi.server import public_key as server_public_key


def server_fingerprint():
    return public_key_fingerprint(server_public_key)


def make_client(fingerprint=None):
    return SecureClient(
        base_url="", http=TestClient(app), trusted_fingerprint=fingerprint
    )


def test_fingerprint_is_64_hex_characters():
    fingerprint = server_fingerprint()
    assert len(fingerprint) == 64
    assert all(ch in "0123456789abcdef" for ch in fingerprint)


def test_same_key_gives_the_same_fingerprint():
    assert public_key_fingerprint(server_public_key) == server_fingerprint()


def test_different_keys_give_different_fingerprints():
    _, other_public = generate_key_pair()
    assert public_key_fingerprint(other_public) != server_fingerprint()


def test_matching_fingerprint_is_accepted():
    verify_fingerprint(server_public_key, server_fingerprint())


def test_spaced_uppercase_fingerprint_is_accepted():
    verify_fingerprint(server_public_key, format_fingerprint(server_fingerprint()))


def test_colon_separated_fingerprint_is_accepted():
    fingerprint = server_fingerprint()
    with_colons = ":".join(fingerprint[i : i + 2] for i in range(0, 64, 2))
    verify_fingerprint(server_public_key, with_colons)


def test_wrong_key_is_rejected():
    _, other_public = generate_key_pair()
    with pytest.raises(FingerprintMismatch):
        verify_fingerprint(other_public, server_fingerprint())


@pytest.mark.parametrize("bad", ["", "abc", "z" * 64, "a" * 63])
def test_malformed_fingerprint_is_refused(bad):
    with pytest.raises(ValueError):
        normalize_fingerprint(bad)


def test_client_connects_with_the_correct_pin():
    client = make_client(server_fingerprint())
    client.connect()
    assert client.session_id


def test_client_refuses_a_wrong_pin_and_sends_nothing():
    _, other_public = generate_key_pair()
    client = make_client(public_key_fingerprint(other_public))
    sessions_before = len(sessions)
    with pytest.raises(FingerprintMismatch):
        client.connect()
    assert client.session_id is None
    assert client.aes_key is None
    assert len(sessions) == sessions_before


def test_client_without_a_pin_still_connects():
    client = make_client()
    client.connect()
    assert client.session_id


def test_malformed_pin_fails_early():
    with pytest.raises(ValueError):
        make_client("not-a-fingerprint")


class _FailingHandshakeHttp:

    def __init__(self, real):
        self.real = real

    def get(self, *args, **kwargs):
        return self.real.get(*args, **kwargs)

    def post(self, *args, **kwargs):
        raise requests.ConnectionError("handshake failed")


def test_failed_handshake_leaves_no_verified_state():
    client = SecureClient(
        base_url="",
        http=_FailingHandshakeHttp(TestClient(app)),
        trusted_fingerprint=server_fingerprint(),
    )
    with pytest.raises(requests.ConnectionError):
        client.connect()
    assert client.pin_verified is False
    assert client.session_id is None
    assert client.aes_key is None
    assert client.server_fingerprint is None