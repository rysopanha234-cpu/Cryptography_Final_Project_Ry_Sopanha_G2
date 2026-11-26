import pytest

from secureapi.aes_gcm import generate_key
from secureapi.rsa_keys import (
    generate_key_pair,
    load_private_key,
    public_key_from_pem,
    public_key_to_pem,
    save_private_key,
    unwrap_session_key,
    wrap_session_key,
)


@pytest.fixture(scope="module")
def server_keys():
    return generate_key_pair()


def test_wrap_and_unwrap_round_trip(server_keys):
    private_key, public_key = server_keys
    aes_key = generate_key()
    wrapped = wrap_session_key(public_key, aes_key)
    assert unwrap_session_key(private_key, wrapped) == aes_key


def test_wrong_private_key_is_rejected(server_keys):
    _, public_key = server_keys
    other_private_key, _ = generate_key_pair()
    wrapped = wrap_session_key(public_key, generate_key())
    with pytest.raises(ValueError):
        unwrap_session_key(other_private_key, wrapped)


def test_tampered_wrapped_key_is_rejected(server_keys):
    private_key, public_key = server_keys
    wrapped = bytearray(wrap_session_key(public_key, generate_key()))
    wrapped[0] ^= 1
    with pytest.raises(ValueError):
        unwrap_session_key(private_key, bytes(wrapped))


def test_same_key_wrapped_twice_looks_different(server_keys):
    _, public_key = server_keys
    aes_key = generate_key()
    assert wrap_session_key(public_key, aes_key) != wrap_session_key(public_key, aes_key)


def test_public_key_pem_round_trip(server_keys):
    private_key, public_key = server_keys
    loaded = public_key_from_pem(public_key_to_pem(public_key))
    aes_key = generate_key()
    wrapped = wrap_session_key(loaded, aes_key)
    assert unwrap_session_key(private_key, wrapped) == aes_key


def test_private_key_save_and_load(server_keys, tmp_path):
    private_key, public_key = server_keys
    path = tmp_path / "server_private.pem"
    save_private_key(private_key, str(path))
    loaded = load_private_key(str(path))
    aes_key = generate_key()
    wrapped = wrap_session_key(public_key, aes_key)
    assert unwrap_session_key(loaded, wrapped) == aes_key