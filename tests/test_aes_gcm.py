import pytest
from cryptography.exceptions import InvalidTag

from secureapi.aes_gcm import derive_directional_keys, generate_key, encrypt, decrypt

MESSAGE = b"send $10 to Dara"
AAD = b"id=8841;time=1000"


def test_round_trip():
    key = generate_key()
    nonce, ct = encrypt(key, MESSAGE, AAD)
    assert decrypt(key, nonce, ct, AAD) == MESSAGE


def test_tampered_ciphertext_is_rejected():
    key = generate_key()
    nonce, ct = encrypt(key, MESSAGE, AAD)
    tampered = bytearray(ct)
    tampered[0] ^= 1
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, bytes(tampered), AAD)


def test_wrong_aad_is_rejected():
    key = generate_key()
    nonce, ct = encrypt(key, MESSAGE, AAD)
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, ct, b"id=9999;time=1000")


def test_wrong_key_is_rejected():
    nonce, ct = encrypt(generate_key(), MESSAGE, AAD)
    with pytest.raises(InvalidTag):
        decrypt(generate_key(), nonce, ct, AAD)


def test_nonce_is_different_every_time():
    key = generate_key()
    nonce1, _ = encrypt(key, MESSAGE, AAD)
    nonce2, _ = encrypt(key, MESSAGE, AAD)
    assert nonce1 != nonce2

def test_directional_keys_are_distinct_and_repeatable():
    root_key = generate_key()
    request_key, response_key = derive_directional_keys(root_key)
    assert len(request_key) == 32
    assert len(response_key) == 32
    assert request_key != response_key
    assert derive_directional_keys(root_key) == (request_key, response_key)


def test_different_root_keys_produce_different_directional_keys():
    first = derive_directional_keys(generate_key())
    second = derive_directional_keys(generate_key())
    assert first != second


def test_directional_key_derivation_rejects_invalid_root_key():
    with pytest.raises(ValueError, match="32 bytes"):
        derive_directional_keys(b"too short")
