import pytest
from cryptography.exceptions import InvalidTag

from secureapi.aes_gcm import generate_key, encrypt, decrypt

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