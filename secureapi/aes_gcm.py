import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def generate_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def derive_directional_keys(session_key: bytes) -> tuple[bytes, bytes]:
    """Derive independent client-to-server and server-to-client AES keys."""
    if not isinstance(session_key, bytes) or len(session_key) != 32:
        raise ValueError("Session key must be exactly 32 bytes")

    def derive(info: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info,
        ).derive(session_key)

    return (
        derive(b"SecureAPI/v1/client-to-server"),
        derive(b"SecureAPI/v1/server-to-client"),
    )


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)