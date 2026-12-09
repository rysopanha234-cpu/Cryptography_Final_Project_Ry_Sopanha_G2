import hashlib
import hmac
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class FingerprintMismatch(Exception):
    pass


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def generate_key_pair(key_size: int = 2048):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def wrap_session_key(public_key, aes_key: bytes) -> bytes:
    return public_key.encrypt(aes_key, _oaep())


def unwrap_session_key(private_key, wrapped_key: bytes) -> bytes:
    return private_key.decrypt(wrapped_key, _oaep())


def public_key_to_pem(public_key) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_from_pem(pem: bytes):
    return serialization.load_pem_public_key(pem)


def save_private_key(private_key, path: str) -> None:
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(pem)


def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def public_key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def normalize_fingerprint(text: str) -> str:
    cleaned = text.replace(":", "").replace(" ", "").lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError("Fingerprint must be 64 hex characters (SHA-256)")
    return cleaned


def format_fingerprint(fingerprint: str) -> str:
    groups = [fingerprint[i : i + 4] for i in range(0, len(fingerprint), 4)]
    return " ".join(groups).upper()


def verify_fingerprint(public_key, trusted_fingerprint: str) -> None:
    actual = public_key_fingerprint(public_key)
    expected = normalize_fingerprint(trusted_fingerprint)
    if not hmac.compare_digest(actual, expected):
        raise FingerprintMismatch(
            f"expected {format_fingerprint(expected)}, "
            f"received {format_fingerprint(actual)}"
        )


def main():
    key_path = Path(__file__).resolve().parent.parent / "keys" / "server_private.pem"
    if not key_path.exists():
        print("No server key found. Start the server once to create it.")
        return
    private_key = load_private_key(str(key_path))
    print(format_fingerprint(public_key_fingerprint(private_key.public_key())))


if __name__ == "__main__":
    main()