import argparse
import json
import time
import uuid

import requests

from secureapi.aes_gcm import decrypt, encrypt, generate_key
from secureapi.protocol import b64d, b64e, request_aad, response_aad
from secureapi.rsa_keys import (
    FingerprintMismatch,
    normalize_fingerprint,
    public_key_from_pem,
    verify_fingerprint,
    wrap_session_key,
)

BASE_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT = 10  # seconds; stops the client hanging forever on a dead server


class SecureClient:
    def __init__(
        self,
        base_url: str = BASE_URL,
        http=requests,
        trusted_fingerprint: str | None = None,
    ):
        self.base_url = base_url
        self.http = http
        self.trusted_fingerprint = (
            normalize_fingerprint(trusted_fingerprint) if trusted_fingerprint else None
        )
        self.session_id = None
        self.aes_key = None
        # True only once this exact client has connected AND verified the
        # server's key against trusted_fingerprint. This is the flag the
        # dashboard should trust, not just "is trusted_fingerprint set".
        self.pin_verified = False

    def connect(self):
        response = self.http.get(f"{self.base_url}/public-key", timeout=DEFAULT_TIMEOUT)
        response.raise_for_status()
        public_key = public_key_from_pem(response.json()["public_key"].encode())
        if self.trusted_fingerprint is not None:
            verify_fingerprint(public_key, self.trusted_fingerprint)
            self.pin_verified = True
        self.aes_key = generate_key()
        wrapped = wrap_session_key(public_key, self.aes_key)
        response = self.http.post(
            f"{self.base_url}/handshake",
            json={"wrapped_key": b64e(wrapped)},
            timeout=DEFAULT_TIMEOUT,
        )
        response.raise_for_status()
        self.session_id = response.json()["session_id"]

    def build_request(self, message: str, timestamp: int | None = None) -> dict:
        request_id = uuid.uuid4().hex
        if timestamp is None:
            timestamp = int(time.time())
        nonce, ciphertext = encrypt(
            self.aes_key,
            message.encode(),
            request_aad(self.session_id, request_id, timestamp),
        )
        return {
            "session_id": self.session_id,
            "request_id": request_id,
            "timestamp": timestamp,
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
        }

    def send_request(self, payload: dict):
        return self.http.post(
            f"{self.base_url}/secure", json=payload, timeout=DEFAULT_TIMEOUT
        )

    def read_response(self, payload: dict, response) -> str:
        data = response.json()
        plaintext = decrypt(
            self.aes_key,
            b64d(data["nonce"]),
            b64d(data["ciphertext"]),
            response_aad(self.session_id, payload["request_id"]),
        )
        return plaintext.decode()

    def send(self, message: str) -> str:
        payload = self.build_request(message)
        response = self.send_request(payload)
        response.raise_for_status()
        return self.read_response(payload, response)

    def transfer(self, to: str, amount: int) -> str:
        return self.send(json.dumps({"action": "transfer", "to": to, "amount": amount}))

    def insecure_transfer(self, to: str, amount: int) -> dict:
        response = self.http.post(
            f"{self.base_url}/insecure/transfer",
            json={"to": to, "amount": amount},
            timeout=DEFAULT_TIMEOUT,
        )
        response.raise_for_status()
        return response.json()

    def get_ledger(self) -> dict:
        response = self.http.get(f"{self.base_url}/ledger", timeout=DEFAULT_TIMEOUT)
        response.raise_for_status()
        return response.json()


def main():
    client = SecureClient()
    try:
        client.connect()
    except requests.ConnectionError:
        print("Could not reach the server. Start it first.")
        return
    print(f"Session established: {client.session_id}")
    message = input("Enter your message: ")
    print("Server replied:", client.send(message))


if __name__ == "__main__":
    main()
