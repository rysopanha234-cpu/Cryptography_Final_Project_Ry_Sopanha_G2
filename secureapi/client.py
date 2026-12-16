import argparse
import json
import os
import time
import uuid

import requests

from secureapi.aes_gcm import decrypt, derive_directional_keys, encrypt, generate_key
from secureapi.protocol import b64d, b64e, request_aad, response_aad
from secureapi.rsa_keys import (
    FingerprintMismatch,
    normalize_fingerprint,
    public_key_fingerprint,
    public_key_from_pem,
    verify_fingerprint,
    wrap_session_key,
)

BASE_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT = 10  
PROXY_ENV_VAR = "SECUREAPI_PROXY"


def http_transport():
    proxy = os.environ.get(PROXY_ENV_VAR, "").strip()
    if not proxy:
        return requests
    session = requests.Session()
    session.proxies = {"http": proxy, "https": proxy}
    session.trust_env = False
    return session


class SecureClient:
    def __init__(
        self,
        base_url: str = BASE_URL,
        http=None,
        trusted_fingerprint: str | None = None,
    ):
        self.base_url = base_url
        self.http = http if http is not None else http_transport()
        self.trusted_fingerprint = (
            normalize_fingerprint(trusted_fingerprint) if trusted_fingerprint else None
        )
        self.session_id = None
        self.aes_key = None
        self.request_key = None
        self.response_key = None
        self.pin_verified = False
        self.server_fingerprint = None

    def connect(self):
        self.session_id = None
        self.aes_key = None
        self.request_key = None
        self.response_key = None
        self.server_fingerprint = None
        self.pin_verified = False

        response = self.http.get(f"{self.base_url}/public-key", timeout=DEFAULT_TIMEOUT)
        response.raise_for_status()
        public_key = public_key_from_pem(response.json()["public_key"].encode())
        fingerprint = public_key_fingerprint(public_key)
        verified = False
        if self.trusted_fingerprint is not None:
            verify_fingerprint(public_key, self.trusted_fingerprint)
            verified = True

        aes_key = generate_key()
        wrapped = wrap_session_key(public_key, aes_key)
        response = self.http.post(
            f"{self.base_url}/handshake",
            json={"wrapped_key": b64e(wrapped)},
            timeout=DEFAULT_TIMEOUT,
        )
        response.raise_for_status()
        session_id = response.json()["session_id"]

        self.aes_key = aes_key
        self.request_key, self.response_key = derive_directional_keys(aes_key)
        self.session_id = session_id
        self.server_fingerprint = fingerprint
        self.pin_verified = verified

    def build_request(self, message: str, timestamp: int | None = None) -> dict:
        request_id = uuid.uuid4().hex
        if timestamp is None:
            timestamp = int(time.time())
        nonce, ciphertext = encrypt(
            self.request_key,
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
            self.response_key,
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
