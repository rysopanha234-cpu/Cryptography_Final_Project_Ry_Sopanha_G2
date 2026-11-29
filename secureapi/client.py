import time
import uuid

import requests

from secureapi.aes_gcm import decrypt, encrypt, generate_key
from secureapi.protocol import b64d, b64e, request_aad, response_aad
from secureapi.rsa_keys import public_key_from_pem, wrap_session_key

BASE_URL = "http://127.0.0.1:8000"


class SecureClient:
    def __init__(self, base_url: str = BASE_URL, http=requests):
        self.base_url = base_url
        self.http = http
        self.session_id = None
        self.aes_key = None

    def connect(self):
        response = self.http.get(f"{self.base_url}/public-key")
        response.raise_for_status()
        public_key = public_key_from_pem(response.json()["public_key"].encode())
        self.aes_key = generate_key()
        wrapped = wrap_session_key(public_key, self.aes_key)
        response = self.http.post(
            f"{self.base_url}/handshake", json={"wrapped_key": b64e(wrapped)}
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
        return self.http.post(f"{self.base_url}/secure", json=payload)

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