import copy
import time
from dataclasses import dataclass

import requests

from secureapi.aes_gcm import generate_key
from secureapi.client import SecureClient
from secureapi.protocol import b64d, b64e

MESSAGE = "send $10 to Dara"


@dataclass
class AttackResult:
    name: str
    defense: str
    status_code: int
    detail: str
    rejected: bool


def _detail(response) -> str:
    try:
        return response.json().get("detail", "")
    except ValueError:
        return ""


def _result(name, defense, response, expected_status, expected_detail) -> AttackResult:
    detail = _detail(response)
    rejected = response.status_code == expected_status and detail == expected_detail
    return AttackResult(name, defense, response.status_code, detail, rejected)


def replay_attack(client: SecureClient) -> AttackResult:
    payload = client.build_request(MESSAGE)
    client.send_request(payload).raise_for_status()
    second = client.send_request(payload)
    return _result("Replay attack", "Unique request ID", second, 409, "Replay detected")


def tampering_attack(client: SecureClient) -> AttackResult:
    payload = client.build_request(MESSAGE)
    data = bytearray(b64d(payload["ciphertext"]))
    data[0] ^= 1
    payload["ciphertext"] = b64e(bytes(data))
    response = client.send_request(payload)
    return _result(
        "Ciphertext tampering",
        "AES-GCM authentication tag",
        response,
        400,
        "Authentication failed",
    )


def expired_timestamp_attack(client: SecureClient) -> AttackResult:
    payload = client.build_request(MESSAGE, timestamp=int(time.time()) - 120)
    response = client.send_request(payload)
    return _result(
        "Expired timestamp", "Timestamp window", response, 400, "Request expired"
    )


def wrong_key_attack(client: SecureClient) -> AttackResult:
    attacker = copy.copy(client)
    attacker.aes_key = generate_key()
    payload = attacker.build_request(MESSAGE)
    response = client.send_request(payload)
    return _result(
        "Wrong key",
        "AES-GCM authentication tag",
        response,
        400,
        "Authentication failed",
    )


ALL_ATTACKS = [
    replay_attack,
    tampering_attack,
    expired_timestamp_attack,
    wrong_key_attack,
]


def run_all(client: SecureClient) -> list[AttackResult]:
    return [attack(client) for attack in ALL_ATTACKS]


def print_result(result: AttackResult) -> None:
    print(f"[ATTACK] {result.name}")
    print(f"  Server replied : {result.status_code} {result.detail}")
    print(f"  Defense        : {result.defense}")
    print(f"  Result         : {'REJECTED' if result.rejected else 'NOT REJECTED'}")
    print()


def print_summary(results: list[AttackResult]) -> None:
    print("=" * 42)
    print("ATTACK SUMMARY")
    print("=" * 42)
    for result in results:
        status = "REJECTED" if result.rejected else "NOT REJECTED"
        print(f"{result.name:<24}{status}")
    rejected = sum(1 for r in results if r.rejected)
    print("-" * 42)
    print(f"Total attacks : {len(results)}")
    print(f"Rejected      : {rejected}")
    print(f"Successful    : {len(results) - rejected}")


def main():
    client = SecureClient()
    try:
        client.connect()
    except requests.ConnectionError:
        print("Could not reach the server. Start it first.")
        return
    print(f"Session established: {client.session_id}\n")
    results = run_all(client)
    for result in results:
        print_result(result)
    print_summary(results)


if __name__ == "__main__":
    main()