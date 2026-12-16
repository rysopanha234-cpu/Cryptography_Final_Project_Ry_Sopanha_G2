
import requests

from attacks.common import AttackResult, _detail, _result
from attacks.scenarios.replay_attack import run as replay_attack
from attacks.scenarios.tampering_attack import run as tampering_attack
from attacks.scenarios.expired_timestamp_attack import run as expired_timestamp_attack
from attacks.scenarios.wrong_key_attack import run as wrong_key_attack
from secureapi.client import SecureClient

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
