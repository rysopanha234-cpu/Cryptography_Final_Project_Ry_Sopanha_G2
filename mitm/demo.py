import argparse
import json
import requests

from secureapi.client import SecureClient

API_URL = "http://127.0.0.1:8000"
MITM_URL = "http://127.0.0.1:9000"

RECIPIENT = "Dara"


def print_section(title):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="SecureAPI MITM transaction demonstration"
    )
    parser.add_argument(
        "--amount",
        type=int,
        default=100,
        help="Transfer amount (default: 100)"
    )
    parser.add_argument(
        "--reset-ledger",
        action="store_true",
        help="Reset the API ledger before the demonstration"
    )
    args = parser.parse_args()

    if args.amount <= 0:
        parser.error("Amount must be greater than zero.")

    amount = args.amount

    print_section("SECUREAPI - MITM TRANSACTION DEMONSTRATION")

    # 1. Prepare the demonstration.
    print("[1] Preparing demonstration...")

    if args.reset_ledger:
        reset_response = requests.post(
            f"{API_URL}/debug/reset",
            timeout=5
        )
        reset_response.raise_for_status()
        print("[+] API ledger reset.")

    proxy_reset = requests.post(
        f"{MITM_URL}/proxy/reset",
        timeout=5
    )
    proxy_reset.raise_for_status()

    initial_ledger = requests.get(
        f"{API_URL}/ledger",
        timeout=5
    ).json()

    print("[+] Initial ledger:", json.dumps(initial_ledger))

    # 2. Connect through the MITM proxy without fingerprint pinning.
    print_section("2. CLIENT CONNECTION")

    client = SecureClient(
        base_url=MITM_URL,
        trusted_fingerprint=None
    )
    client.connect()

    print("[+] Client connected through MITM proxy.")
    print("[!] Fingerprint pinning is DISABLED.")

    # 3. Send the encrypted transfer request.
    print_section("3. SENDING ENCRYPTED TRANSACTION")

    print("[Client] Action: transfer")
    print(f"[Client] Intended recipient: {RECIPIENT}")
    print(f"[Client] Amount: ${amount}")

    reply = client.transfer(RECIPIENT, amount)

    print("[Client] Server response:", reply)

    # 4. Display information captured by the proxy.
    print_section("4. INFORMATION INTERCEPTED BY ATTACKER")

    captured = requests.get(
        f"{MITM_URL}/proxy/captured",
        timeout=5
    ).json()

    for index, item in enumerate(captured["messages"], start=1):
        print(f"\n[{index}] {item['event']}")
        print("    Detail:", item["detail"])

    # 5. Verify the actual API ledger.
    print_section("5. REAL API LEDGER VERIFICATION")

    final_ledger = requests.get(
        f"{API_URL}/ledger",
        timeout=5
    ).json()

    print("[+] Initial ledger:", json.dumps(initial_ledger))
    print("[+] Final ledger:", json.dumps(final_ledger))

    print_section("DEMONSTRATION SUMMARY")

    print(f"[+] Client intended to transfer ${amount} to {RECIPIENT}.")
    print("[+] The proxy intercepted the encrypted communication.")
    print("[+] The proxy demonstrated public-key substitution.")
    print("[+] The real API processed the resulting request.")
    print("[!] Fingerprint pinning was disabled for this attack.")

    print("\nThis demonstrates why server identity verification matters.")


if __name__ == "__main__":
    main()
