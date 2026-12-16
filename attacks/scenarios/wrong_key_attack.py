"""Wrong key attack: encrypt with a random AES key instead of the real session key."""

import copy

from secureapi.aes_gcm import generate_key
from attacks.common import MESSAGE, AttackResult, _result


def run(client) -> AttackResult:
    attacker = copy.copy(client)
    attacker.request_key = generate_key()
    payload = attacker.build_request(MESSAGE)
    response = client.send_request(payload)
    return _result(
        "Wrong key",
        "AES-GCM authentication tag",
        response,
        400,
        "Authentication failed",
    )
