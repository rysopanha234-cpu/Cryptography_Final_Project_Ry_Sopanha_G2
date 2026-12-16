"""Tampering attack: flip one byte of a valid request's ciphertext."""

from secureapi.protocol import b64d, b64e
from attacks.common import MESSAGE, AttackResult, _result


def run(client) -> AttackResult:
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
