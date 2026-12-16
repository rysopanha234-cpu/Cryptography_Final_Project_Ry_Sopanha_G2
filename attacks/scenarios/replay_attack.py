"""Replay attack: send one valid request twice."""

from attacks.common import MESSAGE, AttackResult, _result


def run(client) -> AttackResult:
    payload = client.build_request(MESSAGE)
    client.send_request(payload).raise_for_status()
    second = client.send_request(payload)
    return _result("Replay attack", "Unique request ID", second, 409, "Replay detected")
