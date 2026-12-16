"""Expired timestamp attack: a correctly encrypted request stamped too long ago."""

import time

from attacks.common import MESSAGE, AttackResult, _result


def run(client) -> AttackResult:
    payload = client.build_request(MESSAGE, timestamp=int(time.time()) - 120)
    response = client.send_request(payload)
    return _result(
        "Expired timestamp", "Timestamp window", response, 400, "Request expired"
    )
