
from dataclasses import dataclass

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
