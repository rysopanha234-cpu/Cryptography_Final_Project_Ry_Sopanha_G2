import pytest
from fastapi.testclient import TestClient

from attacks.attacker import (
    _result,
    expired_timestamp_attack,
    replay_attack,
    run_all,
    tampering_attack,
    wrong_key_attack,
)
from secureapi.client import SecureClient
from secureapi.server import app


@pytest.fixture
def client():
    secure_client = SecureClient(base_url="", http=TestClient(app))
    secure_client.connect()
    return secure_client


class FakeAcceptedResponse:
    status_code = 200

    def json(self):
        return {}


def test_replay_attack_is_rejected(client):
    assert replay_attack(client).rejected


def test_tampering_attack_is_rejected(client):
    assert tampering_attack(client).rejected


def test_expired_timestamp_attack_is_rejected(client):
    assert expired_timestamp_attack(client).rejected


def test_wrong_key_attack_is_rejected(client):
    assert wrong_key_attack(client).rejected


def test_run_all_rejects_every_attack(client):
    results = run_all(client)
    assert len(results) == 4
    assert all(result.rejected for result in results)


def test_accepted_request_is_not_reported_as_rejected():
    result = _result("x", "y", FakeAcceptedResponse(), 409, "Replay detected")
    assert not result.rejected