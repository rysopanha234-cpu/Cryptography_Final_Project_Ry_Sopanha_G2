from fastapi.testclient import TestClient

from secureapi.client import SecureClient
from secureapi.server import app, ledger, replay, sessions


def test_debug_reset_clears_ledger_sessions_and_replay():
    client = SecureClient(base_url="", http=TestClient(app))
    client.connect()
    client.transfer("Dara", 10)
    assert ledger.snapshot()["balance"] < 1000
    assert sessions

    response = TestClient(app).post("/debug/reset")
    assert response.status_code == 200
    assert ledger.snapshot()["balance"] == 1000
    assert ledger.snapshot()["records"] == []
    assert sessions == {}
    assert replay._seen == {}