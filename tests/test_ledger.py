import pytest

from secureapi.ledger import Ledger



from datetime import datetime, timezone

def test_transfer_reduces_balance_and_records_it():
    ledger = Ledger(100)
    assert ledger.transfer("Dara", 10) == 90

    snapshot = ledger.snapshot()

    assert snapshot["balance"] == 90
    assert len(snapshot["records"]) == 1

    record = snapshot["records"][0]

    assert record["to"] == "Dara"
    assert record["amount"] == 10

    timestamp = datetime.fromisoformat(record["created_at"])
    assert timestamp.tzinfo == timezone.utc



def test_overdraft_is_refused():
    with pytest.raises(ValueError):
        Ledger(100).transfer("Dara", 101)


@pytest.mark.parametrize("amount", [0, -5, 1.5, "10", True, None])
def test_invalid_amount_is_refused(amount):
    with pytest.raises(ValueError):
        Ledger(100).transfer("Dara", amount)


@pytest.mark.parametrize("recipient", ["", "   ", None, 5])
def test_invalid_recipient_is_refused(recipient):
    with pytest.raises(ValueError):
        Ledger(100).transfer(recipient, 10)


def test_reset_restores_the_start_balance():
    ledger = Ledger(100)
    ledger.transfer("Dara", 10)
    ledger.reset()
    assert ledger.snapshot() == {"balance": 100, "records": []}


def test_snapshot_is_a_copy():
    ledger = Ledger(100)
    ledger.snapshot()["records"].append("junk")
    assert ledger.snapshot()["records"] == []