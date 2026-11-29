import pytest

from secureapi.replay import ExpiredRequest, ReplayDetected, ReplayProtector

NOW = 1_000_000


def test_fresh_request_is_accepted():
    ReplayProtector().check("s1", "r1", NOW, now=NOW)


def test_same_request_id_is_rejected():
    protector = ReplayProtector()
    protector.check("s1", "r1", NOW, now=NOW)
    with pytest.raises(ReplayDetected):
        protector.check("s1", "r1", NOW, now=NOW + 1)


def test_old_timestamp_is_rejected():
    with pytest.raises(ExpiredRequest):
        ReplayProtector().check("s1", "r1", NOW - 31, now=NOW)


def test_future_timestamp_is_rejected():
    with pytest.raises(ExpiredRequest):
        ReplayProtector().check("s1", "r1", NOW + 10, now=NOW)


def test_same_id_in_different_session_is_allowed():
    protector = ReplayProtector()
    protector.check("s1", "r1", NOW, now=NOW)
    protector.check("s2", "r1", NOW, now=NOW)


def test_old_ids_are_forgotten():
    protector = ReplayProtector()
    protector.check("s1", "r1", NOW, now=NOW)
    protector.check("s1", "r2", NOW + 60, now=NOW + 60)
    assert len(protector._seen) == 1