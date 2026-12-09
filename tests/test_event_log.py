from secureapi.event_log import EventLog


def test_record_and_counts():
    log = EventLog()
    log.record("REQUEST_ACCEPTED", "OK", "hello")
    log.record("REPLAY_DETECTED", "REJECTED", "Request ID already used")
    counts = log.counts()
    assert counts == {"total": 2, "ok": 1, "rejected": 1}


def test_rejected_filters_only_rejected_events():
    log = EventLog()
    log.record("REQUEST_ACCEPTED", "OK")
    log.record("TAG_INVALID", "REJECTED", "bad tag")
    rejected = log.rejected()
    assert len(rejected) == 1
    assert rejected[0]["event_type"] == "TAG_INVALID"


def test_entries_have_a_timestamp():
    log = EventLog()
    log.record("REQUEST_ACCEPTED", "OK")
    assert "time" in log.all()[0]


def test_oldest_events_are_dropped_once_full():
    log = EventLog(max_events=3)
    for i in range(5):
        log.record("REQUEST_ACCEPTED", "OK", str(i))
    kept = [e["detail"] for e in log.all()]
    assert kept == ["2", "3", "4"]


def test_clear_empties_the_log():
    log = EventLog()
    log.record("REQUEST_ACCEPTED", "OK")
    log.clear()
    assert log.all() == []