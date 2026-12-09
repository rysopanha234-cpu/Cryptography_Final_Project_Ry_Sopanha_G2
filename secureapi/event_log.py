import threading
import time

MAX_EVENTS = 200


class EventLog:
    def __init__(self, max_events: int = MAX_EVENTS):
        self._lock = threading.Lock()
        self.max_events = max_events
        self._events = []

    def record(self, event_type: str, status: str, detail: str = "", request_id: str = "") -> None:
        entry = {
            "time": time.time(),
            "event_type": event_type,
            "status": status,
            "detail": detail,
            "request_id": request_id,
        }
        with self._lock:
            self._events.append(entry)
            if len(self._events) > self.max_events:
                self._events.pop(0)

    def all(self) -> list:
        with self._lock:
            return list(self._events)

    def rejected(self) -> list:
        return [e for e in self.all() if e["status"] == "REJECTED"]

    def counts(self) -> dict:
        events = self.all()
        return {
            "total": len(events),
            "ok": sum(1 for e in events if e["status"] == "OK"),
            "rejected": sum(1 for e in events if e["status"] == "REJECTED"),
        }

    def clear(self) -> None:
        with self._lock:
            self._events.clear()