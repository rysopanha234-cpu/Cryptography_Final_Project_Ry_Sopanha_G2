import threading

START_BALANCE = 1000


class Ledger:
    def __init__(self, balance: int = START_BALANCE):
        self._lock = threading.Lock()
        self.start_balance = balance
        self.balance = balance
        self.records = []

    def transfer(self, to, amount) -> int:
        if not isinstance(to, str) or not to.strip():
            raise ValueError("Invalid recipient")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
            raise ValueError("Invalid amount")
        with self._lock:
            if amount > self.balance:
                raise ValueError("Insufficient funds")
            self.balance -= amount
            self.records.append({"to": to, "amount": amount})
            return self.balance

    def snapshot(self) -> dict:
        with self._lock:
            return {"balance": self.balance, "records": list(self.records)}

    def reset(self) -> None:
        with self._lock:
            self.balance = self.start_balance
            self.records = []