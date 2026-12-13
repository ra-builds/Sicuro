"""
budget.py - protects the free VirusTotal quota (500 requests per day).

Every REAL request to VirusTotal is counted here. When the day's budget is
nearly used up we stop starting live scans (3 requests each), and when it is
used up we stop asking VirusTotal at all and show a friendly message. Results
that are already cached cost nothing and keep working.

The counter lives in memory: it resets when the app restarts and at UTC
midnight. That is good enough for a beta.
"""
import threading
from datetime import datetime, timezone

DAILY_LIMIT = 450        # VirusTotal free key allows 500/day: keep a safety margin
SCAN_STOP_AT = 350       # from here on, do not start new live scans
SCAN_COST = 3            # a live scan = 1 submit + up to 2 checks


class DailyBudget:
    def __init__(self, limit=DAILY_LIMIT, scan_stop_at=SCAN_STOP_AT, clock=None):
        self.limit = limit
        self.scan_stop_at = scan_stop_at
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._day = None
        self._used = 0

    def _roll_day(self):
        today = self._clock().date()
        if today != self._day:
            self._day, self._used = today, 0

    def used(self) -> int:
        with self._lock:
            self._roll_day()
            return self._used

    def record(self, n: int = 1) -> None:
        with self._lock:
            self._roll_day()
            self._used += n

    def can_lookup(self) -> bool:
        return self.used() < self.limit

    def can_scan(self) -> bool:
        used = self.used()
        return used < self.scan_stop_at and used + SCAN_COST <= self.limit


BUDGET = DailyBudget()
