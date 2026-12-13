import os
import sys
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic import virustotal as vt
from logic.budget import DailyBudget


class FakeClock:
    def __init__(self, day=1):
        self.day = day

    def __call__(self):
        return datetime(2026, 12, self.day, 12, 0, tzinfo=timezone.utc)


def test_counts_and_limits():
    b = DailyBudget(limit=10, scan_stop_at=6, clock=FakeClock())
    assert b.can_lookup() and b.can_scan()
    b.record(6)
    assert b.can_lookup() and not b.can_scan()      # scans stop first
    b.record(4)
    assert not b.can_lookup()                       # then everything stops


def test_scan_needs_room_for_all_three_requests():
    b = DailyBudget(limit=10, scan_stop_at=100, clock=FakeClock())
    b.record(8)
    assert not b.can_scan()                         # 8 + 3 > 10
    assert b.can_lookup()


def test_counter_resets_on_a_new_day():
    clock = FakeClock(day=1)
    b = DailyBudget(limit=2, scan_stop_at=1, clock=clock)
    b.record(2)
    assert not b.can_lookup()
    clock.day = 2
    assert b.can_lookup() and b.used() == 0


def test_when_budget_is_used_up_nothing_is_sent_to_virustotal():
    b = DailyBudget(limit=2, scan_stop_at=1, clock=FakeClock())
    b.record(2)
    with patch.object(vt, "BUDGET", b), patch("logic.virustotal.requests.get") as get, \
         patch("logic.virustotal.requests.post") as post:
        result = vt.check_url("https://x-budget-test.com", "KEY")
    assert result.status == "daily_limit"
    get.assert_not_called()
    post.assert_not_called()


def test_every_real_request_is_counted():
    b = DailyBudget(limit=100, scan_stop_at=100, clock=FakeClock())
    from unittest.mock import MagicMock
    resp = MagicMock()
    resp.status_code = 404
    with patch.object(vt, "BUDGET", b), patch("logic.virustotal.requests.get", return_value=resp):
        vt._fetch("https://x.com", "KEY")
    assert b.used() == 1


def test_no_new_scan_when_only_lookups_are_left():
    b = DailyBudget(limit=100, scan_stop_at=5, clock=FakeClock())
    b.record(10)
    unknown = vt.VTResult("unknown")
    with patch.object(vt, "BUDGET", b), patch("logic.virustotal.check_url", return_value=unknown), \
         patch("logic.virustotal.scan_url") as scan:
        assert vt.check_url_with_scan("https://x.com", "K").status == "unknown"
        scan.assert_not_called()
