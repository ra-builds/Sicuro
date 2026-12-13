import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic.guard import MAX_INPUT_CHARS, check_rate


def test_first_check_is_allowed_and_recorded():
    state = {}
    assert check_rate(state, 1000.0) == (True, 0, "")
    assert state["check_times"] == [1000.0]


def test_cooldown_blocks_a_quick_second_check():
    state = {}
    check_rate(state, 1000.0)
    allowed, wait, why = check_rate(state, 1003.0)
    assert not allowed and why == "cooldown" and wait == 5
    assert check_rate(state, 1009.0)[0] is True        # after the cooldown it works again


def test_blocked_checks_are_not_recorded():
    state = {}
    check_rate(state, 1000.0)
    check_rate(state, 1001.0)
    assert state["check_times"] == [1000.0]


def test_hourly_limit():
    state = {}
    t = 0.0
    for _ in range(20):
        assert check_rate(state, t)[0] is True
        t += 10
    allowed, wait, why = check_rate(state, t)
    assert not allowed and why == "hourly" and wait > 60
    assert check_rate(state, 3601.0)[0] is True        # the first check is now over an hour old


def test_input_limit_is_sensible():
    assert 500 <= MAX_INPUT_CHARS <= 5000
