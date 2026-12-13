"""
guard.py - simple protection against someone hammering the app.

Per visitor (browser session): a short cooldown between checks and a maximum
per hour. A bot can open new sessions, which is why budget.py also protects the
whole app. Pure functions, no Streamlit needed (easy to test).
"""
import math

COOLDOWN_SECONDS = 8
MAX_CHECKS_PER_HOUR = 20
MAX_INPUT_CHARS = 2000        # longer pasted text is cut


def check_rate(state, now, cooldown=COOLDOWN_SECONDS, max_per_hour=MAX_CHECKS_PER_HOUR):
    """state: a dict-like (st.session_state). now: time in seconds.
    Returns (allowed, wait_seconds, reason) with reason "", "cooldown" or "hourly".
    When allowed, this check is recorded."""
    history = [ts for ts in state.get("check_times", []) if now - ts < 3600]

    if history and now - history[-1] < cooldown:
        return False, max(1, math.ceil(cooldown - (now - history[-1]))), "cooldown"
    if len(history) >= max_per_hour:
        return False, max(1, math.ceil(3600 - (now - history[0]))), "hourly"

    history.append(now)
    state["check_times"] = history
    return True, 0, ""
