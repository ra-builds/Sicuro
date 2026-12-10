"""RDAP tests with FAKE answers: no internet needed."""
import os
import sys
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic import rdap

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def resp(status, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = data if data is not None else {}
    return r


def age(response=None, error=None):
    with patch("logic.rdap.requests.get", return_value=response, side_effect=error):
        return rdap._fetch_age("example.com", now=NOW)


def events(date):
    return {"events": [{"eventAction": "last changed", "eventDate": "2026-12-01T00:00:00Z"},
                       {"eventAction": "registration", "eventDate": date}]}


def test_new_domain():
    r = age(resp(200, events("2026-11-30T10:00:00Z")))
    assert r.status == "ok" and r.days == 9 and r.is_new is True


def test_old_domain():
    r = age(resp(200, events("2019-05-01T00:00:00Z")))
    assert r.status == "ok" and r.days > 365 and r.is_new is False


def test_exactly_30_days_is_not_new():
    r = age(resp(200, events("2026-11-10T00:00:00Z")))    # 30 days before NOW
    assert r.days == 30 and r.is_new is False


def test_not_found_is_unknown_not_old():
    r = age(resp(404))
    assert r.status == "unknown" and r.is_new is None


def test_no_registration_event_is_unknown():
    r = age(resp(200, {"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}]}))
    assert r.status == "unknown" and r.is_new is None


def test_service_problems_are_errors_not_old():
    assert age(resp(429)).status == "error"
    assert age(resp(500)).status == "error"
    assert age(error=requests.exceptions.Timeout()).status == "error"
    assert age(error=requests.exceptions.ConnectionError()).status == "error"
    assert age(resp(200, {"events": [{"eventAction": "registration", "eventDate": "not-a-date"}]})).status == "error"
    assert age(resp(500)).is_new is None


def test_timeout_is_set():
    with patch("logic.rdap.requests.get", return_value=resp(404)) as g:
        rdap._fetch_age("example.com", now=NOW)
    assert g.call_args.kwargs["timeout"] == rdap.TIMEOUT_SECONDS

def test_real_registry_date_formats():
    for s in ["2014-03-20T12:59:17.0Z", "2013-09-16T14:21:26.648Z", "1997-09-15T04:00:00Z"]:
        assert rdap._days_since(s, NOW) > 4000
    assert rdap._days_since("2026-11-30T10:00:00+01:00", NOW) == 9
