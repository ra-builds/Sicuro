"""Tests of the VirusTotal client with FAKE responses: no internet, no quota used."""
import os
import sys
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic import virustotal as vt


def fake_response(status, json_data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = json_data if json_data is not None else {}
    return r


def fetch_with(response=None, error=None):
    with patch("logic.virustotal.requests.get", return_value=response, side_effect=error) as g:
        result = vt._fetch("https://example.com", "FAKE_KEY")
    return result, g


def test_found_reads_stats():
    data = {"data": {"attributes": {"last_analysis_stats":
            {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 10}}}}
    result, get = fetch_with(fake_response(200, data))
    assert result.status == "found"
    assert (result.malicious, result.suspicious) == (3, 1)
    assert get.call_args.kwargs["timeout"] == 10      # A3: timeout is always set


def test_unknown_404():
    assert fetch_with(fake_response(404))[0].status == "unknown"


def test_rate_limited_429():
    assert fetch_with(fake_response(429))[0].status == "rate_limited"


def test_auth_errors():
    assert fetch_with(fake_response(401))[0].status == "auth_error"
    assert fetch_with(fake_response(403))[0].status == "auth_error"


def test_server_error_500():
    assert fetch_with(fake_response(500))[0].status == "server_error"


def test_bad_json_is_server_error():
    assert fetch_with(fake_response(200, {"unexpected": 1}))[0].status == "server_error"


def test_timeout_and_connection_errors():
    assert fetch_with(error=requests.exceptions.Timeout())[0].status == "network_error"
    assert fetch_with(error=requests.exceptions.ConnectionError())[0].status == "network_error"