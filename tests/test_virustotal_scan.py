"""Scan-on-404 tests with FAKE answers: no internet, no waiting, no quota."""
import os
import sys
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic import virustotal as vt


def resp(status, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = data if data is not None else {}
    return r


SUBMIT_OK = resp(200, {"data": {"id": "u-abc123"}})


def analysis(status, stats=None):
    attrs = {"status": status}
    if stats is not None:
        attrs["stats"] = stats
    return resp(200, {"data": {"attributes": attrs}})


STATS = {"malicious": 4, "suspicious": 1, "harmless": 60, "undetected": 10, "timeout": 0}


def run_scan(post, gets):
    waits = []
    with patch("logic.virustotal.requests.post", side_effect=post if isinstance(post, Exception) else None,
               return_value=None if isinstance(post, Exception) else post), \
         patch("logic.virustotal.requests.get", side_effect=gets):
        result = vt._scan("https://x.top/a", "KEY", sleep=waits.append)
    return result, waits


def test_scan_completes_on_second_check():
    result, waits = run_scan(SUBMIT_OK, [analysis("queued"), analysis("completed", STATS)])
    assert result.status == "found" and result.fresh_scan
    assert (result.malicious, result.suspicious) == (4, 1)
    assert waits == [8, 6]


def test_scan_completes_on_first_check():
    result, waits = run_scan(SUBMIT_OK, [analysis("completed", STATS)])
    assert result.status == "found" and waits == [8]


def test_scan_still_running_is_pending_not_safe():
    result, waits = run_scan(SUBMIT_OK, [analysis("queued"), analysis("in-progress")])
    assert result.status == "pending" and result.fresh_scan
    assert result.malicious == 0 and waits == [8, 6]


def test_submit_errors():
    assert run_scan(resp(429), [])[0].status == "rate_limited"
    assert run_scan(resp(403), [])[0].status == "auth_error"
    assert run_scan(resp(500), [])[0].status == "server_error"
    assert run_scan(requests.exceptions.Timeout(), [])[0].status == "network_error"
    assert run_scan(resp(200, {"unexpected": 1}), [])[0].status == "server_error"


def test_poll_errors_stop_the_scan():
    assert run_scan(SUBMIT_OK, [resp(429)])[0].status == "rate_limited"
    assert run_scan(SUBMIT_OK, [requests.exceptions.ConnectionError()])[0].status == "network_error"
    assert run_scan(SUBMIT_OK, [resp(200, {"data": {"attributes": {"status": "completed"}}})])[0].status == "server_error"


def test_submit_sends_only_the_url_as_form_data():
    with patch("logic.virustotal.requests.post", return_value=SUBMIT_OK) as post, \
         patch("logic.virustotal.requests.get", return_value=analysis("completed", STATS)):
        vt._scan("https://x.top/a", "KEY", sleep=lambda s: None)
    assert post.call_args.kwargs["data"] == {"url": "https://x.top/a"}
    assert post.call_args.kwargs["timeout"] == vt.TIMEOUT_SECONDS


def test_private_parts_are_removed_before_publishing():
    assert vt._strip_private_parts("http://user:pw@Example.com:8080/a/b?token=SECRET#frag") == "http://example.com:8080/a/b"
    assert vt._strip_private_parts("https://x.top/pay?id=123456") == "https://x.top/pay"
    assert vt._strip_private_parts("https://x.top") == "https://x.top"
    assert vt._strip_private_parts("http://[2001:db8::1]/x?a=1") == "http://[2001:db8::1]/x"


def test_check_with_scan_only_scans_unknown_links():
    unknown, found = vt.VTResult("unknown"), vt.VTResult("found", harmless=50)
    scanned = vt.VTResult("found", malicious=3, fresh_scan=True)

    with patch("logic.virustotal.check_url", return_value=found), \
         patch("logic.virustotal.scan_url", return_value=scanned) as scan:
        assert vt.check_url_with_scan("https://a.com", "K") == found
        scan.assert_not_called()

    with patch("logic.virustotal.check_url", return_value=unknown), \
         patch("logic.virustotal.scan_url", return_value=scanned) as scan:
        assert vt.check_url_with_scan("https://a.com", "K") == scanned
        scan.assert_called_once()

    with patch("logic.virustotal.check_url", return_value=unknown), \
         patch("logic.virustotal.scan_url", return_value=scanned) as scan:
        assert vt.check_url_with_scan("https://a.com", "K", allow_scan=False) == unknown
        scan.assert_not_called()


def test_errors_from_lookup_are_never_scanned():
    with patch("logic.virustotal.check_url", return_value=vt.VTResult("rate_limited")), \
         patch("logic.virustotal.scan_url") as scan:
        assert vt.check_url_with_scan("https://a.com", "K").status == "rate_limited"
        scan.assert_not_called()
