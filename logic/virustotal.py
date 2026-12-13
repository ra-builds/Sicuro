"""
virustotal.py - asks VirusTotal about ONE link.

- Never crashes: every problem becomes a status in VTResult.
- Timeout of 10 seconds on every request.
- Caching: ONLY successful answers are remembered (for 1 hour).
  Errors (429, 500, timeouts), "unknown" and "pending" are NEVER cached.
- Phase C3: if VirusTotal has never seen the link (404), we can submit it
  for a live scan, wait a few seconds and read the result.
"""
import base64
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import requests
import streamlit as st

from logic.budget import BUDGET

VT_URL = "https://www.virustotal.com/api/v3/urls/"
VT_SUBMIT_URL = "https://www.virustotal.com/api/v3/urls"
VT_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/"
TIMEOUT_SECONDS = 10
CACHE_TTL_SECONDS = 3600  # 1 hour

# Seconds to wait before each check of a live scan. Max 2 checks, ~14 seconds.
# (A scan costs 3 requests: 1 submit + 2 checks. Free key = 4 requests/minute.)
SCAN_WAITS = (8, 6)


@dataclass(frozen=True)
class VTResult:
    # status is one of:
    #   found | unknown | pending | rate_limited | auth_error | server_error | network_error
    status: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    fresh_scan: bool = False   # True if this result comes from a scan we just started


class _DoNotCache(Exception):
    """Raised inside a cached function so Streamlit does NOT store the result."""
    def __init__(self, result):
        super().__init__(result.status)
        self.result = result


def _url_id(url: str) -> str:
    # VirusTotal wants the URL in base64 (URL-safe) without "=" padding
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def _headers(api_key: str) -> dict:
    return {"accept": "application/json", "x-apikey": api_key}


def _status_from_http(code: int) -> str:
    if code == 429:
        return "rate_limited"
    if code in (401, 403):
        return "auth_error"
    return "server_error"


# ---------------------------------------------------------------------------
# 1) Look up a link VirusTotal may already know
# ---------------------------------------------------------------------------
def _fetch(url: str, api_key: str) -> VTResult:
    BUDGET.record()   # counts against the daily budget
    try:
        r = requests.get(VT_URL + _url_id(url), headers=_headers(api_key),
                         timeout=TIMEOUT_SECONDS)
    except requests.exceptions.RequestException:
        return VTResult("network_error")

    if r.status_code == 200:
        try:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return VTResult(
                "found",
                malicious=int(stats.get("malicious", 0)),
                suspicious=int(stats.get("suspicious", 0)),
                harmless=int(stats.get("harmless", 0)),
                undetected=int(stats.get("undetected", 0)),
            )
        except (ValueError, KeyError, TypeError):
            return VTResult("server_error")
    if r.status_code == 404:
        return VTResult("unknown")
    return VTResult(_status_from_http(r.status_code))


# `_api_key` starts with "_" so Streamlit does not use it as part of the cache key.
@st.cache_data(ttl=CACHE_TTL_SECONDS, show_spinner=False)
def _cached_found(url: str, _api_key: str) -> VTResult:
    if not BUDGET.can_lookup():
        raise _DoNotCache(VTResult("daily_limit"))   # nothing is sent to VirusTotal
    result = _fetch(url, _api_key)
    if result.status != "found":
        raise _DoNotCache(result)  # exceptions are not cached
    return result


def check_url(url: str, api_key: str) -> VTResult:
    """Look up a link (no scan)."""
    try:
        return _cached_found(url, api_key)
    except _DoNotCache as e:
        return e.result


# ---------------------------------------------------------------------------
# 2) Phase C3: submit an unknown link for a live scan
# ---------------------------------------------------------------------------
def _strip_private_parts(url: str) -> str:
    """Before we PUBLISH a link to VirusTotal, remove what can be private:
    the ?query, the #fragment and any user:password@ part."""
    p = urlsplit(url)
    host = p.hostname or ""
    if ":" in host:                      # IPv6 address needs brackets again
        host = f"[{host}]"
    try:
        port = f":{p.port}" if p.port else ""
    except ValueError:
        port = ""
    return urlunsplit((p.scheme, host + port, p.path, "", ""))


def _submit(url: str, api_key: str):
    """Returns (status, analysis_id). status is "ok" or an error status."""
    BUDGET.record()
    try:
        r = requests.post(VT_SUBMIT_URL, headers=_headers(api_key),
                          data={"url": url}, timeout=TIMEOUT_SECONDS)
    except requests.exceptions.RequestException:
        return "network_error", None
    if r.status_code != 200:
        return _status_from_http(r.status_code), None
    try:
        return "ok", r.json()["data"]["id"]
    except (ValueError, KeyError, TypeError):
        return "server_error", None


def _poll(analysis_id: str, api_key: str) -> VTResult:
    """Ask for the scan result. status "pending" means: not finished yet."""
    BUDGET.record()
    try:
        r = requests.get(VT_ANALYSIS_URL + analysis_id, headers=_headers(api_key),
                         timeout=TIMEOUT_SECONDS)
    except requests.exceptions.RequestException:
        return VTResult("network_error")
    if r.status_code != 200:
        return VTResult(_status_from_http(r.status_code))
    try:
        attrs = r.json()["data"]["attributes"]
        if attrs.get("status") != "completed":
            return VTResult("pending", fresh_scan=True)
        stats = attrs["stats"]
        return VTResult(
            "found",
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)),
            undetected=int(stats.get("undetected", 0)),
            fresh_scan=True,
        )
    except (ValueError, KeyError, TypeError):
        return VTResult("server_error")


def _scan(url: str, api_key: str, sleep=time.sleep) -> VTResult:
    """Submit the link, wait, check (up to 2 times). `sleep` can be replaced in tests."""
    status, analysis_id = _submit(url, api_key)
    if status != "ok":
        return VTResult(status)
    for wait in SCAN_WAITS:
        sleep(wait)
        result = _poll(analysis_id, api_key)
        if result.status != "pending":
            return result
    return VTResult("pending", fresh_scan=True)


@st.cache_data(ttl=CACHE_TTL_SECONDS, show_spinner=False)
def _cached_scan(url: str, _api_key: str) -> VTResult:
    if not BUDGET.can_scan():
        raise _DoNotCache(VTResult("unknown"))
    result = _scan(url, _api_key)
    if result.status != "found":
        raise _DoNotCache(result)      # pending / errors are NOT cached
    return result


def scan_url(url: str, api_key: str) -> VTResult:
    """Scan a link (the private parts are removed first). Takes up to ~14 seconds."""
    safe_url = _strip_private_parts(url)
    try:
        return _cached_scan(safe_url, api_key)
    except _DoNotCache as e:
        return e.result


def check_url_with_scan(url: str, api_key: str, allow_scan: bool = True) -> VTResult:
    """Look up the link; if VirusTotal has never seen it, scan it (when allowed)."""
    result = check_url(url, api_key)
    if result.status == "unknown" and allow_scan and BUDGET.can_scan():
        return scan_url(url, api_key)
    return result
