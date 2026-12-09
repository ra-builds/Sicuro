"""
virustotal.py - asks VirusTotal about ONE link.

- Never crashes: every problem becomes a status in VTResult.
- Timeout of 10 seconds on every request.
- Caching: ONLY successful answers are remembered (for 1 hour).
  Errors (429, 500, timeouts) and "unknown" are NEVER cached.
"""
import base64
from dataclasses import dataclass

import requests
import streamlit as st

VT_URL = "https://www.virustotal.com/api/v3/urls/"
TIMEOUT_SECONDS = 10
CACHE_TTL_SECONDS = 3600  # 1 hour


@dataclass(frozen=True)
class VTResult:
    # status is one of:
    #   found | unknown | rate_limited | auth_error | server_error | network_error
    status: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


class _DoNotCache(Exception):
    """Raised inside the cached function so Streamlit does NOT store the result."""
    def __init__(self, result):
        super().__init__(result.status)
        self.result = result


def _url_id(url: str) -> str:
    # VirusTotal wants the URL in base64 (URL-safe) without "=" padding
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def _fetch(url: str, api_key: str) -> VTResult:
    headers = {"accept": "application/json", "x-apikey": api_key}
    try:
        r = requests.get(VT_URL + _url_id(url), headers=headers,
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
    if r.status_code == 429:
        return VTResult("rate_limited")
    if r.status_code in (401, 403):
        return VTResult("auth_error")
    return VTResult("server_error")


# `_api_key` starts with "_" so Streamlit does not use it as part of the cache key.
@st.cache_data(ttl=CACHE_TTL_SECONDS, show_spinner=False)
def _cached_found(url: str, _api_key: str) -> VTResult:
    result = _fetch(url, _api_key)
    if result.status != "found":
        raise _DoNotCache(result)  # exceptions are not cached
    return result


def check_url(url: str, api_key: str) -> VTResult:
    """Public function used by the app."""
    try:
        return _cached_found(url, api_key)
    except _DoNotCache as e:
        return e.result
