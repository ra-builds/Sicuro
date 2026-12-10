"""
rdap.py - Phase C2 (part 2): how OLD is a domain? (RDAP = modern WHOIS)

- Only the registered domain name (e.g. "hacker.com") is sent. Never the
  full link and never the message.
- Never crashes. Result status:
    "ok"      -> we know the age
    "unknown" -> the registry has no data / does not support this ending
    "error"   -> timeout or service problem
  UNKNOWN or ERROR NEVER means "old domain". The scoring engine treats
  them as "age unknown" (yellow), never as safe.
- Only successful answers are cached (24 hours).
"""
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import requests
import streamlit as st

RDAP_URL = "https://rdap.org/domain/"
TIMEOUT_SECONDS = 6
CACHE_TTL_SECONDS = 24 * 3600
NEW_DOMAIN_DAYS = 30


@dataclass(frozen=True)
class AgeResult:
    status: str                 # ok | unknown | error
    days: Optional[int] = None  # age in days (only when status == "ok")

    @property
    def is_new(self) -> Optional[bool]:
        """True = younger than 30 days, False = older, None = we do not know."""
        if self.status != "ok" or self.days is None:
            return None
        return self.days < NEW_DOMAIN_DAYS


class _DoNotCache(Exception):
    def __init__(self, result):
        super().__init__(result.status)
        self.result = result


def _registration_date(data: dict) -> Optional[str]:
    for ev in data.get("events", []) or []:
        if str(ev.get("eventAction", "")).lower() == "registration":
            return ev.get("eventDate")
    return None


def _days_since(date_str: str, now: datetime) -> int:
    s = date_str.strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d+)(?=[+-]\d\d:\d\d$|$)", "", s)   # drop ".0" / ".648" (fraction of a second)
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return max((now - d).days, 0)


def _fetch_age(domain: str, now: Optional[datetime] = None) -> AgeResult:
    now = now or datetime.now(timezone.utc)
    try:
        r = requests.get(RDAP_URL + domain, timeout=TIMEOUT_SECONDS,
                         headers={"accept": "application/rdap+json"})
    except requests.exceptions.RequestException:
        return AgeResult("error")

    if r.status_code == 404:
        return AgeResult("unknown")
    if r.status_code != 200:
        return AgeResult("error")
    try:
        date_str = _registration_date(r.json())
        if not date_str:
            return AgeResult("unknown")
        return AgeResult("ok", days=_days_since(date_str, now))
    except (ValueError, TypeError, AttributeError):
        return AgeResult("error")


@st.cache_data(ttl=CACHE_TTL_SECONDS, show_spinner=False)
def _cached_age(domain: str) -> AgeResult:
    result = _fetch_age(domain)
    if result.status != "ok":
        raise _DoNotCache(result)      # unknown / error are NOT cached
    return result


def domain_age(domain: str) -> AgeResult:
    """Public function used by the app."""
    try:
        return _cached_age(domain)
    except _DoNotCache as e:
        return e.result