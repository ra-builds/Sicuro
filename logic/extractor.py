"""
extractor.py - finds links inside a pasted message.

Rules:
- Finds links WITH http(s):// and links WITHOUT it (e.g. "bit.ly/xyz").
- Links without http(s):// are only accepted if they end in a known TLD
  (so "10.30", "e.g.", "foto.jpg" or "mario@gmail.com" are NOT links).
- Removes punctuation stuck to the link: "(http://a.com)." -> "http://a.com"
- Flags URL shorteners (the real destination is hidden).
- Removes duplicates.
"""
import re
from dataclasses import dataclass
from urllib.parse import urlparse

# We only check this many links per message (VirusTotal free key = 4 lookups/min).
MAX_LINKS = 3

# Endings we accept for links written WITHOUT http(s)://
KNOWN_TLDS = {
    # classic
    "com", "net", "org", "info", "biz", "edu", "gov", "eu",
    # countries
    "it", "de", "fr", "es", "uk", "nl", "be", "ch", "at", "pt", "ro", "pl",
    "ru", "cn", "us", "ca", "au", "br", "in", "jp", "kr", "tr", "ua", "gr",
    "su", "tk", "ml", "ga", "cf", "gq", "cc", "ws", "to", "ly", "gl", "gd",
    "co", "me", "tv", "io", "ee", "pw",
    # new endings often used in scams
    "top", "xyz", "icu", "click", "online", "site", "shop", "store", "live",
    "link", "app", "dev", "vip", "club", "work", "support", "help", "buzz",
    "rest", "cfd", "sbs", "lol", "cloud", "page", "today", "world", "life",
    "fun", "space", "website", "tech", "services", "center", "email", "bond",
    "quest", "one", "pro", "mobi", "digital", "news", "direct", "finance",
    "bank", "money", "pay", "download", "review", "stream", "win", "bid",
    "trade", "date", "party", "loan", "men", "wang", "cam", "monster",
}

# URL shorteners: the real destination is hidden.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "buff.ly", "rb.gy", "t.ly",
    "s.id", "lnkd.in", "v.gd", "shorte.st", "bl.ink", "clck.ru",
}

# 1st alternative: anything starting with http:// or https://
# 2nd alternative: bare "domain.tld/optional/path"
_PATTERN = re.compile(
    r"(?P<full>https?://[^\s<>\"']+)"
    r"|(?P<bare>\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{1,5})?(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)

_LEADING_JUNK = "([{<\"'"
_TRAILING_JUNK = ".,;:!?)]}>\"'"


@dataclass(frozen=True)
class Link:
    original: str       # exactly what we found in the text
    url: str            # normalized URL (always starts with http:// or https://)
    host: str           # e.g. "bit.ly"
    is_shortener: bool  # True if the destination is hidden


def _is_shortener(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in SHORTENERS)


def extract_links(text: str) -> list:
    """Return all different links found in `text` (in order of appearance)."""
    links = []
    seen = set()

    for m in _PATTERN.finditer(text or ""):
        raw = m.group(0)

        # Skip email addresses: "mario@gmail.com" -> "gmail.com" comes right after "@"
        if m.group("bare") and m.start() > 0 and text[m.start() - 1] == "@":
            continue

        cleaned = raw.lstrip(_LEADING_JUNK).rstrip(_TRAILING_JUNK)
        if not cleaned:
            continue

        has_scheme = cleaned.lower().startswith(("http://", "https://"))
        url = cleaned if has_scheme else "https://" + cleaned

        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            continue
        if not host or "." not in host:
            continue

        # FIX: Check if it's a shortener FIRST, then do the TLD check
        is_short = _is_shortener(host)
        
        # Links without a scheme must end in a known TLD, UNLESS it's a known shortener
        if not has_scheme and not is_short and host.rsplit(".", 1)[-1] not in KNOWN_TLDS:
            continue

        key = url.lower()
        if key in seen:
            continue
        seen.add(key)

        links.append(Link(original=cleaned, url=url, host=host,
                          is_shortener=is_short))
    return links