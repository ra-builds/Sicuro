"""
domain_analysis.py - Phase C2 (part 1): looks at the DOMAIN of a link.

It reports SIGNALS only. The final verdict (red/yellow/green) is made in C4.

Main ideas:
- "Official" means the host IS the official domain or a subdomain of it
  (www.poste.it, area.poste.it). We compare the END of the host, so
  "poste.it.hacker.com" is NOT official (the trick scammers use).
- A "brand lookalike" is a domain that uses a brand name (or a typo of it,
  like "paypa1") but is not the official domain.
- tldextract tells us the real registered domain ("hacker.com" for
  "poste.it.hacker.com"), which we need for the age check in rdap.py.
"""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Official domains of the brands we know. Extend this list over time and
# double-check each domain yourself before adding it.
# ---------------------------------------------------------------------------
OFFICIAL_DOMAINS = {
    "Poste Italiane": {"poste.it", "postepay.it", "posteitaliane.it"},
    "INPS": {"inps.it"},
    "Agenzia delle Entrate": {"agenziaentrate.gov.it", "agenziaentrateriscossione.gov.it"},
    "Intesa Sanpaolo": {"intesasanpaolo.com"},
    "UniCredit": {"unicredit.it"},
    "Banco BPM": {"bancobpm.it"},
    "BRT": {"brt.it"},
    "GLS": {"gls-italy.com"},
    "DHL": {"dhl.com", "dhl.it"},
    "SDA": {"sda.it"},
    "Telepass": {"telepass.com"},
    "ENEL": {"enel.it", "enel.com"},
    "Netflix": {"netflix.com"},
    "PayPal": {"paypal.com", "paypal.it"},
    "Amazon": {"amazon.it", "amazon.com", "amazon.de", "amazon.fr", "amazon.es", "amazon.co.uk"},
    "Vinted": {"vinted.it", "vinted.com"},
    "Fastweb": {"fastweb.it"},
    "Esselunga": {"esselunga.it"},
    "Royal Mail": {"royalmail.com"},
    "Polizia": {"poliziadistato.it", "commissariatodips.it"},
}

# Words that a fake domain may use to imitate a brand.
BRAND_KEYWORDS = {
    "Poste Italiane": ("poste", "postepay", "posteitaliane"),
    "INPS": ("inps",),
    "Agenzia delle Entrate": ("agenziaentrate", "agenziaentrateriscossione"),
    "Intesa Sanpaolo": ("intesa", "intesasanpaolo"),
    "UniCredit": ("unicredit",),
    "Banco BPM": ("bancobpm",),
    "BRT": ("brt",),
    "GLS": ("gls",),
    "DHL": ("dhl",),
    "SDA": ("sda",),
    "Telepass": ("telepass",),
    "ENEL": ("enel",),
    "Netflix": ("netflix",),
    "PayPal": ("paypal",),
    "Amazon": ("amazon",),
    "Vinted": ("vinted",),
    "Fastweb": ("fastweb",),
    "Esselunga": ("esselunga",),
    "Royal Mail": ("royalmail",),
    "Polizia": ("polizia", "poliziadistato"),
}

# Short or common words: only an EXACT match counts (so "imposte" or "intera"
# are not mistaken for "poste" or "intesa").
EXACT_ONLY = {"poste", "inps", "brt", "gls", "dhl", "sda", "enel", "polizia", "intesa"}

# Endings that are very often used by scam sites (a WEAK signal alone).
SUSPICIOUS_TLDS = {
    "top", "xyz", "icu", "click", "cfd", "sbs", "vip", "buzz", "rest", "cam",
    "monster", "quest", "bond", "lol", "loan", "men", "wang", "win", "bid",
    "party", "date", "trade", "download", "review", "stream",
    "tk", "ml", "ga", "cf", "gq", "pw",
}

# Signals that are strong on their own / weak on their own
STRONG_FLAGS = ("ip_address", "official_domain_trick", "brand_lookalike", "userinfo", "punycode")
WEAK_FLAGS = ("suspicious_tld", "many_hyphens", "deep_subdomains", "no_https")

_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s"})


@dataclass(frozen=True)
class DomainSignals:
    host: str
    registered_domain: str      # e.g. "hacker.com" (what we look up in RDAP)
    suffix: str                 # e.g. "com", "co.uk"
    is_ip: bool
    is_shortener: bool
    is_official: bool           # True only if the host really belongs to a known brand
    official_brand: str         # brand name, or "" if not official
    brand_lookalike: tuple      # brands this domain imitates (not official)
    fake_official_domains: tuple  # official domains hidden inside a foreign host
    flags: tuple                # all flag names that fired, e.g. ("brand_lookalike", "suspicious_tld")

    def has(self, flag: str) -> bool:
        return flag in self.flags

    @property
    def strong_count(self) -> int:
        return sum(1 for f in self.flags if f in STRONG_FLAGS)

    @property
    def weak_count(self) -> int:
        return sum(1 for f in self.flags if f in WEAK_FLAGS)

    @property
    def suspicious(self) -> bool:
        """Domain alone looks suspicious: 1 strong flag, or 2+ weak flags."""
        return self.strong_count >= 1 or self.weak_count >= 2


# ---------------------------------------------------------------------------
# tldextract wrapper (separate function so tests can replace it)
# ---------------------------------------------------------------------------
_extractor = None


def _split_host(host: str):
    """Return (subdomain, domain, suffix) using the Public Suffix List.
    suffix_list_urls=() -> never downloads anything, uses the list bundled
    inside the tldextract package (fast, offline, predictable)."""
    global _extractor
    if _extractor is None:
        import tldextract
        _extractor = tldextract.TLDExtract(suffix_list_urls=())
    e = _extractor(host)
    return e.subdomain, e.domain, e.suffix


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _within_one_edit(a: str, b: str) -> bool:
    """True if a and b differ by at most one insert/delete/substitute."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) <= 1
    if len(a) > len(b):
        a, b = b, a            # a is the shorter one
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def _official_brand(host: str) -> str:
    for brand, domains in OFFICIAL_DOMAINS.items():
        for d in domains:
            if host == d or host.endswith("." + d):
                return brand
    return ""


def _fake_official_domains(host: str) -> tuple:
    """Official domains written INSIDE a host that is not theirs:
    poste.it.hacker.com  ->  ("poste.it",)"""
    padded = "." + host + "."
    found = []
    for domains in OFFICIAL_DOMAINS.values():
        for d in domains:
            if ("." + d + ".") in padded and host != d and not host.endswith("." + d):
                found.append(d)
    return tuple(sorted(set(found)))


def _brand_lookalikes(host: str) -> tuple:
    tokens = [t for t in re.split(r"[.\-_]+", host) if t]
    found = []
    for brand, variants in BRAND_KEYWORDS.items():
        hit = False
        for tok in tokens:
            t = tok.translate(_LEET)
            for v in variants:
                if t == v:
                    hit = True
                elif v not in EXACT_ONLY and len(v) >= 6 and (t.startswith(v) or t.endswith(v)):
                    hit = True
                elif v not in EXACT_ONLY and len(v) >= 8 and _within_one_edit(t, v):
                    hit = True
                if hit:
                    break
            if hit:
                break
        if hit:
            found.append(brand)
    return tuple(found)


# ---------------------------------------------------------------------------
# main function
# ---------------------------------------------------------------------------
def analyze_domain(link) -> DomainSignals:
    """`link` is a logic.extractor.Link (needs .url, .host, .is_shortener)."""
    host = link.host.lower()
    is_ip = _is_ip(host)

    if is_ip:
        sub, dom, suffix, registered = "", host, "", host
    else:
        sub, dom, suffix = _split_host(host)
        registered = f"{dom}.{suffix}" if dom and suffix else host

    official_brand = "" if is_ip else _official_brand(host)
    is_official = bool(official_brand)

    fake_official = () if (is_ip or is_official) else _fake_official_domains(host)
    lookalike = () if (is_ip or is_official) else _brand_lookalikes(host)

    parsed = urlparse(link.url)
    flags = []
    if is_ip:
        flags.append("ip_address")
    if fake_official:
        flags.append("official_domain_trick")
    if lookalike:
        flags.append("brand_lookalike")
    if "@" in parsed.netloc:
        flags.append("userinfo")
    if "xn--" in host:
        flags.append("punycode")

    tld = suffix.rsplit(".", 1)[-1] if suffix else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append("suspicious_tld")
    label = dom or host
    if label.count("-") >= 3:
        flags.append("many_hyphens")
    if sub and len(sub.split(".")) >= 3:
        flags.append("deep_subdomains")
    if link.url.lower().startswith("http://"):
        flags.append("no_https")

    return DomainSignals(
        host=host, registered_domain=registered, suffix=suffix, is_ip=is_ip,
        is_shortener=link.is_shortener, is_official=is_official,
        official_brand=official_brand, brand_lookalike=lookalike,
        fake_official_domains=fake_official, flags=tuple(flags),
    )