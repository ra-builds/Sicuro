"""
scoring.py - Phase C4: combines ALL signals into one verdict.

Inputs (all computed elsewhere, this file does no network calls):
  link   : logic.extractor.Link
  vt     : logic.virustotal.VTResult
  domain : logic.domain_analysis.DomainSignals
  age    : logic.rdap.AgeResult      (or None if not looked up)
  text   : logic.text_analysis.TextSignals

Rules are checked TOP TO BOTTOM and the FIRST match wins.
Golden rules:
  * GREEN is rare and must be EARNED. Anything we do not understand is YELLOW.
  * "Unknown" (VirusTotal, domain age, errors) NEVER counts as safe.
  * A scan that found nothing on a brand-new link is not proof of safety.
"""
from dataclasses import dataclass

# ---- thresholds you can tune -------------------------------------------------
NEW_DOMAIN_DAYS = 30        # younger than this  = "new"   (red with other signs)
OLD_DOMAIN_DAYS = 90        # at least this old  = "old"   (needed for green)
VT_RED_DETECTIONS = 2       # this many engines flagging = RED on its own
                            # (set to 1 if you want ANY single detection to be red)

MAX_REASONS_SHOWN = 4      # the screen shows only the most important reasons

REASON_CODES = (
    "vt_flagged", "official_domain", "official_domain_trick", "userinfo", "ip_address",
    "brand_lookalike", "brand_mismatch", "family_trick", "punycode", "suspicious_domain", "no_https", "new_domain",
    "recent_domain", "old_domain", "age_unknown", "pressure", "shortener",
    "vt_unknown", "vt_pending", "vt_error",
)


@dataclass(frozen=True)
class Reason:
    code: str          # one of REASON_CODES (texts live in i18n.py)
    value: str = ""    # number / brand / domain used inside the text


@dataclass(frozen=True)
class Verdict:
    level: str         # "red" | "yellow" | "green"
    rule: str          # which rule decided (for debugging and tests)
    reasons: tuple     # tuple of Reason, most important first


_ORDER = {"green": 0, "yellow": 1, "red": 2}


def worst(verdicts):
    """The most serious verdict of a list (red > yellow > green)."""
    return max(verdicts, key=lambda v: _ORDER[v.level])


def _reasons(vt, domain, age, text, det, brand_mismatch, new, recent, age_ok, pressure):
    """All reasons, MOST IMPORTANT FIRST. The screen shows only the first few
    (see top_reasons)."""
    out = []
    if det >= 1:
        out.append(Reason("vt_flagged", str(det)))
    # If an official name is hidden inside the address, that already says it all,
    # so we do not repeat it with a second "imitates the brand" reason.
    trick = domain.has("official_domain_trick")
    if trick:
        out.append(Reason("official_domain_trick", ", ".join(domain.fake_official_domains)))
    if domain.has("userinfo"):
        out.append(Reason("userinfo"))
    if domain.has("ip_address"):
        out.append(Reason("ip_address"))
    if domain.has("brand_lookalike") and not trick:
        out.append(Reason("brand_lookalike", ", ".join(domain.brand_lookalike)))
    if brand_mismatch and pressure >= 2 and not domain.is_official:
        out.append(Reason("brand_mismatch", ", ".join(text.brands)))
    if text is not None and text.has("family"):
        out.append(Reason("family_trick"))
    if new:
        out.append(Reason("new_domain", str(age.days)))
    elif recent:
        out.append(Reason("recent_domain", str(age.days)))
    if pressure >= 2:
        out.append(Reason("pressure"))
    if domain.is_shortener:
        out.append(Reason("shortener"))
    if domain.has("punycode"):
        out.append(Reason("punycode"))
    if domain.has("suspicious_tld") or domain.has("many_hyphens") or domain.has("deep_subdomains"):
        out.append(Reason("suspicious_domain"))
    if domain.has("no_https"):
        out.append(Reason("no_https"))
    if not age_ok and not domain.is_official and not domain.is_ip:
        out.append(Reason("age_unknown"))
    if vt.status == "unknown":
        out.append(Reason("vt_unknown"))
    elif vt.status == "pending":
        out.append(Reason("vt_pending"))
    elif vt.status in ("rate_limited", "auth_error", "server_error", "network_error", "daily_limit"):
        out.append(Reason("vt_error"))
    return out


def top_reasons(verdict, n=MAX_REASONS_SHOWN):
    """The few most important reasons to show on screen."""
    return tuple(verdict.reasons[:n])


def score(link, vt, domain, age, text) -> Verdict:
    # ---- facts -------------------------------------------------------------
    vt_found = vt.status == "found"
    det = (vt.malicious + vt.suspicious) if vt_found else 0
    age_ok = age is not None and age.status == "ok" and age.days is not None
    new = bool(age_ok and age.is_new is True)
    recent = bool(age_ok and NEW_DOMAIN_DAYS <= age.days < OLD_DOMAIN_DAYS)
    old = bool(age_ok and age.days >= OLD_DOMAIN_DAYS)
    pressure = text.pressure_count if text else 0
    text_brands = tuple(text.brands) if text else ()
    brand_mismatch = bool(text_brands) and domain.official_brand not in text_brands

    hard = (domain.has("official_domain_trick") or domain.has("userinfo")
            or domain.has("ip_address"))
    lookalike = domain.has("brand_lookalike")
    punycode = domain.has("punycode")
    shortener = domain.is_shortener
    family = bool(text and text.has("family"))
    clean_known = bool(old and vt_found and det == 0 and not domain.flags)

    reasons = _reasons(vt, domain, age, text, det, brand_mismatch, new, recent, age_ok, pressure)

    def verdict(level, rule, rs=None):
        return Verdict(level, rule, tuple(reasons if rs is None else rs))

    # ---- RULES (first match wins) -----------------------------------------
    # R1: the link really belongs to a known brand and VirusTotal is clean
    if domain.is_official and vt_found and det == 0:
        return verdict("green", "R1_official", [Reason("official_domain", domain.official_brand)])

    # R2: several engines flag it
    if det >= VT_RED_DETECTIONS:
        return verdict("red", "R2_vt_flagged")

    # R3: classic tricks (poste.it.hacker.com, user@host, raw IP address)
    if hard:
        return verdict("red", "R3_domain_trick")

    # R4: one detection, plus any other warning sign
    if det == 1 and (domain.suspicious or new or pressure >= 2 or shortener or lookalike):
        return verdict("red", "R4_vt_single_plus")

    # R5: imitates a brand, plus any other warning sign
    if lookalike and (domain.weak_count >= 1 or punycode or new or pressure >= 1 or det >= 1):
        return verdict("red", "R5_lookalike_plus")

    # R6: brand-new site, plus pressure or a suspicious domain
    if new and (pressure >= 2 or domain.weak_count >= 1 or domain.strong_count >= 1):
        return verdict("red", "R6_new_domain_plus")

    # R7: the message speaks for a brand, pressures you, but the link is not the brand's
    if brand_mismatch and pressure >= 2:
        return verdict("red", "R7_brand_mismatch")

    # R8: odd-looking domain (scam-favoured ending, many hyphens, deep subdomains)
    #     AND a pressuring message. "http" alone is NOT enough (many real sites still use it).
    odd_domain = domain.suspicious or any(
        domain.has(f) for f in ("suspicious_tld", "many_hyphens", "deep_subdomains"))
    if odd_domain and pressure >= 2:
        return verdict("red", "R8_domain_and_pressure")

    # R9: "Hi mum, I changed number" plus a link, unless the link is a clean, old site
    if family and not clean_known:
        return verdict("red", "R9_family_trick")

    # ---- YELLOW ------------------------------------------------------------
    if shortener:
        return verdict("yellow", "Y1_shortener")
    if det == 1:
        return verdict("yellow", "Y2_vt_single")

    warning = (lookalike or punycode or bool(domain.flags) or new or recent
               or pressure >= 2 or not vt_found or not age_ok)

    # ---- GREEN: must be earned --------------------------------------------
    if (not warning and vt_found and det == 0 and old
            and not domain.flags and pressure < 2 and not shortener):
        return verdict("green", "G1_clean_and_old", [Reason("old_domain", str(age.days))])

    if warning:
        return verdict("yellow", "Y3_warning")
    return verdict("yellow", "Y9_default")      # anything else: be careful
