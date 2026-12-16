"""
text_analysis.py - Phase C1: finds SIGNALS in the text of a message.

IMPORTANT: this file does NOT decide "scam / not scam".
It only reports what it sees. The final decision is made later by the
scoring engine (Phase C4), together with the domain checks and VirusTotal.

- Brand names (Poste, INPS, ...) are NOT scam words. We only report
  "this message mentions Poste". Whether the link really belongs to Poste
  is checked in Phase C2 (domain analysis).
- Links are removed from the text before analysis, so words inside a
  domain (e.g. "paypal-ripristino.top") do not count as message words.
"""
import re
from dataclasses import dataclass, field

from logic.extractor import extract_links

# ---------------------------------------------------------------------------
# Pressure categories: each is a list of regex patterns (Italian + English).
# ---------------------------------------------------------------------------
PRESSURE_PATTERNS = {
    # "do it NOW"
    "urgency": [
        r"\burgent\w*", r"\bsubito\b", r"\bimmediat\w*", r"\bultim[oa]\s+avviso\b",
        r"\bentro\s+(?:\d+\s*)?(?:ore|h|minut\w*|giorn\w*)\b", r"\bentro\s+(?:oggi|domani)\b",
        r"\bscade\s+(?:oggi|domani)\b", r"\b(?:paga|sblocca|accedi|verifica|richiedi)\w*\s+ora\b",
        r"\bwithin\s+\d+\s*(?:hours?|minutes?|days?)\b", r"\blast\s+(?:notice|warning)\b",
        r"\bexpires?\s+today\b", r"\b24\s*h\b",
    ],
    # "pay / money"
    "payment": [
        r"€", r"\beuro\b", r"\beur\b", r"\bpag(?:a|are|amento|ate|ato|ata)\b",
        r"\brimbors\w*", r"\bdiritti\s+doganali\b", r"\bbolletta\b",
        r"\bpay(?:ment)?\b", r"\bfee\b", r"\bbilling\b",
    ],
    # "something bad is happening / will happen"
    "threat": [
        r"\bbloccat[oaie]\b", r"\bsospes[oaie]\b", r"\bsanzion\w*", r"\bmult[ae]\b",
        r"\blimitat[oaie]\b", r"\bscadut[oaie]\b", r"\bsospett\w*", r"\bsospension\w*", r"\bgiacenza\b",
        r"\bfermo\b", r"\bdogana\b", r"\bimpossibile\s+consegnare\b",
        r"\bnon\s+può\s+essere\s+consegnat[oaie]\b",
        r"\bblocked\b", r"\bsuspended\b", r"\blimited\b", r"\bfailed\b", r"\bon\s+hold\b",
    ],
    # "click / log in / confirm / give data"
    "action": [
        r"\bverific\w*", r"\bconferm\w*", r"\baggiorn\w*\s+(?:i\s+)?(?:tuoi\s+)?dati", r"\bcompila\w*", r"\bcoordinate\s+bancarie\b",
        r"\bsblocc\w*", r"\bripristin\w*", r"\baccedi\b", r"\bclicca\b",
        r"\britira\b", r"\bannulla\b", r"\briprogramma\b", r"\brinnova\b",
        r"\binserisci\w*", r"\bcodice\b", r"\bpassword\b", r"\blogin\b",
        r"\bnuova\s+notifica\b",
        r"\bverify\b", r"\bconfirm\b", r"\bupdate\b", r"\bclick\b",
    ],
    # "you won something"
    "prize": [
        r"\bhai\s+vinto\b", r"\bvincita\b", r"\bpremio\b", r"\byou\s+won\b",
        r"\b(?:hai|ha)\s+diritto\b",
    ],
    # "Hi mum, I changed number" scam
    "family": [
        r"\bho\s+cambiato\s+numero\b", r"\bnuovo\s+numero\b", r"\bnumero\s+nuovo\b",
        r"\btelefono\s+(?:è\s+)?rotto\b", r"\bho\s+(?:rotto|perso)\s+il\s+telefono\b",
        r"\bnew\s+number\b",
    ],
}

# ---------------------------------------------------------------------------
# Brands: only reported as "mentioned". Never treated as scam words.
# canonical name -> regex
# ---------------------------------------------------------------------------
BRAND_PATTERNS = {
    "Poste Italiane": r"\bposte(?:\s+italiane)?\b|\bpostepay\b",
    "INPS": r"\binps(?:informa)?\b",
    "Agenzia delle Entrate": r"\bagenzia\s+(?:delle\s+)?entrate\b",
    "Intesa Sanpaolo": r"\bintesa(?:\s+sanpaolo)?\b",
    "UniCredit": r"\bunicredit\b",
    "Banco BPM": r"\bbanco\s+bpm\b",
    "BRT": r"\bbrt\b",
    "GLS": r"\bgls\b",
    "DHL": r"\bdhl\b",
    "SDA": r"\bsda\b",
    "Telepass": r"\btelepass\b",
    "ENEL": r"\benel\b",
    "Netflix": r"\bnetflix\b",
    "PayPal": r"\bpaypal\b",
    "Amazon": r"\bamazon\b",
    "Vinted": r"\bvinted\b",
    "Fastweb": r"\bfastweb\b",
    "Esselunga": r"\besselunga\b",
    "Royal Mail": r"\broyal\s+mail\b|\broyalmail\b",
    "Polizia": r"\bpolizia\b",
}

_COMPILED_PRESSURE = {
    cat: [re.compile(p, re.IGNORECASE) for p in pats]
    for cat, pats in PRESSURE_PATTERNS.items()
}
_COMPILED_BRANDS = {b: re.compile(p, re.IGNORECASE) for b, p in BRAND_PATTERNS.items()}


@dataclass(frozen=True)
class TextSignals:
    categories: tuple          # pressure categories found, e.g. ("urgency", "payment")
    brands: tuple              # brands mentioned, e.g. ("Poste Italiane",)
    matched: dict = field(default_factory=dict, compare=False, hash=False)
    # matched = {category: [phrases that triggered it]}  (used later for the "why")

    @property
    def pressure_count(self) -> int:
        """How many DIFFERENT kinds of pressure the message uses."""
        return len(self.categories)

    def has(self, category: str) -> bool:
        return category in self.categories


def _strip_links(text: str) -> str:
    """Remove all links so words inside domains do not count as message words."""
    cleaned = text
    # longest first, so a short link does not cut a longer one
    for link in sorted(extract_links(text), key=lambda l: -len(l.original)):
        cleaned = cleaned.replace(link.original, " ")
    return re.sub(r"https?://\S+", " ", cleaned)


def analyze_text(text: str) -> TextSignals:
    """Analyze the message text and return the signals found."""
    clean = _strip_links(text or "")

    categories = []
    matched = {}
    for cat, patterns in _COMPILED_PRESSURE.items():
        hits = []
        for p in patterns:
            for m in p.finditer(clean):
                hits.append(m.group(0).lower())
        if hits:
            categories.append(cat)
            matched[cat] = sorted(set(hits))

    brands = tuple(b for b, p in _COMPILED_BRANDS.items() if p.search(clean))
    return TextSignals(categories=tuple(categories), brands=brands, matched=matched)