import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from logic import domain_analysis as da
from logic.extractor import extract_links
from logic.scoring import Verdict, score, worst
from logic.text_analysis import analyze_text
from test_domain_analysis import fake_split


class VT:      # tiny stand-ins so these tests need no streamlit / network
    def __init__(self, status="found", malicious=0, suspicious=0, harmless=60, fresh_scan=False):
        self.status, self.malicious, self.suspicious = status, malicious, suspicious
        self.harmless, self.fresh_scan = harmless, fresh_scan


class Age:
    def __init__(self, status="ok", days=None):
        self.status, self.days = status, days

    @property
    def is_new(self):
        if self.status != "ok" or self.days is None:
            return None
        return self.days < 30


CLEAN = VT()
OLD = Age("ok", 2000)
NEW = Age("ok", 5)
UNKNOWN = Age("unknown")


def run(message, vt=CLEAN, age=OLD, link_index=0):
    links = extract_links(message)
    link = links[link_index]
    with patch.object(da, "_split_host", fake_split):
        domain = da.analyze_domain(link)
    return score(link, vt, domain, age, analyze_text(message))


def codes(v):
    return [r.code for r in v.reasons]


# ---------------- GREEN ----------------
def test_old_clean_site_is_green():
    v = run("https://www.google.com")
    assert v.level == "green" and v.rule == "G1_clean_and_old"


def test_official_domain_is_green_even_with_pressure_text():
    v = run("Poste Italiane: paga subito 2€ entro 24 ore https://www.poste.it/pagamenti", age=UNKNOWN)
    assert v.level == "green" and v.rule == "R1_official"
    assert codes(v) == ["official_domain"]


def test_green_is_never_given_without_known_age():
    assert run("https://www.google.com", age=UNKNOWN).level == "yellow"
    assert run("https://www.google.com", age=Age("error")).level == "yellow"
    assert run("https://www.google.com", age=None).level == "yellow"


def test_fresh_scan_of_unregistered_looking_link_is_not_green():
    # the real case from the live test: scan found nothing, age unknown
    v = run("https://qv7m3ld8zr.top/pay", vt=VT(fresh_scan=True), age=UNKNOWN)
    assert v.level == "yellow"


def test_site_between_30_and_90_days_is_yellow():
    v = run("https://www.example.com", age=Age("ok", 60))
    assert v.level == "yellow" and "recent_domain" in codes(v)


def test_http_link_is_never_green():
    assert run("http://www.example.com").level == "yellow"


def test_old_site_but_pressure_message_is_yellow():
    v = run("Paga subito entro 24 ore la multa bloccata: https://www.example.com")
    assert v.level == "yellow" and "pressure" in codes(v)


def test_virustotal_problems_never_green():
    for status in ("unknown", "pending", "rate_limited", "auth_error", "server_error", "network_error"):
        assert run("https://www.example.com", vt=VT(status=status)).level == "yellow"


# ---------------- RED ----------------
def test_two_detections_is_red():
    v = run("https://www.example.com", vt=VT(malicious=2))
    assert v.level == "red" and v.rule == "R2_vt_flagged" and codes(v)[0] == "vt_flagged"


def test_official_domain_trick_is_red_even_if_virustotal_is_clean():
    v = run("http://poste.it.hacker.com/x")
    assert v.level == "red" and v.rule == "R3_domain_trick"
    assert "official_domain_trick" in codes(v)


def test_ip_and_userinfo_are_red():
    assert run("Conferma: http://185.220.101.45/login").level == "red"
    assert run("Vai su http://poste.it@evil.com/x").level == "red"


def test_tricks_are_red_even_when_virustotal_is_down():
    assert run("http://poste.it.hacker.com/x", vt=VT(status="rate_limited"), age=UNKNOWN).level == "red"


def test_single_detection_alone_is_yellow_but_red_with_company():
    assert run("https://www.example.com", vt=VT(malicious=1)).level == "yellow"
    assert run("https://www.example.com", vt=VT(malicious=1), age=NEW).level == "red"
    assert run("Paga subito entro 24 ore: https://www.example.com", vt=VT(suspicious=1)).level == "red"


def test_brand_lookalike_alone_is_yellow_but_red_with_company():
    assert run("https://paypa1-secure.com").level == "yellow"
    assert run("https://paypa1-secure.top").level == "red"                 # + suspicious ending
    assert run("Il tuo conto è bloccato: https://paypa1-secure.com").level == "red"   # + pressure


def test_new_domain_rules():
    assert run("https://www.example.com", age=NEW).level == "yellow"         # new alone
    assert run("https://www.example.top", age=NEW).level == "red"            # new + weak flag
    v = run("Paga subito entro 24 ore la multa: https://www.example.com", age=NEW)
    assert v.level == "red" and v.rule == "R6_new_domain_plus"


def test_message_for_a_brand_with_foreign_link_is_red():
    v = run("Poste Italiane: Il tuo pacco è bloccato. Paga €2 qui: http://posta-fake.com", age=UNKNOWN)
    assert v.level == "red" and v.rule == "R7_brand_mismatch"
    assert "brand_mismatch" in codes(v)


def test_suspicious_domain_plus_pressure_is_red():
    v = run("Il pacco è fermo, paga subito: https://consegne-rapide.top/x")
    assert v.level == "red"


def test_http_alone_plus_pressure_is_not_red():
    v = run("Paga entro 24 ore la bolletta scaduta: http://www.example.com")
    assert v.level == "yellow"


# ---------------- YELLOW ----------------
def test_shortener_is_yellow_but_not_when_worse():
    assert run("Guarda bit.ly/abc123").level == "yellow"
    assert run("Guarda bit.ly/abc123", vt=VT(malicious=3)).level == "red"
    v = run("Poste Italiane: paga subito il pacco bloccato bit.ly/x", age=UNKNOWN)
    assert v.level == "red"        # brand + pressure + hidden destination


def test_unknown_everything_is_yellow_never_green():
    v = run("https://www.example.com", vt=VT(status="unknown"), age=UNKNOWN)
    assert v.level == "yellow"
    assert "vt_unknown" in codes(v) and "age_unknown" in codes(v)


# ---------------- helpers ----------------
def test_worst_picks_the_most_serious():
    g, y, r = Verdict("green", "a", ()), Verdict("yellow", "b", ()), Verdict("red", "c", ())
    assert worst([g, y]).level == "yellow"
    assert worst([g, r, y]).level == "red"
    assert worst([g]).level == "green"


def test_reasons_always_use_known_codes():
    from logic.scoring import REASON_CODES
    for msg, vt, age in [
        ("Poste Italiane: paga subito http://poste.it.hacker.com/x", CLEAN, NEW),
        ("https://paypa1-secure.top", VT(malicious=1), UNKNOWN),
        ("bit.ly/x", VT(status="pending"), UNKNOWN),
    ]:
        for r in run(msg, vt, age).reasons:
            assert r.code in REASON_CODES


def test_http_has_its_own_reason_and_is_not_called_scam_like():
    v = run("http://www.example.com")
    assert "no_https" in codes(v) and "suspicious_domain" not in codes(v)
    v2 = run("https://qv7m3ld8zr.top/pay", age=UNKNOWN)
    assert "suspicious_domain" in codes(v2) and "no_https" not in codes(v2)


# ---------------- reasons: merged, ordered, capped ----------------
def test_trick_and_lookalike_are_not_both_shown():
    v = run("http://poste.it.hacker.com/x")
    assert "official_domain_trick" in codes(v) and "brand_lookalike" not in codes(v)


def test_most_important_reasons_come_first():
    v = run("Poste Italiane: paga subito il pacco bloccato http://poste.it.verifica.xyz/login",
            vt=VT(malicious=1), age=UNKNOWN)
    assert codes(v)[0] == "vt_flagged"
    assert codes(v)[1] == "official_domain_trick"


def test_top_reasons_shows_at_most_four():
    from logic.scoring import MAX_REASONS_SHOWN, top_reasons
    v = run("Poste Italiane: paga subito il pacco bloccato http://poste.it.verifica.xyz/login",
            vt=VT(malicious=1), age=UNKNOWN)
    assert len(v.reasons) > MAX_REASONS_SHOWN
    assert len(top_reasons(v)) == MAX_REASONS_SHOWN == 4
    assert list(top_reasons(v)) == list(v.reasons[:4])


def test_daily_limit_is_never_green_and_says_why():
    v = run("https://www.example.com", vt=VT(status="daily_limit"))
    assert v.level == "yellow" and "vt_error" in codes(v)


# ---------------- batch 2 lessons ----------------
def test_family_trick_with_hidden_link_is_red():
    v = run("Ciao mamma, ho cambiato numero. Il mio telefono è rotto. Scrivimi qui: bit.ly/nuovo-numero-mamma", age=UNKNOWN)
    assert v.level == "red" and v.rule == "R9_family_trick" and "family_trick" in codes(v)


def test_family_trick_is_not_triggered_by_a_clean_old_site():
    v = run("Ciao, ho cambiato numero. Guarda questo video https://www.youtube.com/watch?v=abc")
    assert v.level != "red"


def test_refund_scam_from_a_foreign_domain_is_red():
    v = run("Agenzia delle Entrate: Hai diritto a un rimborso fiscale di 420€. Compila il modulo: https://rimborso-fiscale-ade.com", age=UNKNOWN)
    assert v.level == "red" and v.rule == "R7_brand_mismatch"


# ---------------- REAL INPS-published fake SMS (the domain does NOT contain the brand) ----------------
def test_real_inps_fake_sms_is_red_even_without_outside_data():
    msg = ("INPSinforma: Il tuo profilo INPS va aggiornato perché scaduto, rinnova i dati per "
           "evitare la sospensione da INPS,per continuare https://eu-adesione.com/ID")
    v = run(msg, age=UNKNOWN)
    assert v.level == "red" and v.rule == "R7_brand_mismatch" and "brand_mismatch" in codes(v)
    assert run(msg, age=NEW).level == "red"
