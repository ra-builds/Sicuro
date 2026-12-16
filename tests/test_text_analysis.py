import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic.text_analysis import analyze_text


def test_poste_parcel_sms_has_pressure_and_brand():
    s = analyze_text("Poste Italiane: Il tuo pacco è bloccato. Paga €2 qui: http://posta-fake.com")
    assert s.has("threat") and s.has("payment")
    assert s.brands == ("Poste Italiane",)
    assert s.pressure_count >= 2


def test_brand_alone_is_not_pressure():
    s = analyze_text("Ho un conto Poste Italiane da anni")
    assert s.brands == ("Poste Italiane",)
    assert s.pressure_count == 0


def test_urgency_detected():
    s = analyze_text("Rispondi entro 24 ore, è urgente")
    assert s.has("urgency")


def test_english_message():
    s = analyze_text("Netflix: your payment failed. Update your billing info now")
    assert s.has("payment") and s.has("threat") and s.has("action")
    assert s.brands == ("Netflix",)


def test_words_inside_the_link_do_not_count():
    # "paypal" and "ripristino" only appear inside the domain
    s = analyze_text("Guarda qui: https://paypal-ripristino.top/account")
    assert s.pressure_count == 0
    assert s.brands == ()


def test_bare_link_is_also_removed():
    s = analyze_text("Vai su poste.it.verifica-account.xyz/login")
    assert not s.has("action")          # "verifica" is inside the link
    assert s.brands == ()


def test_family_scam():
    assert analyze_text("Ciao mamma, ho cambiato numero").has("family")


def test_normal_message_has_no_signals():
    s = analyze_text("Ci vediamo alle 10.30 in stazione, ciao!")
    assert s.pressure_count == 0 and s.brands == ()


def test_empty_and_none():
    assert analyze_text("").pressure_count == 0
    assert analyze_text(None).pressure_count == 0

def test_refund_lure_and_form_are_detected():
    s = analyze_text("Agenzia delle Entrate: Hai diritto a un rimborso fiscale di 420€. Compila il modulo per ricevere il bonifico: https://x-ade.com")
    assert s.has("prize") and s.has("action") and s.has("payment")


def test_update_the_data_variants():
    assert analyze_text("Aggiorna i dati di consegna qui").has("action")
    assert analyze_text("Aggiorna i tuoi dati").has("action")


def test_fines_plural():
    assert analyze_text("Rinnova ora per evitare multe").has("threat")


def test_greeting_alone_is_not_the_family_trick():
    assert not analyze_text("Ciao mamma, guarda questo video").has("family")
    assert analyze_text("Ciao mamma, ho cambiato numero").has("family")


def test_inps_sender_name_glued_to_a_word_is_still_the_brand():
    assert analyze_text("INPSinforma: aggiorna il profilo").brands == ("INPS",)


def test_suspension_and_formal_entitlement_and_bank_details():
    assert analyze_text("per evitare la sospensione del servizio").has("threat")
    assert analyze_text("Gentile cliente, lei ha diritto a un rimborso").has("prize")
    assert analyze_text("aggiorni le sue coordinate bancarie").has("action")
