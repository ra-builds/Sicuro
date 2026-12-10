import os
import sys
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic.share import whatsapp_link


def test_link_starts_correctly_and_has_no_raw_spaces():
    url = whatsapp_link("Ciao mondo")
    assert url.startswith("https://wa.me/?text=")
    assert " " not in url and "\n" not in url


def test_message_survives_the_round_trip():
    msg = "🔴 Sicuro? l'ha segnalato.\nControlla qui: https://sicuro-check.streamlit.app"
    url = whatsapp_link(msg)
    assert unquote(url.split("?text=", 1)[1]) == msg


def test_special_characters_cannot_break_the_link():
    url = whatsapp_link("a&b=c?d#e")
    assert "&" not in url.split("?text=", 1)[1]
    assert "#" not in url
