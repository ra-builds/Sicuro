from logic.extractor import extract_links


def urls(text):
    return [l.url for l in extract_links(text)]


def test_full_sms():
    sms = "Poste Italiane: Il tuo pacco è bloccato. Paga €2 qui: http://posta-fake.com"
    assert urls(sms) == ["http://posta-fake.com"]


def test_link_without_http_and_shortener():
    links = extract_links("Clicca su bit.ly/xyz123.")
    assert len(links) == 1
    assert links[0].url == "https://bit.ly/xyz123"
    assert links[0].is_shortener is True


def test_trailing_punctuation_removed():
    assert urls("Vai su (http://a-b.com/x).") == ["http://a-b.com/x"]
    assert urls("Link: https://example.com/a?b=1,") == ["https://example.com/a?b=1"]


def test_email_is_not_a_link():
    assert urls("Scrivimi a mario.rossi@gmail.com grazie") == []


def test_numbers_dates_abbreviations_are_not_links():
    assert urls("Alle 10.30 del 12.12.2026, cioè e.g. domani. Foto: img.jpg") == []


def test_unknown_ending_without_scheme_is_ignored():
    assert urls("ciao.Pippo come va") == []


def test_multiple_and_duplicates():
    text = "http://a.com e poi b.xyz/pay e ancora http://a.com e c.top"
    assert urls(text) == ["http://a.com", "https://b.xyz/pay", "https://c.top"]


def test_ip_link_with_scheme():
    assert urls("http://192.168.1.10/login") == ["http://192.168.1.10/login"]


def test_uppercase_and_empty():
    assert extract_links("HTTP://EXAMPLE.COM")[0].host == "example.com"
    assert extract_links("") == []
    assert extract_links(None) == []


def test_not_shortener():
    assert extract_links("https://www.poste.it/prodotti")[0].is_shortener is False
