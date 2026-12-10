import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logic import domain_analysis as da
from logic.extractor import Link

try:
    import tldextract  # noqa: F401
    HAVE_TLDEXTRACT = True
except ImportError:
    HAVE_TLDEXTRACT = False

# --- a tiny stand-in for tldextract so the LOGIC tests run anywhere ---------
_SUFFIXES = ["co.uk", "gov.it", "com", "it", "org", "xyz", "top", "icu", "click", "net", "online", "vip", "shop"]


def fake_split(host):
    labels = host.split(".")
    for n in (2, 1):
        suffix = ".".join(labels[-n:])
        if suffix in _SUFFIXES and len(labels) > n:
            dom = labels[-n - 1]
            sub = ".".join(labels[:-n - 1])
            return sub, dom, suffix
    return "", host, ""


def analyze(url, shortener=False):
    host = url.split("://", 1)[1].split("/", 1)[0].split("@")[-1]
    link = Link(original=url, url=url, host=host, is_shortener=shortener)
    with patch.object(da, "_split_host", fake_split):
        return da.analyze_domain(link)


def test_official_domain_and_subdomain():
    s = analyze("https://www.poste.it/prodotti")
    assert s.is_official and s.official_brand == "Poste Italiane"
    assert s.flags == ()
    assert analyze("https://www.agenziaentrate.gov.it/portale/").is_official


def test_poste_it_trick_is_not_official():
    s = analyze("https://poste.it.verifica-account.xyz/login")
    assert not s.is_official
    assert s.registered_domain == "verifica-account.xyz"
    assert s.fake_official_domains == ("poste.it",)
    assert s.has("official_domain_trick") and s.has("suspicious_tld")
    assert s.suspicious


def test_poste_it_hacker_com():
    s = analyze("http://poste.it.hacker.com/x")
    assert s.registered_domain == "hacker.com"
    assert s.has("official_domain_trick") and not s.is_official


def test_imposte_is_not_poste():
    s = analyze("https://www.imposte.it/guida")
    assert s.brand_lookalike == () and s.fake_official_domains == ()
    assert s.flags == ()


def test_brand_lookalikes():
    assert analyze("https://postepay-sblocco.top").brand_lookalike == ("Poste Italiane",)
    assert analyze("http://brt-consegna.top/pay").brand_lookalike == ("BRT",)
    assert analyze("https://amazon-annulla-ordine.xyz").brand_lookalike == ("Amazon",)
    assert analyze("https://paypa1-secure.com").brand_lookalike == ("PayPal",)      # 1 -> l
    assert analyze("https://unicrdit-login.com").brand_lookalike == ("UniCredit",)  # typo


def test_common_italian_word_is_not_intesa():
    assert analyze("https://intera-vita.it").brand_lookalike == ()


def test_ip_address():
    s = analyze("http://185.220.101.45/consegna/login")
    assert s.is_ip and s.has("ip_address") and s.registered_domain == "185.220.101.45"
    assert s.suspicious


def test_punycode_and_userinfo():
    assert analyze("https://xn--pypal-4ve.com").has("punycode")
    link = Link(original="x", url="http://poste.it@evil.com/x", host="evil.com", is_shortener=False)
    with patch.object(da, "_split_host", fake_split):
        assert da.analyze_domain(link).has("userinfo")


def test_weak_flags():
    s = analyze("http://a-b-c-d.com")
    assert s.has("many_hyphens") and s.has("no_https")
    assert s.weak_count == 2 and s.suspicious          # 2 weak = suspicious
    assert not analyze("https://a-b.com").suspicious


def test_clean_domain_has_no_flags():
    s = analyze("https://www.google.com")
    assert s.flags == () and not s.suspicious


def test_shortener_flag_is_copied():
    assert analyze("https://bit.ly/abc", shortener=True).is_shortener


# --- tests that need the REAL tldextract (run on your computer) -------------
def test_tldextract_is_installed():
    assert HAVE_TLDEXTRACT, "run: pip install tldextract"


def test_real_tldextract_registered_domains():
    if not HAVE_TLDEXTRACT:
        return
    assert da._split_host("poste.it.hacker.com") == ("poste.it", "hacker", "com")
    assert da._split_host("www.bbc.co.uk") == ("www", "bbc", "co.uk")
    assert da._split_host("www.poste.it") == ("www", "poste", "it")