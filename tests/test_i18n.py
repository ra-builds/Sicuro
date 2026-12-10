import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from i18n import TEXT
from logic.scoring import REASON_CODES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_both_languages_have_the_same_keys():
    it, en = TEXT["Italiano"], TEXT["English"]
    assert set(it) == set(en)
    assert set(it["reasons"]) == set(en["reasons"])


def test_every_reason_code_has_a_text_in_both_languages():
    for lang in TEXT.values():
        for code in REASON_CODES:
            assert code in lang["reasons"], code
            lang["reasons"][code].format(v="X")      # placeholder must work


def test_every_key_used_by_app_py_exists():
    source = open(os.path.join(ROOT, "app.py"), encoding="utf-8").read()
    keys = set(re.findall(r't\["([a-z_]+)"\]', source)) | set(re.findall(r'"(err_[a-z]+)"', source))
    for lang_name, lang in TEXT.items():
        for k in keys:
            assert k in lang, f"{lang_name}: missing key {k!r}"
