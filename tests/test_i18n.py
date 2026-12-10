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


def test_share_and_todo_texts_exist_and_format():
    for lang in TEXT.values():
        for level in ("red", "yellow", "green"):
            assert "{url}" in lang["share_" + level]
            lang["share_" + level].format(url="https://example.com")
        for k in ("todo_title", "todo_never", "todo_clicked_title", "todo_clicked",
                  "todo_paid_title", "todo_paid", "todo_report_title", "todo_report", "share_button"):
            assert lang[k].strip()
        assert "112" in lang["todo_report"] and "commissariatodips.it" in lang["todo_report"]
