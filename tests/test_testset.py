import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from logic.extractor import extract_links
from testset import CASES


def test_testset_shape():
    assert len(CASES) == 60
    assert sum(1 for c in CASES if c[1] == "scam") == 30
    assert sum(1 for c in CASES if c[1] == "safe") == 30
    assert sum(1 for c in CASES if c[0] == "dev") == 40
    assert sum(1 for c in CASES if c[0] == "hidden") == 20


def test_no_duplicate_messages():
    texts = [c[2] for c in CASES]
    assert len(texts) == len(set(texts))


def test_extractor_on_every_case():
    for split, label, text, expected in CASES:
        got = [l.url for l in extract_links(text)]
        assert got == expected, f"{text!r}: expected {expected}, got {got}"