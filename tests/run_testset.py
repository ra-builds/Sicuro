"""
run_testset.py - runs the test set and prints a report.

    python tests/run_testset.py            -> dev cases only (use this while working)
    python tests/run_testset.py --hidden   -> ALSO the hidden cases (only in Phase E1!)
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from logic.extractor import extract_links  # noqa: E402
from testset import CASES  # noqa: E402


def evaluate(include_hidden=False):
    total = ok = 0
    failures = []
    for split, label, text, expected in CASES:
        if split == "hidden" and not include_hidden:
            continue
        got = [l.url for l in extract_links(text)]
        total += 1
        if got == expected:
            ok += 1
        else:
            failures.append((split, label, text, expected, got))
    return total, ok, failures


if __name__ == "__main__":
    hidden = "--hidden" in sys.argv
    total, ok, failures = evaluate(include_hidden=hidden)
    print(f"Link extraction: {ok}/{total} correct ({100 * ok / total:.0f}%)"
          f"  [{'dev + hidden' if hidden else 'dev only'}]")
    for split, label, text, expected, got in failures:
        print(f"\nFAIL [{split}/{label}] {text}\n  expected: {expected}\n  got:      {got}")
    sys.exit(1 if failures else 0)