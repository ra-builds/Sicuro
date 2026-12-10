"""
run_text_signals.py - how good are the TEXT signals alone? (Phase C1)

    python tests/run_text_signals.py          -> dev cases only
    python tests/run_text_signals.py --show   -> also print every message with its signals
    python tests/run_text_signals.py --hidden -> include hidden cases (ONLY in Phase E1!)

Measure used: a message is "suspicious by text" if it uses 2 or more
different kinds of pressure (urgency, payment, threat, action, prize, family).
Only messages that contain at least one link are counted (that is what the app checks).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from logic.extractor import extract_links  # noqa: E402
from logic.text_analysis import analyze_text  # noqa: E402
from testset import CASES  # noqa: E402

THRESHOLD = 2


def run(include_hidden=False, show=False):
    stats = {"scam": [0, 0], "safe": [0, 0]}   # label -> [flagged, total]
    missed, false_alarms = [], []
    for split, label, text, _ in CASES:
        if split == "hidden" and not include_hidden:
            continue
        if not extract_links(text):
            continue                              # no link: the app has nothing to check
        s = analyze_text(text)
        flagged = s.pressure_count >= THRESHOLD
        stats[label][1] += 1
        stats[label][0] += int(flagged)
        if show:
            print(f"[{label:4}] pressure={s.pressure_count} {list(s.categories)} brands={list(s.brands)} | {text[:70]}")
        if label == "scam" and not flagged:
            missed.append((text, s))
        if label == "safe" and flagged:
            false_alarms.append((text, s))
    return stats, missed, false_alarms


if __name__ == "__main__":
    hidden = "--hidden" in sys.argv
    stats, missed, false_alarms = run(include_hidden=hidden, show="--show" in sys.argv)
    sf, st = stats["scam"]
    ff, ft = stats["safe"]
    print(f"\nScam messages flagged by text alone : {sf}/{st}")
    print(f"Safe messages wrongly flagged       : {ff}/{ft}")
    for text, s in missed:
        print(f"\n  MISSED scam : {text}\n     signals: {list(s.categories)}")
    for text, s in false_alarms:
        print(f"\n  FALSE ALARM : {text}\n     signals: {list(s.categories)}")