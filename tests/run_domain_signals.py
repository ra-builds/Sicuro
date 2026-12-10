"""
run_domain_signals.py - how good are the DOMAIN signals alone? (Phase C2)

    python tests/run_domain_signals.py          -> dev cases only
    python tests/run_domain_signals.py --show   -> print the flags of every link
    python tests/run_domain_signals.py --hidden -> include hidden cases (ONLY in Phase E1!)

A link is "suspicious by domain" if it has 1 strong flag or 2+ weak flags.
No internet is used here (the age check is not part of this report).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from logic.domain_analysis import analyze_domain  # noqa: E402
from logic.extractor import extract_links  # noqa: E402
from testset import CASES  # noqa: E402


def run(include_hidden=False, show=False):
    stats = {"scam": [0, 0], "safe": [0, 0]}
    missed, false_alarms = [], []
    for split, label, text, _ in CASES:
        if split == "hidden" and not include_hidden:
            continue
        links = extract_links(text)
        if not links:
            continue
        sigs = [analyze_domain(l) for l in links]
        flagged = any(s.suspicious or s.is_shortener for s in sigs)
        stats[label][1] += 1
        stats[label][0] += int(flagged)
        if show:
            for l, s in zip(links, sigs):
                print(f"[{label:4}] {l.host:40} flags={list(s.flags)} official={s.is_official} short={s.is_shortener}")
        if label == "scam" and not flagged:
            missed.append((text, sigs))
        if label == "safe" and flagged:
            false_alarms.append((text, sigs))
    return stats, missed, false_alarms


if __name__ == "__main__":
    stats, missed, false_alarms = run("--hidden" in sys.argv, "--show" in sys.argv)
    sf, st = stats["scam"]
    ff, ft = stats["safe"]
    print(f"\nScam links flagged by domain alone : {sf}/{st}   (shorteners count as flagged)")
    print(f"Safe links wrongly flagged         : {ff}/{ft}")
    for text, sigs in missed:
        print(f"\n  MISSED scam : {text}\n     flags: {[list(s.flags) for s in sigs]}")
    for text, sigs in false_alarms:
        print(f"\n  FALSE ALARM : {text}\n     flags: {[list(s.flags) for s in sigs]}")