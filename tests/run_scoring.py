"""
run_scoring.py - the FULL engine on the test set (Phase C4).

    python tests/run_scoring.py            -> dev cases only
    python tests/run_scoring.py --show     -> every message with its verdict and rule
    python tests/run_scoring.py --hidden   -> include hidden cases (ONLY in Phase E1!)

No internet is used. VirusTotal and the domain age are SIMULATED, because the
test domains are invented. Each scenario states its assumption:

  scams
    A) "no external data"  : scan found nothing, domain age unknown
                             (worst case: the engine only has text + domain signals)
    B) "new domain"        : scan found nothing, registry says the domain is 5 days old
                             (typical for a fresh scam site; ASSUMPTION)
  safe messages
    C) "known and old"     : VirusTotal clean, domain 2000 days old (typical real site)
    D) "no external data"  : like A

What to look for:
  * scams must NEVER be green (in any scenario)
  * safe messages must NOT be red in scenario C (false alarms)
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from logic.domain_analysis import analyze_domain  # noqa: E402
from logic.extractor import extract_links  # noqa: E402
from logic.rdap import AgeResult  # noqa: E402
from logic.scoring import score, worst  # noqa: E402
from logic.text_analysis import analyze_text  # noqa: E402
from logic.virustotal import VTResult  # noqa: E402
from testset import CASES  # noqa: E402

SCAN_CLEAN = VTResult("found", harmless=60, fresh_scan=True)
KNOWN_CLEAN = VTResult("found", harmless=70)

SCENARIOS = {
    "A": ("scam", "scan clean, age unknown", SCAN_CLEAN, AgeResult("unknown")),
    "B": ("scam", "scan clean, domain 5 days old", SCAN_CLEAN, AgeResult("ok", days=5)),
    "C": ("safe", "VT clean, domain 2000 days old", KNOWN_CLEAN, AgeResult("ok", days=2000)),
    "D": ("safe", "no external data", SCAN_CLEAN, AgeResult("unknown")),
}


def verdict_for(message, vt, age):
    links = extract_links(message)
    text = analyze_text(message)
    verdicts = []
    for link in links:
        domain = analyze_domain(link)
        link_age = AgeResult("unknown") if (domain.is_official or domain.is_ip) else age
        verdicts.append(score(link, vt, domain, link_age, text))
    return worst(verdicts)


def run(include_hidden=False, show=False):
    results = {}
    problems = []
    for key, (label, name, vt, age) in SCENARIOS.items():
        counts = {"red": 0, "yellow": 0, "green": 0}
        for split, lab, text, _ in CASES:
            if lab != label or (split == "hidden" and not include_hidden):
                continue
            if not extract_links(text):
                continue
            v = verdict_for(text, vt, age)
            counts[v.level] += 1
            if show:
                print(f"[{key}|{lab:4}] {v.level:6} {v.rule:24} {text[:62]}")
            if label == "scam" and v.level == "green":
                problems.append(("SCAM SHOWN GREEN", key, text, v))
            if key == "C" and v.level == "red":
                problems.append(("SAFE SHOWN RED", key, text, v))
        results[key] = counts
    return results, problems


if __name__ == "__main__":
    results, problems = run("--hidden" in sys.argv, "--show" in sys.argv)
    print()
    for key, (label, name, _, _) in SCENARIOS.items():
        c = results[key]
        total = sum(c.values())
        print(f"{key}) {label:4} | {name:32} | red {c['red']:2}  yellow {c['yellow']:2}  green {c['green']:2}   (of {total})")
    print()
    if problems:
        for kind, key, text, v in problems:
            print(f"  {kind} [{key}] rule={v.rule} reasons={[r.code for r in v.reasons]}\n     {text}")
    else:
        print("  No scam was ever shown green, and no safe message was shown red in scenario C.")
