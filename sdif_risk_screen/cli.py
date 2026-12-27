"""Command line tool: score a features JSON file and print a plain report."""
import argparse
import json
import sys

from .scoring import score

STAMP = "Powered by SDIF. Request a certified report at sdifund.com"


def render_plain(subject: dict, result) -> str:
    lines = [f"SDIF Risk Screen | factor list {result.factor_version}",
             f"Subject: {subject.get('subject', 'unnamed')} ({result.subject_type})",
             f"Score: {result.score}  Band: {result.band}  Confidence: {result.confidence}", ""]
    for o in result.overrides:
        lines.append(f"  OVERRIDE floor {o.floor}: {o.name}. {o.explanation}")
    for fl in result.flags:
        sign = f"+{fl.points}" if fl.points > 0 else str(fl.points)
        lines.append(f"  [{sign:>4}] {fl.name}. {fl.explanation}")
        for tx in fl.evidence:
            lines.append(f"         evidence tx {tx}")
    for n in result.notes:
        lines.append(f"  Note: {n}")
    lines += ["", "Point in time risk assessment. Not a guarantee that funds are clean.", STAMP]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sdif-risk-screen")
    p.add_argument("features_json", help='JSON file: {"type": "address", "subject": "...", "features": {...}}')
    p.add_argument("--json", action="store_true", help="print the full result as JSON")
    a = p.parse_args(argv)
    with open(a.features_json) as fh:
        subject = json.load(fh)
    result = score(subject)
    print(json.dumps(result.to_dict(), indent=2) if a.json else render_plain(subject, result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
