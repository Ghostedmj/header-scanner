"""Command-line interface for Header Scanner."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import textwrap
from dataclasses import asdict

from .core import GRADES, LABEL, ScanResult, fetch, parse_raw, scan_headers


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
class Paint:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


INDENT = " " * 12


def wrap(text: str, first: str = "") -> str:
    """Wrap text to the terminal width, keeping continuation lines under the indent."""
    width = max(60, min(shutil.get_terminal_size((100, 24)).columns, 110))
    lines = textwrap.wrap(text, width=width - len(INDENT) - len(first), break_on_hyphens=False) or [""]
    return "\n".join(INDENT + (first if i == 0 else " " * len(first)) + line for i, line in enumerate(lines))


STATUS_COLOR = {"pass": "32", "warn": "33", "fail": "31", "info": "34"}
GRADE_COLOR = {"A+": "1;32", "A": "1;32", "B": "1;36", "C": "1;33", "D": "1;31", "F": "1;31"}
ORDER = {"fail": 0, "warn": 1, "info": 2, "pass": 3}


def print_report(r: ScanResult, paint: Paint) -> None:
    print()
    print(paint(r.target, "1"))
    if r.error:
        print("  " + paint(f"Error: {r.error}", "31"))
        return
    extra = f" · after {r.redirects} redirect{'s' if r.redirects != 1 else ''}" if r.redirects else ""
    print(f"  {r.status_line or 'Headers'}{extra} · {r.header_count} headers read")

    # score bar
    width = 40
    pos = round(r.score / 100 * width)
    bar = "─" * pos + paint("▲", "1;38;5;202") + "─" * (width - pos)
    print(f"\n  Grade {paint(f' {r.grade} ', GRADE_COLOR[r.grade] + ';7')}  {r.score}/100")
    print(f"  F {bar} A+")

    counts = {k: sum(1 for x in r.findings if x.status == k) for k in ORDER}
    words = {"pass": "passed", "warn": "weak", "fail": "missing", "info": "notes"}
    tally = [paint(f"● {counts[k]} {words[k]}", STATUS_COLOR[k]) for k in ("pass", "warn", "fail", "info") if counts[k]]
    print("  " + "   ".join(tally))

    groups = list(dict.fromkeys(x.group for x in r.findings))
    for grp in groups:
        print("\n  " + paint(grp, "1;4"))
        for x in sorted((y for y in r.findings if y.group == grp), key=lambda y: ORDER[y.status]):
            tag = paint(f"[{LABEL[x.status]:<7}]", STATUS_COLOR[x.status])
            print(f"  {tag} {paint(x.name, '1')}")
            print(wrap(x.message))
            if x.value:
                val = x.value if len(x.value) <= 110 else x.value[:107] + "..."
                print(paint(wrap(val), "2"))
            if x.fix:
                print(wrap(x.fix, "Fix: ").replace("Fix: ", paint("Fix: ", "36"), 1))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Grade a website's HTTP security headers.")
    ap.add_argument("targets", nargs="*", help="URL(s) to scan, or - to read raw headers from stdin")
    ap.add_argument("--file", help="read raw headers from a file instead of fetching")
    ap.add_argument("--json", action="store_true", help="print results as JSON")
    ap.add_argument("--no-color", action="store_true", help="disable colored output")
    ap.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    ap.add_argument("--timeout", type=float, default=10, help="request timeout in seconds (default 10)")
    ap.add_argument("--min-grade", choices=GRADES, help="exit 1 if any result grades below this")
    a = ap.parse_args(argv)

    results: list[ScanResult] = []

    def from_text(text: str, label: str):
        h, status, redirects = parse_raw(text)
        if not h:
            results.append(ScanResult(label, None, 0, 0, "F", error="no headers found in input"))
        else:
            results.append(scan_headers(h, label, status, redirects))

    if a.file:
        with open(a.file, encoding="utf-8", errors="replace") as fh:
            from_text(fh.read(), a.file)
    targets = a.targets or ([] if a.file else ["-"])
    for t in targets:
        if t == "-":
            if sys.stdin.isatty():
                print("Paste headers, then press Ctrl-D (Ctrl-Z, Enter on Windows):", file=sys.stderr)
            from_text(sys.stdin.read(), "stdin")
            continue
        try:
            h, status, redirects, final = fetch(t, a.timeout, a.insecure)
            label = t if final.rstrip("/") == t.rstrip("/") else f"{t} → {final}"
            results.append(scan_headers(h, label, status, redirects))
        except Exception as e:  # network, DNS, TLS errors
            reason = getattr(e, "reason", None) or e
            results.append(ScanResult(t, None, 0, 0, "F", error=str(reason)))

    try:
        if a.json:
            print(json.dumps([asdict(r) for r in results], indent=2))
        else:
            paint = Paint(not a.no_color and sys.stdout.isatty())
            for r in results:
                print_report(r, paint)
            print()
    except BrokenPipeError:  # output piped into something like `head` that closed early
        sys.stderr.close()

    if any(r.error for r in results):
        return 2
    if a.min_grade and any(GRADES.index(r.grade) < GRADES.index(a.min_grade) for r in results):
        return 1
    return 0
