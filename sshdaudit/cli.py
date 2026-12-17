"""Command line: sshdaudit CONFIG [CONFIG ...]"""
from __future__ import annotations

import argparse
import sys

from .checks import SEVERITY_ORDER, audit, fix_snippet
from .parser import ParseError, parse
from .report import to_json, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sshdaudit",
                                 description="Audit sshd_config files or `sshd -T` output against hardening guidance.")
    ap.add_argument("configs", nargs="+", help="sshd_config files or saved `sshd -T` output, one per server")
    ap.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    ap.add_argument("--out", help="write the report here instead of stdout")
    ap.add_argument("--fix-snippet", metavar="FILE", help="write a hardening drop-in for the findings")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="high",
                    help="exit 1 if any finding is at or above this severity (default: high)")
    ap.add_argument("--min-score", type=int, default=0, help="exit 1 if any config scores below this")
    ap.add_argument("--base-dir", help="directory that relative Include paths are resolved from (default: the config's folder)")
    a = ap.parse_args(argv)

    results = []
    for path in a.configs:
        try:
            results.append(audit(parse(path, a.base_dir)))
        except ParseError as e:
            print(f"sshdaudit: {e}", file=sys.stderr)
            return 2

    text = {"md": to_markdown, "json": to_json, "sarif": to_sarif}[a.format](results)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    if a.fix_snippet:
        with open(a.fix_snippet, "w", encoding="utf-8") as fh:
            fh.write(fix_snippet(results))

    threshold = SEVERITY_ORDER.index(a.fail_on)
    failed = any(SEVERITY_ORDER.index(f.severity) >= threshold for r in results for f in r.findings)
    failed = failed or any(r.score < a.min_score for r in results)
    return 1 if failed else 0
