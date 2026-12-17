"""Markdown, JSON and SARIF output."""
from __future__ import annotations

import json
import os

from . import __version__
from .checks import Result

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_markdown(results: list[Result]) -> str:
    out = ["# SSH server hardening report", ""]
    if len(results) > 1:
        out += ["| Config | Score | Grade | Critical | High | Medium | Low |", "|---|---:|:---:|---:|---:|---:|---:|"]
        for r in sorted(results, key=lambda r: r.score):
            out.append(f"| {r.path} | {r.score} | {r.grade} | {r.count('critical')} | {r.count('high')} | "
                       f"{r.count('medium')} | {r.count('low')} |")
        out.append("")
    for r in results:
        kind = " (effective config from sshd -T)" if r.effective else ""
        out += [f"## {r.path}{kind}", "", f"Score **{r.score}/100**, grade **{r.grade}**.", ""]
        if not r.findings:
            out += ["No findings.", ""]
            continue
        out += ["| Severity | Finding | Where | Fix |", "|---|---|---|---|"]
        for f in r.findings:
            ctx = f" ({f.context})" if f.context else ""
            fix = f.fix.replace("\n", "<br>")
            out.append(f"| {f.severity.upper()} | {f.title}{ctx} | {f.where} | `{fix}` |")
        out.append("")
    return "\n".join(out)


def to_json(results: list[Result]) -> str:
    return json.dumps([{
        "path": r.path, "score": r.score, "grade": r.grade, "effective": r.effective,
        "findings": [f.__dict__ for f in r.findings],
    } for r in results], indent=2)


def to_sarif(results: list[Result]) -> str:
    rules, seen, items = [], set(), []
    for r in results:
        for f in r.findings:
            if f.rule not in seen:
                seen.add(f.rule)
                rules.append({"id": f.rule, "shortDescription": {"text": f.title.split(":")[0]},
                              "help": {"text": f.fix}})
            loc_file, line = r.path, 1
            if f.where != "default":
                name, _, ln = f.where.rpartition(":")
                line = int(ln) if ln.isdigit() else 1
                loc_file = name if name == r.path else os.path.join(os.path.dirname(r.path), name)
            items.append({
                "ruleId": f.rule, "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}. {f.detail} Fix: {f.fix}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc_file},
                                                    "region": {"startLine": line}}}],
            })
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "sshdaudit", "version": __version__, "rules": rules}},
                     "results": items}]}
    return json.dumps(doc, indent=2)
