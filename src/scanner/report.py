"""Render findings for humans (text) and machines (JSON)."""

from __future__ import annotations

import json
from typing import Mapping, Sequence

from scanner.logs.parsers import ParseStats
from scanner.models import Finding


def render_text(findings: Sequence[Finding], stats: Mapping[str, ParseStats]) -> str:
    out = []
    for path, s in stats.items():
        out.append(
            f"Scanned {path}: {s.lines} lines, {s.events} SSH auth events, "
            f"{s.skipped} other, {s.malformed} malformed"
        )
    out.append("")

    if not findings:
        out.append("No findings.")
        return "\n".join(out)

    out.append(f"{len(findings)} finding(s)")
    for f in findings:
        out.append("")
        out.append(f"[{f.severity.name}] {f.rule_id}  {f.title}")
        out.append(f"  id:       {f.fingerprint}")
        out.append(f"  when:     {f.first_seen:%Y-%m-%d %H:%M:%S} -> {f.last_seen:%Y-%m-%d %H:%M:%S}")
        out.append(f"  details:  {f.description}")
        out.append("  evidence:")
        out.extend(f"    {line}" for line in f.evidence)
    return "\n".join(out)


def render_json(findings: Sequence[Finding], stats: Mapping[str, ParseStats]) -> str:
    return json.dumps(
        {
            "files": {path: vars(s) for path, s in stats.items()},
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )
