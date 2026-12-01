"""Rendering a Result as text, Markdown or JSON."""

from __future__ import annotations

import json

from .analyze import Finding, Result, timeline
from .lines import Line

SAMPLE_WIDTH = 160


def _when(line: Line | None) -> str:
    if line is None:
        return "-"
    if line.time:
        return line.time.isoformat(sep=" ")
    if line.uptime is not None:
        return f"{line.uptime:.3f}s after boot"
    return "no timestamp"


def _name(f: Finding) -> str:
    return f"{f.rule.title}: {f.key}" if f.key else f.rule.title


def _span(f: Finding) -> str:
    if f.count == 1:
        return _when(f.first)
    return f"{_when(f.first)} .. {_when(f.last)}"


def _clip(text: str) -> str:
    return text if len(text) <= SAMPLE_WIDTH else text[: SAMPLE_WIDTH - 3] + "..."


def _summary(r: Result) -> str:
    crit = sum(f.rule.severity == "critical" for f in r.findings)
    return (
        f"{r.files} file(s), {r.lines:,} lines, {len(r.findings)} finding(s): "
        f"{crit} critical, {len(r.findings) - crit} warning"
    )


def _sections(r: Result) -> list[tuple[str, str, list[Finding]]]:
    return [
        ("Found", "the log line itself proves it happened", [f for f in r.findings if f.rule.evidence == "found"]),
        ("Suspected", "a symptom: confirm the cause", [f for f in r.findings if f.rule.evidence == "suspected"]),
    ]


def text(r: Result, skipped: list[str]) -> str:
    out = [f"logtriage: {_summary(r)}"]
    for s in skipped:
        out.append(f"skipped binary file: {s} (for a journal file, run: journalctl --file FILE -o short-iso)")
    for title, hint, fs in _sections(r):
        if not fs:
            continue
        out += ["", f"{title.upper()} ({hint})"]
        for f in fs:
            hosts = f"  on {', '.join(sorted(f.hosts))}" if f.hosts else ""
            out.append(f"  {f.rule.severity.upper():8}  {_name(f)}  x{f.count}  {_span(f)}{hosts}")
            out.append(f"            why:   {f.rule.why}")
            out.append(f"            check: {f.rule.check}")
            for line in f.samples:
                out.append(f"            > {line.file}:{line.number}  {_clip(line.text)}")
    events = timeline(r.findings)
    if events:
        out += ["", "TIMELINE (first and last occurrence)"]
        for t, which, f in events:
            out.append(f"  {t.isoformat(sep=' ')}  {which:5}  {f.rule.severity:8}  {_name(f)}")
    return "\n".join(out) + "\n"


def markdown(r: Result, skipped: list[str]) -> str:
    out = ["## logtriage", "", _summary(r)]
    for s in skipped:
        out += ["", f"Skipped binary file `{s}`."]
    for title, hint, fs in _sections(r):
        if not fs:
            continue
        out += ["", f"### {title} ({hint})"]
        for f in fs:
            out += ["", f"**{f.rule.severity.upper()}: {_name(f)}** (x{f.count}, {_span(f)})", ""]
            if f.hosts:
                out.append(f"- Hosts: {', '.join(sorted(f.hosts))}")
            out += [f"- Why: {f.rule.why}", f"- Check: {f.rule.check}", "", "```"]
            out += [f"{line.file}:{line.number}  {_clip(line.text)}" for line in f.samples]
            out.append("```")
    events = timeline(r.findings)
    if events:
        out += ["", "### Timeline", "", "| Time | | Finding |", "|---|---|---|"]
        out += [f"| {t.isoformat(sep=' ')} | {which} | {_name(f)} |" for t, which, f in events]
    return "\n".join(out) + "\n"


def as_json(r: Result, skipped: list[str]) -> str:
    def line(x: Line | None) -> dict[str, object] | None:
        if x is None:
            return None
        return {
            "file": x.file,
            "line": x.number,
            "text": x.text,
            "time": x.time.isoformat() if x.time else None,
            "uptime": x.uptime,
            "host": x.host,
        }

    doc = {
        "files": r.files,
        "lines": r.lines,
        "skipped": skipped,
        "findings": [
            {
                "rule": f.rule.id,
                "title": f.rule.title,
                "severity": f.rule.severity,
                "evidence": f.rule.evidence,
                "key": f.key,
                "count": f.count,
                "hosts": sorted(f.hosts),
                "first": line(f.first),
                "last": line(f.last),
                "samples": [line(s) for s in f.samples],
                "why": f.rule.why,
                "check": f.rule.check,
            }
            for f in r.findings
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
