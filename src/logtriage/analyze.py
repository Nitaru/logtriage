"""Matching rules against lines and grouping the matches into findings."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from .lines import Line, make
from .rules import Rule

MAX_SAMPLES = 3


@dataclass
class Finding:
    rule: Rule
    key: str  # device, process, unit... or "" when the rule has no named group
    count: int = 0
    first: Line | None = None
    last: Line | None = None
    hosts: set[str] = field(default_factory=set)
    samples: list[Line] = field(default_factory=list)

    def add(self, line: Line) -> None:
        self.count += 1
        if self.first is None:
            self.first = line
        self.last = line
        if line.host:
            self.hosts.add(line.host)
        if len(self.samples) < MAX_SAMPLES:
            self.samples.append(line)


@dataclass
class Result:
    findings: list[Finding]
    lines: int
    files: int


class Analyzer:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        # One search for every rule's literals rejects the lines that cannot match anything (nearly all of them).
        # It is about 20 times faster than one combined regex of all the patterns, measured on real logs.
        literals = sorted({c for r in rules for c in r.contains}, key=len, reverse=True)
        self._any = re.compile("|".join(map(re.escape, literals)))
        self._findings: dict[tuple[str, str], Finding] = {}
        self.lines = 0

    def feed(self, file: str, lines: Iterable[tuple[int, str]], year: int) -> None:
        """Lines that match no rule anywhere are skipped before their timestamp is parsed, which is the slow part."""
        for number, text in lines:
            self.lines += 1
            if not self._any.search(text):
                continue
            line = make(file, number, text, year)
            for rule in self.rules:
                if m := rule.match(line.message):
                    k = (rule.id, rule.key(m))
                    if k not in self._findings:
                        self._findings[k] = Finding(rule, k[1])
                    self._findings[k].add(line)

    def result(self, files: int) -> Result:
        order = {"critical": 0, "warning": 1}
        findings = sorted(
            self._findings.values(),
            key=lambda f: (order[f.rule.severity], f.rule.evidence != "found", -f.count, f.rule.id, f.key),
        )
        return Result(findings, self.lines, files)


def timeline(findings: list[Finding]) -> list[tuple[datetime, str, Finding]]:
    """First and last occurrence of each finding that has wall-clock times, oldest first."""
    events: list[tuple[datetime, str, Finding]] = []
    for f in findings:
        if f.first and f.first.time:
            events.append((f.first.time, "first", f))
        if f.last and f.last.time and f.count > 1 and f.last is not f.first:
            events.append((f.last.time, "last", f))
    return sorted(events, key=lambda e: e[0])
