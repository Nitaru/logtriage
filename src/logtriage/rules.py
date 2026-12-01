"""Loading and validating triage rules."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

SEVERITIES = ("critical", "warning")
EVIDENCE = ("found", "suspected")
_REQUIRED = ("id", "title", "severity", "evidence", "pattern", "why", "check")


class RuleError(ValueError):
    """A rules file is malformed."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    evidence: str
    pattern: re.Pattern[str]
    contains: tuple[str, ...]
    why: str
    check: str

    def match(self, message: str) -> re.Match[str] | None:
        if not any(c in message for c in self.contains):
            return None
        return self.pattern.search(message)

    def key(self, m: re.Match[str]) -> str:
        """The value that groups matches into one finding: the first named group that matched, or ""."""
        for value in m.groupdict().values():
            if value:
                return value
        return ""


def _parse(data: dict[str, object], source: str) -> list[Rule]:
    raw = data.get("rule", [])
    if not isinstance(raw, list):
        raise RuleError(f"{source}: [[rule]] entries expected")
    rules = []
    for i, r in enumerate(raw):
        if not isinstance(r, dict):
            raise RuleError(f"{source}: rule {i + 1} is not a table")
        missing = [k for k in _REQUIRED if not isinstance(r.get(k), str) or not r[k]]
        if missing:
            raise RuleError(f"{source}: rule {r.get('id', i + 1)} is missing {', '.join(missing)}")
        if r["severity"] not in SEVERITIES:
            raise RuleError(f"{source}: rule {r['id']}: severity must be one of {SEVERITIES}")
        if r["evidence"] not in EVIDENCE:
            raise RuleError(f"{source}: rule {r['id']}: evidence must be one of {EVIDENCE}")
        contains = r.get("contains")
        if not isinstance(contains, list) or not contains or not all(isinstance(c, str) and c for c in contains):
            raise RuleError(f"{source}: rule {r['id']}: contains must be a non-empty list of strings")
        try:
            pattern = re.compile(r["pattern"])
        except re.error as e:
            raise RuleError(f"{source}: rule {r['id']}: bad pattern: {e}") from e
        rules.append(
            Rule(r["id"], r["title"], r["severity"], r["evidence"], pattern, tuple(contains), r["why"], r["check"])
        )
    return rules


def load(extra: list[Path] | None = None) -> list[Rule]:
    """The built-in rules, then each extra file in order. A rule whose id already exists replaces it."""
    builtin = resources.files("logtriage").joinpath("rules.toml").read_text(encoding="utf-8")
    by_id = {r.id: r for r in _parse(tomllib.loads(builtin), "built-in rules")}
    for path in extra or []:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as e:
            raise RuleError(f"{path}: {e}") from e
        for r in _parse(data, str(path)):
            by_id[r.id] = r
    return list(by_id.values())
