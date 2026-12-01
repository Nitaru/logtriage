from pathlib import Path

import pytest

from logtriage.rules import RuleError, load

GOOD = """
[[rule]]
id = "{id}"
title = "Custom"
severity = "warning"
evidence = "found"
pattern = 'my-app: (?P<code>E\\d+) fatal'
contains = ["my-app"]
why = "w"
check = "c"
"""


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "extra.toml"
    p.write_text(text)
    return p


def test_builtin_rules_load() -> None:
    ids = [r.id for r in load()]
    assert len(ids) == len(set(ids)) >= 20


def test_extra_rule_is_added(tmp_path: Path) -> None:
    rules = load([_write(tmp_path, GOOD.format(id="my-app"))])
    assert rules[-1].id == "my-app"
    assert len(rules) == len(load()) + 1


def test_extra_rule_replaces_builtin_with_same_id(tmp_path: Path) -> None:
    rules = load([_write(tmp_path, GOOD.format(id="disk-full"))])
    assert len(rules) == len(load())
    assert next(r for r in rules if r.id == "disk-full").title == "Custom"


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (GOOD.format(id="x").replace('severity = "warning"', 'severity = "panic"'), "severity must be"),
        (GOOD.format(id="x").replace('evidence = "found"', 'evidence = "maybe"'), "evidence must be"),
        (GOOD.format(id="x").replace('why = "w"\n', ""), "missing why"),
        (GOOD.format(id="x").replace("(?P<code>E\\d+)", "(unclosed"), "bad pattern"),
        (GOOD.format(id="x").replace('contains = ["my-app"]', "contains = []"), "contains must be"),
        ("[[rule]\nid=", "extra.toml"),
    ],
)
def test_bad_rules_file_is_reported(tmp_path: Path, text: str, error: str) -> None:
    with pytest.raises(RuleError, match=error):
        load([_write(tmp_path, text)])
