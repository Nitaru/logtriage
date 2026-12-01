import io
import json
from pathlib import Path

import pytest

from logtriage.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, run

OOM = "Dec  1 10:00:00 web1 kernel: Out of memory: Killed process 42 (java) total-vm:1kB, anon-rss:1kB"
NFS = "Dec  1 10:00:01 web1 kernel: nfs: server nas01 not responding, still trying"


def _run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = run(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def logdir(tmp_path: Path) -> Path:
    (tmp_path / "syslog").write_text(f"{OOM}\n{NFS}\nDec  1 10:00:02 web1 cron[9]: ok\n")
    return tmp_path


def test_findings_exit_1_and_text_report(logdir: Path) -> None:
    code, out, _ = _run(str(logdir))
    assert code == EXIT_FINDINGS
    assert "1 file(s), 3 lines, 2 finding(s): 1 critical, 1 warning" in out
    assert out.index("FOUND") < out.index("Process killed by the OOM killer: java") < out.index("SUSPECTED")
    assert "syslog:1" in out
    assert "TIMELINE" in out


def test_clean_logs_exit_0(tmp_path: Path) -> None:
    (tmp_path / "syslog").write_text("Dec  1 10:00:02 web1 cron[9]: ok\n")
    code, out, _ = _run(str(tmp_path))
    assert code == EXIT_CLEAN
    assert "0 finding(s)" in out


def test_json_is_valid_and_complete(logdir: Path) -> None:
    code, out, _ = _run("-f", "json", "--year", "2025", str(logdir))
    doc = json.loads(out)
    assert code == EXIT_FINDINGS
    assert [(f["rule"], f["key"], f["count"]) for f in doc["findings"]] == [
        ("oom-kill", "java", 1),
        ("nfs-not-responding", "nas01", 1),
    ]
    assert doc["findings"][0]["first"]["time"] == "2025-12-01T10:00:00"
    assert doc["findings"][0]["first"]["host"] == "web1"


def test_markdown_has_sections(logdir: Path) -> None:
    _, out, _ = _run("-f", "markdown", str(logdir))
    assert "### Found" in out and "### Suspected" in out and "| Time |" in out


def test_min_severity_critical_hides_warnings(logdir: Path) -> None:
    _, out, _ = _run("--min-severity", "critical", "-f", "json", str(logdir))
    assert [f["rule"] for f in json.loads(out)["findings"]] == ["oom-kill"]


def test_extra_rules(logdir: Path, tmp_path: Path) -> None:
    rules = tmp_path / "r.toml"
    rules.write_text(
        '[[rule]]\nid = "cron-ok"\ntitle = "t"\nseverity = "warning"\nevidence = "found"\n'
        "pattern = 'cron\\[\\d+\\]: ok'\ncontains = ['cron']\nwhy = \"w\"\ncheck = \"c\"\n"
    )
    _, out, _ = _run("--rules", str(rules), "-f", "json", str(logdir / "syslog"))
    assert "cron-ok" in [f["rule"] for f in json.loads(out)["findings"]]


def test_binary_file_is_reported_not_read(logdir: Path) -> None:
    (logdir / "system.journal").write_bytes(b"\0\0\0")
    _, out, _ = _run(str(logdir))
    assert "skipped binary file" in out and "journalctl --file" in out


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["/no/such/path"], "/no/such/path"),
        (["--rules", "/no/such/rules.toml", "."], "rules.toml"),
    ],
)
def test_errors_exit_2(argv: list[str], message: str) -> None:
    code, _, err = _run(*argv)
    assert code == EXIT_ERROR
    assert message in err


def test_usage_error_exits_2() -> None:
    assert _run()[0] == EXIT_ERROR
