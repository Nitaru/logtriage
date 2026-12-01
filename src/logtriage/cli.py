"""Command line entry point.

Exit status: 0 nothing found, 1 findings, 2 usage or runtime error.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path
from typing import TextIO

from . import __version__, lines, report
from .analyze import Analyzer
from .rules import RuleError, load

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logtriage",
        description="First-pass triage of Linux logs: known failure patterns, found versus suspected, with next steps.",
    )
    p.add_argument("paths", nargs="+", type=Path, help="log files or directories (searched recursively, .gz included)")
    p.add_argument("-f", "--format", choices=["text", "markdown", "json"], default="text")
    p.add_argument("--rules", type=Path, action="append", default=[], help="extra TOML rules file (repeatable)")
    p.add_argument(
        "--min-severity", choices=["warning", "critical"], default="warning", help="hide findings below this"
    )
    p.add_argument("--year", type=int, default=date.today().year, help="year for syslog lines (they carry none)")
    p.add_argument("--version", action="version", version=f"logtriage {__version__}")
    return p


def run(argv: list[str], stdout: TextIO, stderr: TextIO) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:  # argparse exits on --help, --version and usage errors
        return EXIT_CLEAN if e.code == 0 else EXIT_ERROR

    try:
        rules = load(args.rules)
        files, binary = lines.files(args.paths)
    except (RuleError, OSError) as e:
        print(f"logtriage: {e}", file=stderr)
        return EXIT_ERROR

    analyzer = Analyzer(rules)
    for f in files:
        try:
            analyzer.feed(str(f), lines.read(f), args.year)
        except OSError as e:
            print(f"logtriage: {f}: {e}", file=stderr)
            return EXIT_ERROR
    result = analyzer.result(len(files))
    if args.min_severity == "critical":
        result.findings = [f for f in result.findings if f.rule.severity == "critical"]

    render = {"text": report.text, "markdown": report.markdown, "json": report.as_json}[args.format]
    stdout.write(render(result, [str(b) for b in binary]))
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN


def main() -> None:
    sys.exit(run(sys.argv[1:], sys.stdout, sys.stderr))
