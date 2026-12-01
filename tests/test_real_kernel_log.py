"""A real kernel log (Docker Desktop VM, arm64, kernel 7.0.14), captured with dmesg -T after deliberately causing
one cgroup OOM kill and one segfault. Everything else in it is a normal boot and container activity."""

import io
import json
from pathlib import Path

from logtriage.cli import run

LOG = Path(__file__).parent / "data" / "real-arm64-dmesg-T.txt"


def test_finds_exactly_the_two_events_caused_on_purpose() -> None:
    out = io.StringIO()
    run(["-f", "json", str(LOG)], out, io.StringIO())
    doc = json.loads(out.getvalue())
    assert doc["lines"] > 800
    assert [(f["rule"], f["key"], f["count"]) for f in doc["findings"]] == [
        ("oom-kill", "python3", 1),
        ("segfault", "python3", 1),
    ]
    assert doc["findings"][0]["first"]["time"] == "2026-12-01T14:31:50"
