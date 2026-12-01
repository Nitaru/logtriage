"""The example bundle in the README: findings and timeline must stay as documented."""

import io
import json
from pathlib import Path

from logtriage.cli import run

BUNDLE = Path(__file__).parent.parent / "examples" / "storage-incident"


def test_storage_incident() -> None:
    out = io.StringIO()
    assert run(["-f", "json", "--year", "2026", str(BUNDLE)], out, io.StringIO()) == 1
    doc = json.loads(out.getvalue())
    assert doc["files"] == 2
    found = {(f["rule"], f["key"], f["count"]) for f in doc["findings"]}
    assert found == {
        ("disk-io-error", "nvme0n1", 6),
        ("fs-error", "nvme0n1p1", 1),
        ("nvme-controller-down", "nvme0", 1),
        ("service-restart-loop", "postgresql@16-main.service", 1),
        ("service-failed", "postgresql@16-main.service", 6),
        ("nvme-timeout", "nvme0", 5),
        ("hung-task", "postgres", 1),
        ("hung-task", "xfsaild/nvme0n1p1", 1),
        ("link-down", "eno1", 1),
    }


def test_storage_incident_timeline_shows_the_cause_first() -> None:
    out = io.StringIO()
    run(["--year", "2026", str(BUNDLE)], out, io.StringIO())
    timeline = out.getvalue().split("TIMELINE")[1]
    order = [
        timeline.index(s)
        for s in (
            "NVMe command timeout",
            "NVMe controller reset",
            "Disk I/O error",
            "Filesystem error",
            "Task blocked",
            "Service gave up restarting",
        )
    ]
    assert order == sorted(order)
