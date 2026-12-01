from datetime import datetime

from logtriage.analyze import MAX_SAMPLES, Analyzer, timeline
from logtriage.rules import load

LOG = [
    "2026-12-01T10:00:00+00:00 db1 kernel: nvme nvme0: I/O 1 QID 1 timeout, aborting",
    "2026-12-01T10:00:05+00:00 db1 kernel: nvme nvme0: I/O 2 QID 1 timeout, aborting",
    "2026-12-01T10:00:09+00:00 db2 kernel: nvme nvme0: I/O 3 QID 1 timeout, aborting",
    "2026-12-01T10:00:10+00:00 db1 kernel: nvme nvme0: I/O 4 QID 1 timeout, aborting",
    "2026-12-01T10:00:11+00:00 db1 kernel: nvme nvme1: I/O 9 QID 2 timeout, aborting",
    "2026-12-01T10:01:00+00:00 db1 kernel: I/O error, dev nvme0n1, sector 8 op 0x0:(READ) flags 0x0 phys_seg 1",
    "2026-12-01T10:02:00+00:00 db1 kernel: INFO: task postgres:812 blocked for more than 120 seconds.",
    "2026-12-01T10:03:00+00:00 db1 sshd[3]: Accepted publickey for root",
]


def _result():
    a = Analyzer(load())
    a.feed("bundle/syslog", enumerate(LOG, 1), 2026)
    return a.result(1)


def test_groups_per_key_and_counts() -> None:
    by = {(f.rule.id, f.key): f for f in _result().findings}
    assert set(by) == {
        ("nvme-timeout", "nvme0"),
        ("nvme-timeout", "nvme1"),
        ("disk-io-error", "nvme0n1"),
        ("hung-task", "postgres"),
    }
    nvme0 = by[("nvme-timeout", "nvme0")]
    assert nvme0.count == 4
    assert nvme0.hosts == {"db1", "db2"}
    assert nvme0.first is not None and nvme0.first.number == 1
    assert nvme0.last is not None and nvme0.last.number == 4
    assert [s.number for s in nvme0.samples] == [1, 2, 3][:MAX_SAMPLES]


def test_counts_every_line() -> None:
    assert _result().lines == len(LOG)


def test_order_critical_then_found_then_count() -> None:
    order = [(f.rule.id, f.key) for f in _result().findings]
    assert order == [
        ("disk-io-error", "nvme0n1"),
        ("nvme-timeout", "nvme0"),
        ("nvme-timeout", "nvme1"),
        ("hung-task", "postgres"),
    ]


def test_timeline_reads_as_the_incident_happened() -> None:
    events = [(t, which, f.rule.id, f.key) for t, which, f in timeline(_result().findings)]
    assert events == [
        (datetime(2026, 12, 1, 10, 0, 0), "first", "nvme-timeout", "nvme0"),
        (datetime(2026, 12, 1, 10, 0, 10), "last", "nvme-timeout", "nvme0"),
        (datetime(2026, 12, 1, 10, 0, 11), "first", "nvme-timeout", "nvme1"),
        (datetime(2026, 12, 1, 10, 1, 0), "first", "disk-io-error", "nvme0n1"),
        (datetime(2026, 12, 1, 10, 2, 0), "first", "hung-task", "postgres"),
    ]


def test_lines_without_wall_clock_stay_out_of_the_timeline() -> None:
    a = Analyzer(load())
    a.feed("dmesg", [(1, "[  12.5] nvme nvme0: I/O 1 QID 1 timeout, aborting")], 2026)
    r = a.result(1)
    assert r.findings[0].first is not None and r.findings[0].first.uptime == 12.5
    assert timeline(r.findings) == []
