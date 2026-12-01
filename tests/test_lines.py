import gzip
from datetime import datetime
from pathlib import Path

import pytest

from logtriage.lines import files, parse, read


@pytest.mark.parametrize(
    ("text", "time", "uptime", "host", "message"),
    [
        (
            "2026-12-01T16:38:49+04:00 web1 kernel: Out of memory",
            datetime(2026, 12, 1, 16, 38, 49),
            None,
            "web1",
            "kernel: Out of memory",
        ),
        (
            "2026-12-01T16:38:49.123456Z web1 sshd[1]: hello",
            datetime(2026, 12, 1, 16, 38, 49),
            None,
            "web1",
            "sshd[1]: hello",
        ),
        ("Dec  1 16:38:49 web1 kernel: hello", datetime(2026, 12, 1, 16, 38, 49), None, "web1", "kernel: hello"),
        ("Dec 11 06:01:02 db-2 smartd[9]: hi", datetime(2026, 12, 11, 6, 1, 2), None, "db-2", "smartd[9]: hi"),
        ("[Tue Dec  1 16:38:49 2026] nvme nvme0: hi", datetime(2026, 12, 1, 16, 38, 49), None, None, "nvme nvme0: hi"),
        ("[  123.456789] nvme nvme0: hi", None, 123.456789, None, "nvme nvme0: hi"),
        ("[12345.000001]  leading space kept", None, 12345.000001, None, " leading space kept"),
        ("no timestamp at all", None, None, None, "no timestamp at all"),
    ],
)
def test_parse_formats(text: str, time: datetime | None, uptime: float | None, host: str | None, message: str) -> None:
    assert parse(text, 2026) == (time, uptime, host, message)


def test_syslog_uses_given_year() -> None:
    assert parse("Mar  3 01:02:03 h m", 2024)[0] == datetime(2024, 3, 3, 1, 2, 3)


def test_feb_29_in_a_non_leap_year_is_not_a_crash() -> None:
    assert parse("Feb 29 01:02:03 h m", 2026) == (None, None, None, "Feb 29 01:02:03 h m")


def test_files_recurses_reads_gzip_and_skips_binary(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.log").write_text("one\ntwo\n")
    with gzip.open(tmp_path / "sub" / "b.log.gz", "wt") as f:
        f.write("three\n")
    (tmp_path / "system.journal").write_bytes(b"LPKSHHRH\0\0\0binary")

    text, binary = files([tmp_path])
    assert [p.name for p in text] == ["a.log", "b.log.gz"]
    assert [p.name for p in binary] == ["system.journal"]
    assert list(read(tmp_path / "sub" / "b.log.gz")) == [(1, "three")]


def test_files_missing_path(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        files([tmp_path / "nope"])


def test_read_survives_invalid_utf8(tmp_path: Path) -> None:
    p = tmp_path / "bad.log"
    p.write_bytes(b"ok\n\xff\xfe broken\n")
    assert [n for n, _ in read(p)] == [1, 2]
