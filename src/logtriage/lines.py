"""Reading log files line by line and splitting each line into time, host and message."""

from __future__ import annotations

import gzip
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO


@dataclass(frozen=True)
class Line:
    file: str
    number: int
    text: str  # the whole line, for samples
    message: str  # the part after the timestamp and host, which rules search
    time: datetime | None  # wall-clock time when the format has one (local time, no time zone)
    uptime: float | None  # seconds since boot, for raw dmesg
    host: str | None


# 2026-12-01T16:38:49+04:00 host message  (journalctl -o short-iso, RFC 3339 syslog)
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(\S+)\s(.*)$")
# Dec  1 16:38:49 host message  (traditional syslog, journalctl default output; no year)
_SYSLOG = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+(\S+)\s(.*)$")
# [Tue Dec  1 16:38:49 2026] message  (dmesg -T)
_DMESG_T = re.compile(r"^\[([A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\]\s?(.*)$")
# [12345.678901] message  (dmesg)
_DMESG = re.compile(r"^\[\s*(\d+\.\d+)\]\s?(.*)$")


def parse(text: str, year: int) -> tuple[datetime | None, float | None, str | None, str]:
    """Returns (time, uptime, host, message). Unknown formats keep the whole line as the message."""
    if m := _ISO.match(text):
        return datetime.fromisoformat(m[1].replace(" ", "T")), None, m[2], m[3]
    if m := _SYSLOG.match(text):
        try:
            t = datetime.strptime(f"{year} {m[1]}", "%Y %b %d %H:%M:%S")
        except ValueError:  # Feb 29 in a non-leap year, or not a date after all
            return None, None, None, text
        return t, None, m[2], m[3]
    if m := _DMESG_T.match(text):
        return datetime.strptime(m[1], "%a %b %d %H:%M:%S %Y"), None, None, m[2]
    if m := _DMESG.match(text):
        return None, float(m[1]), None, m[2]
    return None, None, None, text


def _open(path: Path) -> IO[str]:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open(encoding="utf-8", errors="replace")


def _is_binary(path: Path) -> bool:
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rb") as f:
            return b"\0" in f.read(4096)
    except OSError:
        return True


def files(paths: list[Path]) -> tuple[list[Path], list[Path]]:
    """Expands directories recursively. Returns (text files to read, binary files skipped), both sorted."""
    found: list[Path] = []
    for p in paths:
        if p.is_dir():
            found.extend(f for f in p.rglob("*") if f.is_file())
        elif p.is_file():
            found.append(p)
        else:
            raise FileNotFoundError(p)
    text: list[Path] = []
    binary: list[Path] = []
    for f in sorted(set(found)):
        (binary if _is_binary(f) else text).append(f)
    return text, binary


def read(path: Path) -> Iterator[tuple[int, str]]:
    """Streams one file as (line number, text). Memory use does not depend on the file size."""
    with _open(path) as f:
        for n, raw in enumerate(f, 1):
            yield n, raw.rstrip("\n")


def make(file: str, number: int, text: str, year: int) -> Line:
    time, uptime, host, message = parse(text, year)
    return Line(file, number, text, message, time, uptime, host)
