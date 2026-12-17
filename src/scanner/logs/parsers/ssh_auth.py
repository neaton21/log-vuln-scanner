"""Parser for OpenSSH entries in syslog-style auth logs.

Handles the format written to ``/var/log/auth.log`` (Debian/Ubuntu) and
``/var/log/secure`` (RHEL/Fedora), e.g.::

    Dec 15 03:12:04 web01 sshd[4211]: Failed password for root from 203.0.113.45 port 51234 ssh2

Log files are untrusted input: lines that don't parse are counted and skipped,
never allowed to crash the scan.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Iterator

from scanner.models import EventType, LogEvent

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1
)}

_SYSLOG_LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# Order matters: the first pattern that matches wins.
_MESSAGE_PATTERNS: list[tuple[EventType, re.Pattern[str]]] = [
    (EventType.AUTH_FAILURE, re.compile(
        r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+) port \d+"
    )),
    (EventType.AUTH_SUCCESS, re.compile(
        r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"
    )),
    (EventType.INVALID_USER, re.compile(
        r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)"
    )),
]

# Syslog timestamps have no year. If time jumps backwards by more than this,
# assume the log crossed New Year (Dec 31 -> Jan 1).
_YEAR_ROLLOVER_GAP = timedelta(days=30)


@dataclass
class ParseStats:
    lines: int = 0
    events: int = 0
    skipped: int = 0    # valid syslog, but not an SSH auth event (cron, sudo, ...)
    malformed: int = 0  # not recognizable as syslog at all


class SSHAuthLogParser:
    name = "ssh-auth"

    def __init__(self, year: int | None = None) -> None:
        self.year = year if year is not None else datetime.now().year
        self.stats = ParseStats()

    def parse_file(self, path: str | Path) -> Iterator[LogEvent]:
        path = Path(path)
        with path.open(encoding="utf-8", errors="replace") as fh:
            yield from self.parse_lines(fh, source=str(path))

    def parse_lines(self, lines: Iterable[str], source: str = "<input>") -> Iterator[LogEvent]:
        year = self.year
        previous: datetime | None = None

        for line_no, line in enumerate(lines, start=1):
            self.stats.lines += 1
            line = line.rstrip("\r\n")

            m = _SYSLOG_LINE.match(line)
            timestamp = _timestamp(m, year) if m else None
            if timestamp is None:
                self.stats.malformed += 1
                continue

            if previous is not None and previous - timestamp > _YEAR_ROLLOVER_GAP:
                year += 1
                timestamp = _timestamp(m, year)
                if timestamp is None:
                    self.stats.malformed += 1
                    continue
            previous = timestamp

            # OpenSSH 9.8+ logs per-connection work as "sshd-session".
            if not m["process"].startswith("sshd"):
                self.stats.skipped += 1
                continue

            event = _classify(m["message"])
            if event is None:
                self.stats.skipped += 1
                continue

            event_type, user, ip = event
            self.stats.events += 1
            yield LogEvent(
                timestamp=timestamp,
                source=source,
                line_no=line_no,
                host=m["host"],
                process=m["process"],
                event_type=event_type,
                raw=line,
                src_ip=ip,
                user=user or None,
            )


def _timestamp(m: re.Match[str], year: int) -> datetime | None:
    month = _MONTHS.get(m["month"])
    if month is None:
        return None
    try:
        return datetime(
            year, month, int(m["day"]), int(m["hour"]), int(m["minute"]), int(m["second"])
        )
    except ValueError:  # e.g. Feb 30, or hour 25
        return None


def _classify(message: str) -> tuple[EventType, str, str] | None:
    for event_type, pattern in _MESSAGE_PATTERNS:
        pm = pattern.match(message)
        if pm:
            return event_type, pm["user"], pm["ip"]
    return None
