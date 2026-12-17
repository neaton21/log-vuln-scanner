from datetime import datetime

import pytest

from scanner.logs.parsers import SSHAuthLogParser
from scanner.models import EventType


def parse(*lines, year=2026):
    parser = SSHAuthLogParser(year=year)
    return list(parser.parse_lines(lines, source="test.log")), parser.stats


@pytest.mark.parametrize(
    "line, event_type, user, ip",
    [
        ("Dec 15 03:12:04 web01 sshd[4211]: Failed password for root from 203.0.113.45 port 51234 ssh2",
         EventType.AUTH_FAILURE, "root", "203.0.113.45"),
        ("Dec 15 03:12:04 web01 sshd[4211]: Failed password for invalid user admin from 198.51.100.23 port 5 ssh2",
         EventType.AUTH_FAILURE, "admin", "198.51.100.23"),
        ("Dec 15 03:12:04 web01 sshd[4211]: Failed publickey for bob from 10.0.0.15 port 5 ssh2",
         EventType.AUTH_FAILURE, "bob", "10.0.0.15"),
        ("Dec 15 03:12:04 web01 sshd[4211]: Accepted publickey for alice from 10.0.0.12 port 5 ssh2: ED25519 SHA256:x",
         EventType.AUTH_SUCCESS, "alice", "10.0.0.12"),
        ("Dec 15 03:12:04 web01 sshd[4211]: Invalid user oracle from 198.51.100.23 port 40000",
         EventType.INVALID_USER, "oracle", "198.51.100.23"),
        ("Dec 15 03:12:04 web01 sshd[4211]: Failed password for root from 2001:db8::1 port 22 ssh2",
         EventType.AUTH_FAILURE, "root", "2001:db8::1"),
        ("Dec 15 03:12:04 web01 sshd-session[4211]: Failed password for root from 203.0.113.9 port 1 ssh2",
         EventType.AUTH_FAILURE, "root", "203.0.113.9"),
    ],
)
def test_classifies_ssh_events(line, event_type, user, ip):
    events, stats = parse(line)
    assert len(events) == 1
    e = events[0]
    assert (e.event_type, e.user, e.src_ip) == (event_type, user, ip)
    assert e.timestamp == datetime(2026, 12, 15, 3, 12, 4)
    assert e.host == "web01"
    assert e.line_no == 1
    assert stats.events == 1


def test_single_digit_day_is_space_padded():
    events, _ = parse("Dec  5 09:00:00 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")
    assert events[0].timestamp == datetime(2026, 12, 5, 9, 0, 0)


def test_non_ssh_and_irrelevant_lines_are_skipped():
    events, stats = parse(
        "Dec 15 03:17:00 web01 CRON[99]: pam_unix(cron:session): session opened for user root",
        "Dec 15 03:17:00 web01 sshd[99]: Connection closed by 10.0.0.1 port 22 [preauth]",
    )
    assert events == []
    assert stats.skipped == 2 and stats.malformed == 0


@pytest.mark.parametrize(
    "line",
    [
        "",
        "garbage that is not syslog",
        "Foo 15 03:12:04 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Feb 30 03:12:04 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Dec 15 25:12:04 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "\x00\xff� binary junk",
    ],
)
def test_malformed_lines_are_counted_not_fatal(line):
    events, stats = parse(line)
    assert events == []
    assert stats.malformed == 1


def test_year_rolls_over_at_new_year():
    events, _ = parse(
        "Dec 31 23:59:59 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        "Jan  1 00:00:05 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        year=2025,
    )
    assert [e.timestamp.year for e in events] == [2025, 2026]
