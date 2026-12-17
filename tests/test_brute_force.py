from datetime import datetime, timedelta

import pytest

from scanner.logs.detectors import BruteForceDetector
from scanner.models import EventType, LogEvent, Severity

T0 = datetime(2026, 12, 15, 3, 0, 0)


def event(seconds, event_type=EventType.AUTH_FAILURE, ip="203.0.113.45", user="root"):
    return LogEvent(
        timestamp=T0 + timedelta(seconds=seconds),
        source="test.log",
        line_no=int(seconds) + 1,
        host="web01",
        process="sshd",
        event_type=event_type,
        raw=f"<{event_type.value} {user} {ip}>",
        src_ip=ip,
        user=user,
    )


def failures(n, every=5, **kw):
    return [event(i * every, **kw) for i in range(n)]


def test_below_threshold_is_not_flagged():
    assert BruteForceDetector(threshold=5).detect(failures(4)) == []


def test_threshold_within_window_is_high():
    [f] = BruteForceDetector(threshold=5).detect(failures(5))
    assert f.severity is Severity.HIGH
    assert f.entity == "203.0.113.45"
    assert f.metadata["failed_attempts"] == 5
    assert f.metadata["peak_in_window"] == 5


def test_failures_spread_beyond_window_are_not_flagged():
    # 10 failures, 2 minutes apart: never more than 1 per 60s window.
    assert BruteForceDetector(threshold=5).detect(failures(10, every=120)) == []


def test_success_after_attack_escalates_to_critical():
    events = failures(6) + [event(40, EventType.AUTH_SUCCESS, user="deploy")]
    [f] = BruteForceDetector(threshold=5).detect(events)
    assert f.severity is Severity.CRITICAL
    assert f.metadata["successful_logins"] == ["deploy"]
    assert "deploy" in f.title
    assert f.last_seen == T0 + timedelta(seconds=40)


def test_success_before_attack_does_not_escalate():
    events = [event(-3600, EventType.AUTH_SUCCESS)] + failures(6)
    [f] = BruteForceDetector(threshold=5).detect(events)
    assert f.severity is Severity.HIGH


def test_success_from_other_ip_does_not_escalate():
    events = failures(6) + [event(40, EventType.AUTH_SUCCESS, ip="10.0.0.12")]
    [f] = BruteForceDetector(threshold=5).detect(events)
    assert f.severity is Severity.HIGH


def test_invalid_user_lines_are_not_double_counted():
    events = failures(4) + [event(i, EventType.INVALID_USER) for i in range(10)]
    assert BruteForceDetector(threshold=5).detect(events) == []


def test_spraying_is_called_out():
    events = [event(i * 3, user=u) for i, u in enumerate(["admin", "test", "oracle", "pi", "git"])]
    [f] = BruteForceDetector(threshold=5).detect(events)
    assert f.metadata["users_targeted"] == ["admin", "git", "oracle", "pi", "test"]
    assert "spraying" in f.description


def test_one_finding_per_ip_and_unordered_input():
    events = failures(6, ip="203.0.113.1") + failures(6, ip="203.0.113.2")
    findings = BruteForceDetector(threshold=5).detect(list(reversed(events)))
    assert sorted(f.entity for f in findings) == ["203.0.113.1", "203.0.113.2"]


def test_fingerprint_is_stable_across_runs():
    a = BruteForceDetector().detect(failures(6))[0]
    b = BruteForceDetector().detect(failures(8))[0]
    assert a.fingerprint == b.fingerprint


@pytest.mark.parametrize("kwargs", [{"threshold": 0}, {"window": timedelta(0)}])
def test_rejects_invalid_config(kwargs):
    with pytest.raises(ValueError):
        BruteForceDetector(**kwargs)
