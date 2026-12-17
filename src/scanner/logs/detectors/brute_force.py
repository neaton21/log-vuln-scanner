"""Detect SSH brute-force and password-spraying attempts.

Rule: an IP with at least ``threshold`` failed logins inside any ``window``
is flagged HIGH. If that same IP later logs in successfully, the finding is
escalated to CRITICAL, because the attack may have worked.

Known limitation (by design, for now): "low and slow" attacks that stay under
the threshold for every window are not caught. Phase 2's rule engine adds
long-window rules for that.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable

from scanner.models import EventType, Finding, LogEvent, Severity

MAX_EVIDENCE_LINES = 5
SPRAY_USER_COUNT = 3  # distinct usernames from one IP that suggest spraying/enumeration


@dataclass
class BruteForceDetector:
    threshold: int = 5
    window: timedelta = timedelta(seconds=60)
    rule_id: str = "SSH-BRUTE-FORCE"

    def __post_init__(self) -> None:
        if self.threshold < 1:
            raise ValueError("threshold must be at least 1")
        if self.window <= timedelta(0):
            raise ValueError("window must be positive")

    def detect(self, events: Iterable[LogEvent]) -> list[Finding]:
        # "Invalid user" lines are not counted: sshd also logs a matching
        # "Failed password for invalid user" line, so counting both would
        # double-count each attempt.
        failures: dict[str, list[LogEvent]] = defaultdict(list)
        successes: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            if event.src_ip is None:
                continue
            if event.event_type is EventType.AUTH_FAILURE:
                failures[event.src_ip].append(event)
            elif event.event_type is EventType.AUTH_SUCCESS:
                successes[event.src_ip].append(event)

        findings = []
        for ip, fails in failures.items():
            fails.sort(key=lambda e: e.timestamp)
            peak = _peak_in_window(fails, self.window)
            if peak < self.threshold:
                continue
            findings.append(self._finding(ip, fails, successes.get(ip, []), peak))

        findings.sort(key=lambda f: (-f.severity, f.first_seen))
        return findings

    def _finding(
        self, ip: str, fails: list[LogEvent], successes: list[LogEvent], peak: int
    ) -> Finding:
        first, last = fails[0], fails[-1]
        users = sorted({e.user for e in fails if e.user})
        later_logins = sorted(
            (e for e in successes if e.timestamp >= first.timestamp), key=lambda e: e.timestamp
        )
        window_s = int(self.window.total_seconds())

        description = (
            f"{len(fails)} failed SSH logins from {ip} between "
            f"{first.timestamp:%Y-%m-%d %H:%M:%S} and {last.timestamp:%H:%M:%S} "
            f"(peak {peak} in {window_s}s; threshold {self.threshold}). "
            f"Targeted {len(users)} account(s): {', '.join(users) or 'unknown'}."
        )
        if len(users) >= SPRAY_USER_COUNT:
            description += " Many distinct usernames suggests password spraying / user enumeration."

        evidence = [f"line {e.line_no}: {e.raw}" for e in fails[:MAX_EVIDENCE_LINES]]
        if len(fails) > MAX_EVIDENCE_LINES:
            evidence.append(f"... {len(fails) - MAX_EVIDENCE_LINES} more failed attempts")

        if later_logins:
            login = later_logins[0]
            severity = Severity.CRITICAL
            title = f"SSH brute force from {ip} followed by SUCCESSFUL login as '{login.user}'"
            description += (
                f" A successful login as '{login.user}' followed at "
                f"{login.timestamp:%Y-%m-%d %H:%M:%S}: treat the account as compromised."
            )
            evidence.append(f"line {login.line_no}: {login.raw}")
            last_seen = max(last.timestamp, later_logins[-1].timestamp)
        else:
            severity = Severity.HIGH
            title = f"SSH brute force from {ip}"
            last_seen = last.timestamp

        return Finding(
            rule_id=self.rule_id,
            title=title,
            severity=severity,
            description=description,
            source=first.source,
            entity=ip,
            first_seen=first.timestamp,
            last_seen=last_seen,
            evidence=tuple(evidence),
            metadata={
                "src_ip": ip,
                "failed_attempts": len(fails),
                "peak_in_window": peak,
                "window_seconds": window_s,
                "users_targeted": users,
                "successful_logins": [e.user for e in later_logins],
            },
        )


def _peak_in_window(events: list[LogEvent], window: timedelta) -> int:
    """Largest number of events inside any sliding window (events sorted by time)."""
    in_window: deque[LogEvent] = deque()
    peak = 0
    for event in events:
        in_window.append(event)
        while event.timestamp - in_window[0].timestamp > window:
            in_window.popleft()
        peak = max(peak, len(in_window))
    return peak
