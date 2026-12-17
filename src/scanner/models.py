"""Core data model shared by every scanner.

Every scanner (logs today, network/CVE later) turns raw input into ``Finding``
objects. Reporting, storage and alerting only ever deal with ``Finding``, so new
scanners plug in without touching the rest of the pipeline.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from None


class EventType(str, Enum):
    AUTH_FAILURE = "auth_failure"
    AUTH_SUCCESS = "auth_success"
    INVALID_USER = "invalid_user"


@dataclass(frozen=True)
class LogEvent:
    """One normalized, security-relevant line from a log file."""

    timestamp: datetime
    source: str
    line_no: int
    host: str
    process: str
    event_type: EventType
    raw: str
    src_ip: str | None = None
    user: str | None = None


@dataclass(frozen=True)
class Finding:
    """Something a scanner thinks a human should look at."""

    rule_id: str
    title: str
    severity: Severity
    description: str
    source: str
    entity: str  # what the finding is about: an IP, a host, a package...
    first_seen: datetime
    last_seen: datetime
    evidence: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)

    @property
    def fingerprint(self) -> str:
        """Stable ID across runs, so later phases can alert only on *new* findings."""
        key = f"{self.rule_id}|{self.source}|{self.entity}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.name,
            "description": self.description,
            "source": self.source,
            "entity": self.entity,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "evidence": list(self.evidence),
            "metadata": self.metadata,
        }
