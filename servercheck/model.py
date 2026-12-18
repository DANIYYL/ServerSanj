from dataclasses import dataclass, field
from enum import Enum


class Status(str, Enum):
    OK = "OK"
    SLOW = "SLOW"
    FILTERED = "FILTERED"
    SANCTIONED = "SANCTIONED"
    GEO_BLOCKED = "GEO_BLOCKED"
    UNSTABLE = "UNSTABLE"
    UNKNOWN = "UNKNOWN"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


class Grade(str, Enum):
    GOOD = "GOOD"
    OK = "OK"
    POOR = "POOR"
    BAD = "BAD"


@dataclass
class Result:
    test_id: str
    status: Status
    summary: str
    grade: Grade | None = None
    metrics: dict = field(default_factory=dict)
    evidence: list[dict] = field(default_factory=list)
    duration: float = 0
    skipped_reason: str | None = None


@dataclass
class ServerInfo:
    country: str | None = None
    ipv4: str | None = None
    ipv6: str | None = None
    asn: int | str | None = None
    organization: str | None = None
