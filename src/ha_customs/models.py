from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


# Points added to the risk score per finding, by severity.
WEIGHTS = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 5,
    Severity.HIGH: 15,
    Severity.CRITICAL: 40,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    file: str | None = None
    line: int | None = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "message": self.message,
            "file": self.file,
            "line": self.line,
        }


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Risk score from 0 (nothing found) to 100 (very risky). Not a safety guarantee."""
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    @property
    def level(self) -> str:
        s = self.score
        if s >= 60:
            return "high"
        if s >= 25:
            return "medium"
        return "low"

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "score": self.score,
            "level": self.level,
            "findings": [f.to_dict() for f in self.findings],
        }
