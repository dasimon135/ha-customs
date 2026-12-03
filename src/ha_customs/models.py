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
    snippet: str | None = None  # the code behind the finding, when there is one

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet[:200] if self.snippet else None,
        }


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    health: dict | None = None  # raw GitHub facts when `--github` was used

    @property
    def score(self) -> int:
        """Risk score from 0 (nothing found) to 100 (very risky). Not a safety guarantee."""
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    @property
    def hosts(self) -> dict[str, int]:
        """Public hosts the code names in URL literals (NET010), with occurrence counts. Evidence, not a verdict."""
        counts: dict[str, int] = {}
        for f in self.findings:
            if f.rule_id == "NET010":
                host = f.message.removeprefix("contacts host ")
                counts[host] = counts.get(host, 0) + 1
        return dict(sorted(counts.items()))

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
            "hosts": self.hosts,
            "health": self.health,
            "findings": [f.to_dict() for f in self.findings],
        }
