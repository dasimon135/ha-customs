from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

# Major version of the JSON report layout (`report.schema.json`). Adding a field keeps it; renaming,
# removing or changing the meaning of one bumps it. Consumers must ignore fields they do not know.
SCHEMA_VERSION = 1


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
    source: str = "static"  # or "llm": probabilistic, kept apart from the deterministic findings
    confidence: str | None = None  # only for model findings

    def to_dict(self, root: str | None = None) -> dict:
        file, message = self.file, self.message
        if root and file and Path(file).is_relative_to(root):
            # A local scan: report paths inside the scanned folder, not where it sits on this machine.
            file, message = Path(file).relative_to(root).as_posix(), message.replace(root, ".")
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "message": message,
            "file": file,
            "line": self.line,
            "snippet": self.snippet[:200] if self.snippet else None,
            "source": self.source,
            "confidence": self.confidence,
        }


@dataclass
class LLMResult:
    """What a model review added. A complement: nothing here enters `Report.score`."""

    provider: str
    model: str
    prompt_version: str
    sent: list[str] = field(default_factory=list)
    not_sent: list[str] = field(default_factory=list)
    status: str = ""
    served_model: str | None = None
    findings: list[Finding] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)  # model findings that could not be verified
    cached: bool = False
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def score(self) -> int:
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "score": self.score,
            "provider": self.provider,
            "model": self.model,
            "served_model": self.served_model,
            "prompt_version": self.prompt_version,
            "cached": self.cached,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "sent": self.sent,
            "not_sent": self.not_sent,
            "rejected": self.rejected,
            "findings": [f.to_dict() for f in ordered(self.findings)],
        }


def ordered(findings: list[Finding]) -> list[Finding]:
    """Most severe first, then by place: the same input always serialises the same way."""
    return sorted(findings, key=lambda f: (-f.severity, f.file or "", f.line or 0, f.rule_id, f.message))


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    health: dict | None = None  # raw GitHub facts when `--github` was used
    llm: LLMResult | None = None  # model review when `--llm` was used
    kind: str = "scan"  # "scan", "diff" or "release": which layout `to_dict` produces
    root: str | None = None  # the local folder scanned; JSON paths are relative to it
    counted: dict | None = None  # files seen, for `coverage`; None when the report is not built from files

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
    def release_zip(self) -> bool | None:
        """Whether the release archive was compared with its tag; None when there is none to compare."""
        return None

    @property
    def coverage(self) -> dict | None:
        """What the audit read and what it could not (coverage.py)."""
        if self.counted is None:
            return None
        from .coverage import coverage

        return coverage(self.findings, self.counted, self.root, self.release_zip)

    @property
    def capabilities(self) -> list[str]:
        """What the audited code can do (capabilities.py): evidence, not a verdict, never scored."""
        from .capabilities import capabilities

        return capabilities(self.findings)

    @property
    def level(self) -> str:
        s = self.score
        if s >= 60:
            return "high"
        if s >= 25:
            return "medium"
        return "low"

    @property
    def public_target(self) -> str:
        """`target` for a report that leaves this machine: a local scan is named by its folder, not its path."""
        return Path(self.root).resolve().name if self.root else self.target

    def header(self) -> dict:
        from . import __version__

        return {"schema_version": SCHEMA_VERSION, "kind": self.kind,
                "tool": {"name": "ha-customs", "version": __version__}}

    def to_dict(self) -> dict:
        return self.header() | {
            "target": self.public_target,
            "score": self.score,
            "level": self.level,
            "hosts": self.hosts,
            "capabilities": self.capabilities,
            "coverage": self.coverage,
            "health": self.health,
            "llm": self.llm.to_dict() if self.llm else None,
            "findings": [f.to_dict(self.root) for f in ordered(self.findings)],
        }
