"""Data types shared by every check."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    description: str
    recommendation: str
    evidence: str = ""
    fixes: dict[str, str] = field(default_factory=dict)  # platform -> config snippet
    references: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity {self.severity!r}")

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Passed:
    """A check that ran and found nothing wrong. Shown in reports so a client
    sees what is already in good shape, not only what is broken."""

    id: str
    title: str
    category: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    passed: list[Passed] = field(default_factory=list)
    tech: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def ok(self, id: str, title: str, category: str) -> None:
        self.passed.append(Passed(id, title, category))

    def merge(self, other: "CheckResult") -> None:
        self.findings += other.findings
        self.passed += other.passed
        self.tech.update(other.tech)
        self.errors += other.errors
