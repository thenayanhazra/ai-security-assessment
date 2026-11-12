"""Common data model shared by every adapter and the report."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Rating(StrEnum):
    red = "Red"
    amber = "Amber"
    green = "Green"
    not_assessed = "Not assessed"


class Source(StrEnum):
    threat_model = "threat-model"
    agentlint = "agentlint"
    mcp_redteam = "mcp-redteam"
    fuzzer = "injection-fuzzer"


SOURCE_LABELS = {
    Source.threat_model: "Architecture and infrastructure",
    Source.agentlint: "Agent instruction files",
    Source.mcp_redteam: "Agent tool servers (MCP)",
    Source.fuzzer: "Model and prompt resilience",
}


class Finding(BaseModel):
    """One issue, from any tool, in a common shape."""

    id: str
    source: Source
    rule: str = Field(description="Tool-native rule, category or payload identifier")
    title: str
    severity: Severity
    asset: str = Field(description="What the finding is about: a file, server, endpoint or component")
    evidence: list[str] = Field(default_factory=list)
    recommendation: str = ""
    theme: str
    controls: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return self.severity.rank


class Metric(BaseModel):
    name: str
    value: float
    display: str
    rating: Rating
    note: str = ""


class SourceResult(BaseModel):
    """What one tool contributed to the assessment."""

    source: Source
    ran: bool
    target: str = ""
    detail: str = ""
    tool_version: str = ""
    findings: list[Finding] = Field(default_factory=list)
    metrics: list[Metric] = Field(default_factory=list)
    needs_review: int = 0
    raw_path: str = ""

    @property
    def label(self) -> str:
        return SOURCE_LABELS[self.source]


class Risk(BaseModel):
    """A theme that has findings, written for a non-specialist reader."""

    theme: str
    title: str
    impact: str
    action: str
    rating: Rating
    severity: Severity
    count: int
    sources: list[Source]
    controls: list[str]
    examples: list[str]


class ControlStatus(BaseModel):
    id: str
    title: str
    domain: str
    findings: int
    worst: Severity
    tested_by: list[Source]


class Assessment(BaseModel):
    name: str
    organisation: str
    scope: str
    date: str
    overall: Rating
    summary: list[str]
    results: list[SourceResult]
    risks: list[Risk]
    controls: list[ControlStatus]
    generator: str
