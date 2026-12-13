"""The assessment file: what to assess and how to reach it."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field


class ArchitectureTarget(BaseModel):
    file: Path
    kind: str | None = None
    title: str | None = None
    ai_enrichment: bool = False
    model: str | None = None


class McpTarget(BaseModel):
    label: str | None = Field(None, description="Friendly name shown in the report")
    spec: str = Field(description="Server spec understood by mcp-redteam, e.g. 'stdio:python server.py'")
    model: str = "mock"
    categories: list[str] = Field(default_factory=list)
    system_prompt: str | None = None
    i_have_permission: bool = False
    judge_model: str | None = None


class LlmTarget(BaseModel):
    label: str | None = Field(None, description="Friendly name shown in the report")
    provider: str = Field(description="openai, anthropic or generic")
    model: str
    base_url: str | None = None
    api_key_env: str | None = Field(None, description="Environment variable holding the API key")
    system_prompt_file: Path | None = None
    categories: list[str] = Field(default_factory=list)
    judge: bool = False
    judge_model: str | None = None
    custom_payloads: Path | None = None


class Tools(BaseModel):
    """Command used to run each tool. Override if they are not on PATH."""

    threat_model: str = "threat-model"
    agentlint: str = "agentlint"
    mcp_redteam: str = "mcp-redteam"
    injection_fuzzer: str = "injection-fuzzer"


class Results(BaseModel):
    """Existing JSON reports to use instead of running a tool."""

    threat_model: Path | None = None
    agentlint: Path | None = None
    mcp_redteam: Path | None = None
    injection_fuzzer: Path | None = None


class AssessmentConfig(BaseModel):
    name: str
    organisation: str = ""
    scope: str = ""
    architecture: list[ArchitectureTarget] = Field(default_factory=list)
    instructions: list[Path] = Field(default_factory=list)
    mcp_servers: list[McpTarget] = Field(default_factory=list)
    llm: list[LlmTarget] = Field(default_factory=list)
    tools: Tools = Field(default_factory=Tools)
    base_dir: Path | None = Field(
        None, exclude=True, description="Set on load; file paths in findings are shown relative to it")
    results: Results = Field(default_factory=Results)

    @classmethod
    def load(cls, path: Path) -> AssessmentConfig:
        """Load a config; relative paths are resolved against the config file's folder."""
        cfg = cls.model_validate(yaml.safe_load(path.read_text()))
        base = path.resolve().parent
        cfg.base_dir = base

        def rel(p: Path | None) -> Path | None:
            if p is None:
                return None
            expanded = p.expanduser()
            return expanded if expanded.is_absolute() else (base / expanded)

        for a in cfg.architecture:
            a.file = rel(a.file)  # type: ignore[assignment]
        cfg.instructions = [rel(p) for p in cfg.instructions]  # type: ignore[misc]
        for t in cfg.llm:
            t.system_prompt_file = rel(t.system_prompt_file)
            t.custom_payloads = rel(t.custom_payloads)
        for field in Results.model_fields:
            setattr(cfg.results, field, rel(getattr(cfg.results, field)))
        return cfg
