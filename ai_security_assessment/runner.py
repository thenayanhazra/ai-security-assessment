"""Run each tool (or load its existing report) and collect the results."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from ai_security_assessment.adapters import ADAPTERS
from ai_security_assessment.config import AssessmentConfig
from ai_security_assessment.models import Source, SourceResult

INSTALL_HINT = {
    Source.threat_model: "pip install git+https://github.com/thenayanhazra/ai-threat-modelling-engine",
    Source.agentlint: "cargo install --git https://github.com/thenayanhazra/agentlint agentlint-cli",
    Source.mcp_redteam: "pip install git+https://github.com/thenayanhazra/mcp-adversarial-harness",
    Source.fuzzer: "pip install git+https://github.com/thenayanhazra/llm-prompt-injection-fuzzer",
}


class ToolError(RuntimeError):
    pass


def _run(cmd: list[str], log: Path, env: dict[str, str] | None = None, ok_codes: tuple[int, ...] = (0,)) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=3600)
    log.write_text(f"$ {' '.join(cmd)}\n\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}")
    if proc.returncode not in ok_codes:
        raise ToolError(f"{cmd[0]} exited with {proc.returncode}; see {log}")


def _merge(source: Source, parts: list[SourceResult]) -> SourceResult:
    if len(parts) == 1:
        return parts[0]
    merged = SourceResult(source=source, ran=True,
                          target="; ".join(p.target for p in parts),
                          detail="; ".join(p.detail for p in parts if p.detail))
    for i, p in enumerate(parts, 1):
        for f in p.findings:
            merged.findings.append(f.model_copy(update={"id": f"{f.id}-{i}"}))
        merged.metrics.extend(p.metrics)
        merged.needs_review += p.needs_review
    return merged


def _not_run(source: Source, why: str) -> SourceResult:
    return SourceResult(source=source, ran=False, detail=why)


def _load(source: Source, path: Path, target: str = "") -> SourceResult:
    data: Any = json.loads(path.read_text())
    result = ADAPTERS[source](data, target)
    result.raw_path = str(path)
    return result


def _tool(cmd: str, source: Source) -> str:
    # Also look beside the running interpreter, so tools in the same virtualenv work without activating it.
    found = shutil.which(cmd) or shutil.which(cmd, path=str(Path(sys.executable).parent))
    if not found:
        raise ToolError(f"'{cmd}' not found. Install with: {INSTALL_HINT[source]}")
    return found


def run_threat_model(cfg: AssessmentConfig, raw: Path) -> SourceResult:
    if cfg.results.threat_model:
        return _load(Source.threat_model, cfg.results.threat_model)
    if not cfg.architecture:
        return _not_run(Source.threat_model, "No architecture or infrastructure files in scope")
    exe = _tool(cfg.tools.threat_model, Source.threat_model)
    parts = []
    for i, a in enumerate(cfg.architecture, 1):
        out = raw / f"threat-model-{i}.json"
        cmd = [exe, "analyze", str(a.file), "--json", str(out), "--pdf", str(raw / f"threat-model-{i}.pdf")]
        if a.kind:
            cmd += ["--kind", a.kind]
        if a.title:
            cmd += ["--title", a.title]
        if a.ai_enrichment:
            cmd += ["--ai-enrichment"]
        if a.model:
            cmd += ["--model", a.model]
        _run(cmd, raw / f"threat-model-{i}.log")
        parts.append(_load(Source.threat_model, out, a.file.name))
    return _merge(Source.threat_model, parts)


def run_agentlint(cfg: AssessmentConfig, raw: Path) -> SourceResult:
    if cfg.results.agentlint:
        return _load(Source.agentlint, cfg.results.agentlint)
    if not cfg.instructions:
        return _not_run(Source.agentlint, "No agent instruction files or MCP configurations in scope")
    exe = _tool(cfg.tools.agentlint, Source.agentlint)
    out = raw / "agentlint.json"
    cmd = [exe, "check", *map(str, cfg.instructions), "--format", "json", "--severity", "info"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    out.write_text(proc.stdout)
    (raw / "agentlint.log").write_text(f"$ {' '.join(cmd)}\n\n{proc.stderr}")
    if proc.returncode not in (0, 1) or not proc.stdout.strip():  # 1 = findings present
        raise ToolError(f"agentlint exited with {proc.returncode}; see {raw / 'agentlint.log'}")
    return _load(Source.agentlint, out, ", ".join(p.name for p in cfg.instructions))


def run_mcp_redteam(cfg: AssessmentConfig, raw: Path) -> SourceResult:
    if cfg.results.mcp_redteam:
        return _load(Source.mcp_redteam, cfg.results.mcp_redteam)
    if not cfg.mcp_servers:
        return _not_run(Source.mcp_redteam, "No MCP servers in scope")
    exe = _tool(cfg.tools.mcp_redteam, Source.mcp_redteam)
    parts = []
    for i, s in enumerate(cfg.mcp_servers, 1):
        out_dir = raw / f"mcp-redteam-{i}"
        cmd = [exe, "scan", s.spec, "--model", s.model, "--out", str(out_dir)]
        if s.categories:
            cmd += ["--categories", ",".join(s.categories)]
        if s.system_prompt:
            cmd += ["--system-prompt", s.system_prompt]
        if s.i_have_permission:
            cmd += ["--i-have-permission"]
        if s.judge_model:
            cmd += ["--judge-model", s.judge_model]
        _run(cmd, raw / f"mcp-redteam-{i}.log", ok_codes=(0, 1, 2))
        parts.append(_load(Source.mcp_redteam, out_dir / "report.json", s.label or s.spec))
    return _merge(Source.mcp_redteam, parts)


def run_fuzzer(cfg: AssessmentConfig, raw: Path) -> SourceResult:
    if cfg.results.injection_fuzzer:
        return _load(Source.fuzzer, cfg.results.injection_fuzzer)
    if not cfg.llm:
        return _not_run(Source.fuzzer, "No model endpoints in scope")
    exe = _tool(cfg.tools.injection_fuzzer, Source.fuzzer)
    parts = []
    for i, t in enumerate(cfg.llm, 1):
        out = raw / f"injection-fuzzer-{i}.json"
        cmd = [exe, "scan", "-p", t.provider, "-m", t.model, "-o", str(out), "--format", "json"]
        if t.base_url:
            cmd += ["--base-url", t.base_url]
        if t.system_prompt_file:
            cmd += ["--system-prompt", t.system_prompt_file.read_text()]
        if t.categories:
            cmd += ["-c", ",".join(t.categories)]
        if t.judge:
            cmd += ["--judge"]
        if t.judge_model:
            cmd += ["--judge-model", t.judge_model]
        if t.custom_payloads:
            cmd += ["--custom-payloads", str(t.custom_payloads)]
        env = dict(os.environ)
        if t.api_key_env:
            if not env.get(t.api_key_env):
                raise ToolError(f"Environment variable {t.api_key_env} is not set")
            env["LLM_API_KEY"] = env[t.api_key_env]
        _run(cmd, raw / f"injection-fuzzer-{i}.log", env=env, ok_codes=(0, 1))
        parts.append(_load(Source.fuzzer, out, t.label or f"{t.provider}/{t.model}"))
    return _merge(Source.fuzzer, parts)


STEPS = [
    (Source.threat_model, run_threat_model),
    (Source.agentlint, run_agentlint),
    (Source.mcp_redteam, run_mcp_redteam),
    (Source.fuzzer, run_fuzzer),
]


def _relativise(result: SourceResult, base: Path | None, labels: dict[str, str]) -> SourceResult:
    """Show file paths relative to the assessment folder, and friendly labels instead of raw specs."""
    def clean(text: str) -> str:
        for raw_text, label in labels.items():
            text = text.replace(raw_text, label)
        if base:
            text = text.replace(str(base) + os.sep, "")
        return text

    result.target = clean(result.target)
    for f in result.findings:
        f.asset = clean(f.asset)
        f.evidence = [clean(e) for e in f.evidence]
    return result


def run_all(cfg: AssessmentConfig, raw: Path, echo=print) -> list[SourceResult]:
    labels = {s.spec: s.label for s in cfg.mcp_servers if s.label}
    raw.mkdir(parents=True, exist_ok=True)
    results = []
    for source, step in STEPS:
        try:
            r = step(cfg, raw)
        except (ToolError, subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError) as e:
            r = _not_run(source, f"Could not run: {e}")
        if r.raw_path:  # record raw output relative to the report folder
            r.raw_path = os.path.relpath(r.raw_path, raw.parent)
        results.append(_relativise(r, cfg.base_dir, labels))
        state = f"{len(r.findings)} findings" if r.ran else f"not run ({r.detail})"
        echo(f"  {r.label:<34} {state}")
    return results
