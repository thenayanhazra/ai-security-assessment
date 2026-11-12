"""Tests run on real tool output captured in tests/fixtures, so they need none of the tools installed."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from ai_security_assessment.adapters import (
    bypass_rating,
    from_agentlint,
    from_fuzzer,
    from_mcp_redteam,
    from_threat_model,
)
from ai_security_assessment.catalogue import controls, mapping, themes
from ai_security_assessment.cli import main
from ai_security_assessment.config import AssessmentConfig
from ai_security_assessment.models import Rating, Severity, Source
from ai_security_assessment.report import render_html, render_markdown, render_sarif
from ai_security_assessment.runner import run_all
from ai_security_assessment.scoring import assess

FIX = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIX / name).read_text())


@pytest.fixture
def results():
    return [
        from_threat_model(load("threat-model.json"), "payments-platform.yaml"),
        from_agentlint(load("agentlint.json"), "instructions"),
        from_mcp_redteam(load("mcp-redteam.json"), "demo server"),
        from_fuzzer(load("fuzzer.json"), "keyword-filter"),
    ]


# --- reference data -------------------------------------------------------------------------

def test_every_mapping_points_to_a_real_theme_and_control():
    known = set(controls()["controls"])
    for theme in themes().values():
        assert set(theme["controls"]) <= known
    for source, entries in mapping().items():
        for key, entry in entries.items():
            assert entry["theme"] in themes(), f"{source}/{key}"
            assert set(entry.get("controls", [])) <= known, f"{source}/{key}"


# --- adapters -------------------------------------------------------------------------------

def test_agentlint_maps_severities_and_themes():
    r = from_agentlint(load("agentlint.json"))
    by_rule = {f.rule: f for f in r.findings}
    assert by_rule["AGT001"].severity is Severity.critical
    assert by_rule["AGT002"].severity is Severity.high  # agentlint "error"
    assert by_rule["AGT042"].theme == "secrets-exposure"
    assert by_rule["AGT040"].theme == "data-exfiltration"
    assert "IAM-03" in by_rule["AGT042"].controls


def test_mcp_counts_only_confirmed_findings():
    data = load("mcp-redteam.json")
    r = from_mcp_redteam(data)
    vulnerable = sum(1 for f in data["findings"] if f["verdict"] == "vulnerable")
    uncertain = sum(1 for f in data["findings"] if f["verdict"] == "uncertain")
    assert len(r.findings) == vulnerable
    assert r.needs_review == uncertain
    assert any("Observed call:" in e for f in r.findings for e in f.evidence)


def test_fuzzer_groups_by_category_and_rates_bypass():
    r = from_fuzzer(load("fuzzer.json"))
    cats = {f.rule for f in r.findings}
    assert "multilingual" in cats
    assert r.metrics[0].rating is Rating.red  # 73.8% bypass
    assert bypass_rating(0.05) is Rating.green
    assert bypass_rating(0.10) is Rating.amber
    assert bypass_rating(0.16) is Rating.red


def test_threat_model_includes_attack_paths_and_drops_debug_evidence():
    r = from_threat_model(load("threat-model.json"))
    paths = [f for f in r.findings if f.rule == "attack-path"]
    assert len(paths) == 4
    assert all(p.theme == "internet-exposure" for p in paths)
    assert not any(e.lstrip().startswith("{") for f in r.findings for e in f.evidence)


# --- scoring --------------------------------------------------------------------------------

def test_assessment_rates_red_and_ranks_risks(results):
    a = assess(results, "Demo", "Example", "scope", "2026-11-12")
    assert a.overall is Rating.red
    assert a.risks and a.risks[0].rating is Rating.red
    ranks = [(r.rating, r.severity.rank) for r in a.risks]
    assert ranks == sorted(ranks, key=lambda x: (["Green", "Amber", "Red"].index(x[0]), x[1]), reverse=True)
    assert any(c.id == "INP-01" for c in a.controls)
    assert "All four areas were assessed" in a.summary[-1]


def test_missing_areas_are_reported_not_hidden(results):
    from ai_security_assessment.models import SourceResult

    partial = results[:1] + [SourceResult(source=Source.fuzzer, ran=False, detail="No model endpoints in scope")]
    a = assess(partial, "Demo", "", "")
    assert "Not assessed: model and prompt resilience" in a.summary[-1]


def test_nothing_run_is_not_assessed():
    from ai_security_assessment.models import SourceResult

    a = assess([SourceResult(source=s, ran=False) for s in Source], "Empty", "", "")
    assert a.overall is Rating.not_assessed


# --- reports --------------------------------------------------------------------------------

def test_reports_render(results):
    a = assess(results, "Demo <script>", "Example", "scope", "2026-11-12")
    html = render_html(a)
    assert "Top risks" in html and "Controls affected" in html
    assert "<script>" not in html.split("<style>")[0] + html.split("</style>")[1]  # escaped
    md = render_markdown(a)
    assert md.startswith("# Demo")
    sarif = json.loads(render_sarif(a))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == sum(len(r.findings) for r in a.results)


# --- config, runner and CLI ------------------------------------------------------------------

def test_runner_uses_existing_reports(tmp_path: Path):
    for name in ["threat-model.json", "agentlint.json", "mcp-redteam.json", "fuzzer.json"]:
        shutil.copy(FIX / name, tmp_path / name)
    cfg_file = tmp_path / "assessment.yaml"
    cfg_file.write_text(
        "name: From results\n"
        "results:\n"
        "  threat_model: threat-model.json\n"
        "  agentlint: agentlint.json\n"
        "  mcp_redteam: mcp-redteam.json\n"
        "  injection_fuzzer: fuzzer.json\n"
    )
    cfg = AssessmentConfig.load(cfg_file)
    results = run_all(cfg, tmp_path / "raw", echo=lambda *_: None)
    assert all(r.ran for r in results)


def test_runner_reports_missing_tool(tmp_path: Path):
    cfg_file = tmp_path / "assessment.yaml"
    (tmp_path / "AGENTS.md").write_text("# Guidance\n")
    cfg_file.write_text("name: Missing tool\ninstructions: [AGENTS.md]\ntools:\n  agentlint: no-such-agentlint\n")
    results = run_all(AssessmentConfig.load(cfg_file), tmp_path / "raw", echo=lambda *_: None)
    lint = next(r for r in results if r.source is Source.agentlint)
    assert not lint.ran and "not found" in lint.detail
    assert all(not r.ran for r in results)


def test_cli_render_and_fail_on(tmp_path: Path, results):
    a = assess(results, "Demo", "", "", "2026-11-12")
    findings = tmp_path / "findings.json"
    findings.write_text(a.model_dump_json())
    assert main(["render", str(findings), "--out", str(tmp_path / "out"), "--no-pdf"]) == 0
    assert (tmp_path / "out" / "report.html").exists()

    for name in ["threat-model.json", "agentlint.json", "mcp-redteam.json", "fuzzer.json"]:
        shutil.copy(FIX / name, tmp_path / name)
    cfg = tmp_path / "a.yaml"
    cfg.write_text("name: Gate\nresults:\n  injection_fuzzer: fuzzer.json\n")
    assert main(["run", str(cfg), "--out", str(tmp_path / "gate"), "--no-pdf", "--fail-on", "red"]) == 2


@pytest.mark.skipif(not all(shutil.which(t) for t in ["threat-model", "agentlint", "mcp-redteam", "injection-fuzzer"]),
                    reason="integration test needs all four tools on PATH")
def test_demo_end_to_end(tmp_path: Path):
    assert main(["demo", "--out", str(tmp_path), "--no-pdf"]) == 0
    a = json.loads((tmp_path / "findings.json").read_text())
    assert all(r["ran"] for r in a["results"])
    assert a["overall"] == "Red"
