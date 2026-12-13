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


def test_config_expands_tilde_paths(tmp_path: Path):
    cfg_file = tmp_path / "assessment.yaml"
    cfg_file.write_text(
        "name: Tilde test\n"
        "architecture:\n"
        "  - file: ~/arch/platform.yaml\n"
        "    kind: kubernetes\n"
        "instructions:\n"
        "  - ~/.config/claude/claude_desktop_config.json\n"
        "llm:\n"
        "  - provider: openai\n"
        "    model: gpt-4.1\n"
        "    system_prompt_file: ~/prompts/system.txt\n"
        "    custom_payloads: ~/payloads/custom.yaml\n"
        "results:\n"
        "  threat_model: ~/results/tm.json\n"
    )
    cfg = AssessmentConfig.load(cfg_file)
    home = Path.home()
    assert cfg.architecture[0].file == home / "arch/platform.yaml"
    assert cfg.instructions[0] == home / ".config/claude/claude_desktop_config.json"
    assert cfg.llm[0].system_prompt_file == home / "prompts/system.txt"
    assert cfg.llm[0].custom_payloads == home / "payloads/custom.yaml"
    assert cfg.results.threat_model == home / "results/tm.json"


def test_runner_wires_passthrough_options(tmp_path: Path, monkeypatch):
    from ai_security_assessment import runner

    prompt_file = tmp_path / "sys.txt"
    prompt_file.write_text("Be safe")
    custom_file = tmp_path / "custom.yaml"
    custom_file.write_text("payloads: []\n")

    cfg_file = tmp_path / "assessment.yaml"
    cfg_file.write_text(
        "name: Passthrough\n"
        "architecture:\n"
        "  - file: arch.yaml\n"
        "    kind: kubernetes\n"
        "    ai_enrichment: true\n"
        "    model: gpt-4.1-mini\n"
        "mcp_servers:\n"
        "  - spec: http:https://example.com/mcp\n"
        "    model: claude-sonnet-5-5\n"
        "    i_have_permission: true\n"
        "    judge_model: gpt-4.1-mini\n"
        "llm:\n"
        "  - provider: openai\n"
        "    model: gpt-4.1\n"
        "    system_prompt_file: sys.txt\n"
        "    judge: true\n"
        "    judge_model: gpt-4.1-mini\n"
        "    custom_payloads: custom.yaml\n"
    )
    cfg = AssessmentConfig.load(cfg_file)
    captured_cmds: list[list[str]] = []

    monkeypatch.setattr(runner, "_tool", lambda cmd, _src: cmd)

    def _fake_run(cmd: list[str], log: Path, env=None, ok_codes=(0,)) -> None:
        captured_cmds.append(cmd)
        if cmd[0] == "threat-model":
            out = Path(cmd[cmd.index("--json") + 1])
            out.write_text((FIX / "threat-model.json").read_text())
        elif cmd[0] == "mcp-redteam":
            out_dir = Path(cmd[cmd.index("--out") + 1])
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "report.json").write_text((FIX / "mcp-redteam.json").read_text())
        elif cmd[0] == "injection-fuzzer":
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_text((FIX / "fuzzer.json").read_text())

    monkeypatch.setattr(runner, "_run", _fake_run)
    run_all(cfg, tmp_path / "raw", echo=lambda *_: None)

    tm_cmd = next(c for c in captured_cmds if c[0] == "threat-model")
    assert "--ai-enrichment" in tm_cmd
    assert tm_cmd[tm_cmd.index("--model") + 1] == "gpt-4.1-mini"

    mcp_cmd = next(c for c in captured_cmds if c[0] == "mcp-redteam")
    assert "--i-have-permission" in mcp_cmd
    assert mcp_cmd[mcp_cmd.index("--judge-model") + 1] == "gpt-4.1-mini"

    fuzzer_cmd = next(c for c in captured_cmds if c[0] == "injection-fuzzer")
    assert "--judge" in fuzzer_cmd
    assert fuzzer_cmd[fuzzer_cmd.index("--judge-model") + 1] == "gpt-4.1-mini"
    assert fuzzer_cmd[fuzzer_cmd.index("--custom-payloads") + 1] == str(custom_file)


def test_sarif_100_percent_locations_and_unique_rule_names(results):
    a = assess(results, "Demo", "Example", "scope", "2026-11-12")
    sarif = json.loads(render_sarif(a))
    run = sarif["runs"][0]
    sarif_results = run["results"]
    assert sarif_results
    for res in sarif_results:
        locs = res.get("locations")
        assert locs and len(locs) >= 1
        phys = locs[0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"]
        assert phys["region"]["startLine"] >= 1
    rules = run["tool"]["driver"]["rules"]
    names = [r["name"] for r in rules]
    assert len(names) == len(set(names))

    # Also verify published sample SARIF has 100% locations coverage
    sample_path = Path(__file__).resolve().parent.parent / "docs" / "sample-report" / "findings.sarif"
    sample_sarif = json.loads(sample_path.read_text())
    sample_results = sample_sarif["runs"][0]["results"]
    assert len(sample_results) == 42
    assert all(r.get("locations") for r in sample_results)


def test_gov05_and_inp04_mappings(results):
    agentlint_res = next(r for r in results if r.source is Source.agentlint)
    fuzzer_res = next(r for r in results if r.source is Source.fuzzer)
    assert any("GOV-05" in f.controls for f in agentlint_res.findings)
    assert any("INP-04" in f.controls for f in fuzzer_res.findings)

    a = assess(results, "Demo", "", "", "2026-11-12")
    ctrl_by_id = {c.id: c for c in a.controls}
    assert "GOV-05" in ctrl_by_id
    assert Source.agentlint in ctrl_by_id["GOV-05"].tested_by
    assert "INP-04" in ctrl_by_id
    assert Source.fuzzer in ctrl_by_id["INP-04"].tested_by


def test_cli_prints_finding_count_summary_line(tmp_path: Path, results, capsys):
    a = assess(results, "Demo", "", "", "2026-11-12")
    findings = tmp_path / "findings.json"
    findings.write_text(a.model_dump_json())
    rc = main(["render", str(findings), "--out", str(tmp_path / "out"), "--no-pdf"])
    assert rc == 0
    captured = capsys.readouterr().out
    assert a.summary[0] in captured
