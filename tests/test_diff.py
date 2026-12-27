"""Tests for historical assessment diffing, CLI regression gating, and composite action.yml."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from ai_security_assessment.cli import main
from ai_security_assessment.diff import diff_assessments, render_diff_json, render_diff_markdown
from ai_security_assessment.models import (
    Assessment,
    ControlStatus,
    Finding,
    Rating,
    Severity,
    Source,
    SourceResult,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _finding(
    fid: str,
    *,
    source: Source = Source.threat_model,
    rule: str = "Spoofing",
    title: str = "Exposed endpoint",
    severity: Severity = Severity.high,
    asset: str = "Ingress/api",
    controls: list[str] | None = None,
) -> Finding:
    return Finding(
        id=fid,
        source=source,
        rule=rule,
        title=title,
        severity=severity,
        asset=asset,
        evidence=["ev"],
        recommendation="fix",
        theme="internet-exposure",
        controls=controls or [],
    )


def _assessment(
    *,
    name: str,
    when: str,
    overall: Rating,
    findings: list[Finding],
    controls: list[ControlStatus] | None = None,
) -> Assessment:
    return Assessment(
        name=name,
        organisation="Example Ltd",
        scope="Platform",
        date=when,
        overall=overall,
        summary=[f"Overall rating: {overall}"],
        results=[SourceResult(source=Source.threat_model, ran=True, target="k8s", findings=findings)],
        risks=[],
        controls=controls or [],
        generator="ai-security-assessment 0.2.0",
    )


def _write(path: Path, assessment: Assessment) -> Path:
    path.write_text(assessment.model_dump_json(indent=2), encoding="utf-8")
    return path


def test_diff_assessments_improvement_red_to_amber_and_control_delta(tmp_path: Path) -> None:
    shared = _finding("F-1", title="Medium issue", severity=Severity.medium, controls=["MON-01"])
    resolved = _finding(
        "F-2",
        rule="Elevation of Privilege",
        title="Privileged root container",
        severity=Severity.critical,
        asset="Deployment/admin",
        controls=["IAM-02", "ACT-03"],
    )

    base_path = _write(
        tmp_path / "base.json",
        _assessment(name="Q3", when="2026-09-01", overall=Rating.red, findings=[shared, resolved]),
    )
    head_path = _write(
        tmp_path / "head.json",
        _assessment(name="Q4", when="2026-12-01", overall=Rating.amber, findings=[shared]),
    )

    diff = diff_assessments(base_path, head_path)
    assert diff["rating_transition"] == "Red -> Amber"
    assert diff["rating_regressed"] is False
    assert diff["regressed"] is False
    assert diff["added_findings"] == []
    assert len(diff["resolved_findings"]) == 1
    assert diff["unchanged_count"] == 1
    assert diff["severity_delta"] == {"critical": -1, "high": 0, "medium": 0, "low": 0}
    assert diff["newly_impacted_controls"] == []
    assert diff["newly_cleared_controls"] == ["ACT-03", "IAM-02"]

    md = render_diff_markdown(diff)
    assert "Red -> Amber" in md
    assert "NO REGRESSION" in md
    assert "`ACT-03`" in md and "`IAM-02`" in md

    parsed_json = json.loads(render_diff_json(diff))
    assert parsed_json["severity_delta"]["critical"] == -1


def test_diff_assessments_detects_regression_and_cli_exit_codes(tmp_path: Path) -> None:
    existing = _finding("F-1", title="Medium issue", severity=Severity.medium, controls=["MON-01"])
    new_high = _finding(
        "F-3",
        source=Source.mcp_redteam,
        rule="EXFIL",
        title="MCP tool exfiltration",
        severity=Severity.high,
        asset="mcp://payments",
        controls=["INP-01", "IAM-03"],
    )

    base_path = _write(
        tmp_path / "base.json",
        _assessment(name="Base", when="2026-11-01", overall=Rating.amber, findings=[existing]),
    )
    head_path = _write(
        tmp_path / "head.json",
        _assessment(name="Head", when="2026-12-01", overall=Rating.red, findings=[existing, new_high]),
    )

    diff = diff_assessments(base_path, head_path)
    assert diff["rating_transition"] == "Amber -> Red"
    assert diff["rating_regressed"] is True
    assert diff["regressed"] is True
    assert len(diff["added_findings"]) == 1
    assert diff["resolved_findings"] == []
    assert diff["unchanged_count"] == 1
    assert diff["severity_delta"] == {"critical": 0, "high": 1, "medium": 0, "low": 0}
    assert diff["newly_impacted_controls"] == ["IAM-03", "INP-01"]
    assert diff["newly_cleared_controls"] == []

    # CLI without --fail-on-regression returns 0 and writes markdown/json reports
    md_out = tmp_path / "out" / "diff.md"
    json_out = tmp_path / "out" / "diff.json"
    assert main(["diff", str(base_path), str(head_path), "--format", "md", "--out", str(md_out)]) == 0
    assert "REGRESSION DETECTED" in md_out.read_text(encoding="utf-8")

    assert main(["diff", str(base_path), str(head_path), "--format", "json", "--out", str(json_out)]) == 0
    assert json.loads(json_out.read_text(encoding="utf-8"))["rating_transition"] == "Amber -> Red"

    # CLI with --fail-on-regression exits non-zero on regression, 0 when unchanged
    assert main(["diff", str(base_path), str(head_path), "--fail-on-regression"]) == 1
    assert main(["diff", str(base_path), str(base_path), "--fail-on-regression"]) == 0


def test_composite_action_yml_is_valid_and_pinned() -> None:
    action_path = REPO_ROOT / "action.yml"
    assert action_path.exists()
    raw = action_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)

    assert data["branding"] == {"icon": "shield", "color": "green"}
    assert len(data["description"]) <= 125
    assert set(data["inputs"]) >= {
        "config",
        "fail-on",
        "upload-sarif",
        "out-dir",
        "baseline-json",
        "fail-on-regression",
        "comment-on-pr",
        "export-audit-pack",
        "github-token",
    }
    assert data["inputs"]["baseline-json"]["default"] == ""
    assert data["inputs"]["fail-on-regression"]["default"] == "false"
    assert data["inputs"]["comment-on-pr"]["default"] == "false"
    assert data["inputs"]["export-audit-pack"]["default"] == "false"
    assert data["inputs"]["github-token"]["default"] == "${{ github.token }}"

    assert set(data["outputs"]) >= {"overall-rating", "findings-count", "audit-pack-path"}
    assert data["runs"]["using"] == "composite"

    steps = data["runs"]["steps"]
    sarif_steps = [s for s in steps if "upload-sarif" in str(s.get("uses", ""))]
    assert len(sarif_steps) == 1
    assert re.fullmatch(
        r"github/codeql-action/upload-sarif@[0-9a-f]{40}",
        sarif_steps[0]["uses"],
    )

    assert "GITHUB_STEP_SUMMARY" in raw
    assert "GITHUB_OUTPUT" in raw
    assert "<!-- ai-security-assessment-pr-comment -->" in raw
    assert "ai-assess export-audit-pack" in raw
    assert "ai-assess pr-comment" in raw
    assert "gh api --method PATCH" in raw
    assert "gh api --method POST" in raw


def test_pr_comment_without_and_with_baseline_and_cli(tmp_path: Path, capsys) -> None:
    from ai_security_assessment.diff import PR_COMMENT_MARKER, render_pr_comment

    existing = _finding("F-1", title="Medium issue", severity=Severity.medium, controls=["OPS-01"])
    new_high = _finding(
        "F-2",
        source=Source.mcp_redteam,
        rule="EXFIL",
        title="MCP tool exfiltration",
        severity=Severity.high,
        asset="mcp://payments",
        controls=["INP-01", "IAM-03"],
    )
    resolved_crit = _finding(
        "F-3",
        rule="Elevation of Privilege",
        title="Privileged root container",
        severity=Severity.critical,
        asset="Deployment/admin",
        controls=["ACT-03"],
    )

    base_path = _write(
        tmp_path / "base.json",
        _assessment(name="Base", when="2026-11-01", overall=Rating.amber, findings=[existing, resolved_crit]),
    )
    head_path = _write(
        tmp_path / "head.json",
        _assessment(name="Head", when="2026-12-01", overall=Rating.red, findings=[existing, new_high]),
    )

    # Without baseline
    no_base = render_pr_comment(
        head_path,
        sarif_url="https://github.com/org/repo/security/code-scanning",
        audit_pack_note="Auditor Evidence Pack: `report/audit-evidence-pack.zip`",
    )
    assert no_base.startswith(PR_COMMENT_MARKER)
    assert "🔴 Red" in no_base
    assert "| Critical | High | Medium | Low | Total |" in no_base
    assert "`IAM-03`" in no_base and "`INP-01`" in no_base
    assert "Code Scanning (SARIF)" in no_base
    assert "audit-evidence-pack.zip" in no_base

    # With baseline (both new and resolved findings)
    with_base = render_pr_comment(head_path, baseline_path=base_path)
    assert with_base.startswith(PR_COMMENT_MARKER)
    assert "Amber -> Red" in with_base
    assert "Regression Detected" in with_base
    assert "| Severity | Base | Head | Delta |" in with_base
    assert "MCP tool exfiltration" in with_base
    assert "Privileged root container" in with_base
    assert "Newly Impacted Governance Controls (2)" in with_base
    assert "`IAM-03`" in with_base and "`INP-01`" in with_base
    assert "Newly Cleared Governance Controls (1)" in with_base
    assert "`ACT-03`" in with_base

    # CLI writing to file and stdout
    out_md = tmp_path / "out" / "pr-comment.md"
    rc = main(["pr-comment", str(head_path), "--baseline", str(base_path), "--out", str(out_md)])
    assert rc == 0
    assert out_md.read_text(encoding="utf-8") == with_base

    rc_stdout = main(["pr-comment", str(head_path)])
    assert rc_stdout == 0
    assert PR_COMMENT_MARKER in capsys.readouterr().out
