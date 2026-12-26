"""Tests for the tamper-evident EU AI Act & ISO/IEC 42001 auditor evidence pack exporter."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import shutil
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ai_security_assessment import __version__
from ai_security_assessment.adapters import (
    from_agentlint,
    from_fuzzer,
    from_mcp_redteam,
    from_threat_model,
)
from ai_security_assessment.audit_pack import PACK_SCHEMA_VERSION, export_audit_pack
from ai_security_assessment.catalogue import controls as control_catalogue
from ai_security_assessment.catalogue import crosswalk as control_crosswalk
from ai_security_assessment.cli import main
from ai_security_assessment.models import Assessment, Finding, Rating, Severity, Source, SourceResult
from ai_security_assessment.report import render_html, render_sarif
from ai_security_assessment.scoring import assess

FIX = Path(__file__).parent / "fixtures"
VALID_STATUSES = {"Pass", "Fail", "Attention", "Not Assessed"}


def _load_fixture(name: str) -> dict:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture
def full_assessment() -> Assessment:
    results = [
        from_threat_model(_load_fixture("threat-model.json"), "payments-platform.yaml"),
        from_agentlint(_load_fixture("agentlint.json"), "instructions"),
        from_mcp_redteam(_load_fixture("mcp-redteam.json"), "demo server"),
        from_fuzzer(_load_fixture("fuzzer.json"), "keyword-filter"),
    ]
    return assess(
        results,
        "Payments assistant platform",
        "Example Payments Ltd",
        "Full 4-layer production AI agent platform assessment.",
        "2026-12-20",
    )


def test_crosswalk_covers_all_40_controls_and_eu_iso_frameworks() -> None:
    cat_ids = set(control_catalogue()["controls"])
    xwalk = control_crosswalk()["controls"]
    assert len(cat_ids) == 40
    assert set(xwalk) == cat_ids

    eu_articles = {art for entry in xwalk.values() for art in entry["eu_ai_act"]}
    for required in ("Art. 9", "Art. 10", "Art. 14", "Art. 15", "Art. 53", "Art. 55"):
        assert required in eu_articles, f"Missing EU AI Act article {required} in crosswalk"

    assert any(entry["iso_42001"] for entry in xwalk.values())
    assert any(entry["nist_ai_rmf"] for entry in xwalk.values())
    assert any(entry["owasp_llm"] for entry in xwalk.values())
    assert any(entry["owasp_asi"] for entry in xwalk.values())
    assert any(entry["mitre_atlas"] for entry in xwalk.values())


def test_export_audit_pack_structure_checksums_and_cli(
    tmp_path: Path, full_assessment: Assessment, capsys
) -> None:
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    findings_path = report_dir / "findings.json"
    sarif_path = report_dir / "findings.sarif"
    html_path = report_dir / "report.html"

    findings_raw = full_assessment.model_dump_json(indent=2)
    findings_path.write_text(findings_raw, encoding="utf-8")
    sarif_path.write_text(render_sarif(full_assessment), encoding="utf-8")
    html_path.write_text(render_html(full_assessment), encoding="utf-8")

    # Build a baseline with one fewer finding to exercise regression section
    baseline = full_assessment.model_copy(deep=True)
    baseline.name = "Payments assistant platform (baseline)"
    baseline.date = "2026-11-01"
    baseline.results[0].findings = baseline.results[0].findings[1:]
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(baseline.model_dump_json(indent=2), encoding="utf-8")

    out_zip = tmp_path / "out" / "audit-evidence-pack.zip"
    rc = main(
        [
            "export-audit-pack",
            str(findings_path),
            "--out",
            str(out_zip),
            "--baseline",
            str(baseline_path),
            "--html",
            str(html_path),
        ]
    )
    assert rc == 0
    assert out_zip.is_file()
    assert "Exported tamper-evident auditor evidence pack" in capsys.readouterr().out

    expected_files = {
        "audit-README.md",
        "findings.json",
        "findings.sarif",
        "report.html",
        "executive-summary.md",
        "control-attestation-matrix.csv",
        "control-attestation-matrix.md",
        "kri-scorecard.json",
        "manifest.json",
        "SHA256SUMS.txt",
    }

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        assert names == expected_files
        contents = {name: zf.read(name) for name in names}

    # 1. Verbatim findings.json, auto-discovered sibling findings.sarif, and report.html
    assert contents["findings.json"] == findings_path.read_bytes()
    assert contents["findings.sarif"] == sarif_path.read_bytes()
    assert contents["report.html"] == html_path.read_bytes()

    # 2. audit-README.md verification instructions and framework scope
    readme_text = contents["audit-README.md"].decode("utf-8")
    assert "sha256sum -c SHA256SUMS.txt" in readme_text
    assert "EU AI Act" in readme_text
    assert "Art. 9" in readme_text and "Art. 55" in readme_text
    assert "ISO/IEC 42001" in readme_text

    # 3. executive-summary.md content including KRI-04 and baseline regression diff
    exec_md = contents["executive-summary.md"].decode("utf-8")
    assert "Payments assistant platform" in exec_md
    assert "KRI-04" in exec_md
    assert "Regression Diff vs Baseline" in exec_md
    assert "REGRESSION DETECTED" in exec_md

    # 4. control-attestation-matrix.csv covers all 40 controls with valid statuses and crosswalks
    csv_rows = list(csv.DictReader(io.StringIO(contents["control-attestation-matrix.csv"].decode("utf-8"))))
    assert len(csv_rows) == 40
    by_id = {row["control_id"]: row for row in csv_rows}
    assert set(by_id) == set(control_catalogue()["controls"])
    for row in csv_rows:
        assert row["status"] in VALID_STATUSES
    assert by_id["INP-01"]["status"] == "Fail"
    assert by_id["INP-01"]["linked_finding_ids"] != ""
    assert "Art. 15" in by_id["INP-01"]["eu_ai_act"]
    assert "Art. 55" in by_id["TST-01"]["eu_ai_act"]
    assert "A.6.2.4" in by_id["TST-01"]["iso_42001"]
    assert "Art. 53" in by_id["SUP-03"]["eu_ai_act"]
    assert by_id["GOV-01"]["status"] == "Not Assessed"

    # 5. control-attestation-matrix.md includes all 40 controls and EU/ISO headers
    matrix_md = contents["control-attestation-matrix.md"].decode("utf-8")
    assert "EU AI Act" in matrix_md and "ISO/IEC 42001" in matrix_md
    for cid in ("GOV-01", "INV-03", "INP-01", "ACT-01", "TST-01", "HUM-02"):
        assert f"`{cid}`" in matrix_md

    # 6. kri-scorecard.json structure
    scorecard = json.loads(contents["kri-scorecard.json"].decode("utf-8"))
    assert scorecard["schema_version"] == PACK_SCHEMA_VERSION
    assert scorecard["overall_rating"] == "Red"
    assert scorecard["layer_coverage"]["assessed_layers"] == 4
    assert scorecard["layer_coverage"]["total_layers"] == 4
    assert scorecard["layer_coverage"]["coverage_pct"] == 100.0
    assert scorecard["severity_counts"]["total"] == sum(len(r.findings) for r in full_assessment.results)
    kri04 = next(k for k in scorecard["kris"] if k["id"] == "KRI-04")
    assert kri04["status"] == "Measured"
    assert kri04["rating"] == "Red"
    assert scorecard["regression"] is not None
    assert scorecard["regression"]["regressed"] is True
    assert scorecard["regression"]["added_count"] == 1

    # 7. manifest.json exact SHA-256 + byte size verification for every bundled artifact
    manifest = json.loads(contents["manifest.json"].decode("utf-8"))
    assert manifest["schema_version"] == PACK_SCHEMA_VERSION
    assert manifest["generator"]["version"] == __version__
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", manifest["generated_at_utc"])
    assert manifest["baseline_included"] is True

    manifest_paths = {item["path"] for item in manifest["artifacts"]}
    assert manifest_paths == expected_files - {"manifest.json", "SHA256SUMS.txt"}
    for item in manifest["artifacts"]:
        raw = contents[item["path"]]
        assert item["size_bytes"] == len(raw)
        assert item["sha256"] == hashlib.sha256(raw).hexdigest()

    # 8. SHA256SUMS.txt exact verification for every file except SHA256SUMS.txt itself
    sums_lines = contents["SHA256SUMS.txt"].decode("utf-8").splitlines()
    assert len(sums_lines) == len(expected_files) - 1
    parsed_sums: dict[str, str] = {}
    for line in sums_lines:
        digest, sep, fname = line.partition("  ")
        assert sep == "  "
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        parsed_sums[fname] = digest
    assert set(parsed_sums) == expected_files - {"SHA256SUMS.txt"}
    for fname, digest in parsed_sums.items():
        assert digest == hashlib.sha256(contents[fname]).hexdigest()

    # Verify end-to-end with system sha256sum -c when available
    if shutil.which("sha256sum"):
        extract_dir = tmp_path / "extracted"
        with zipfile.ZipFile(out_zip, "r") as zf:
            zf.extractall(extract_dir)
        proc = subprocess.run(
            ["sha256sum", "-c", "SHA256SUMS.txt"],
            cwd=extract_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr


def test_control_attestation_deterministic_statuses_pass_attention_fail_not_assessed(tmp_path: Path) -> None:
    # Threat model ran with 1 medium finding on DAT-01 (Attention) and 1 high finding on IAM-01 (Fail);
    # other threat-model controls (e.g., ACT-03, OPS-01, ACT-06) have 0 findings -> Pass;
    # agentlint/mcp/fuzzer did NOT run -> their exclusive controls (e.g., INP-02, TST-01, GOV-01) -> Not Assessed.
    med_finding = Finding(
        id="TM-MED-1",
        source=Source.threat_model,
        rule="Information Disclosure",
        title="Unencrypted telemetry bucket",
        severity=Severity.medium,
        asset="S3/telemetry",
        evidence=["Missing KMS encryption"],
        recommendation="Enable KMS encryption",
        theme="infrastructure-threats",
        controls=["DAT-01"],
    )
    high_finding = Finding(
        id="TM-HIGH-1",
        source=Source.threat_model,
        rule="Spoofing",
        title="Anonymous gateway endpoint",
        severity=Severity.high,
        asset="Ingress/gateway",
        evidence=["No auth"],
        recommendation="Require mTLS",
        theme="infrastructure-threats",
        controls=["IAM-01"],
    )
    assessment = assess(
        [
            SourceResult(
                source=Source.threat_model,
                ran=True,
                target="infra.yaml",
                findings=[med_finding, high_finding],
            ),
            SourceResult(source=Source.agentlint, ran=False, detail="Skipped"),
            SourceResult(source=Source.mcp_redteam, ran=False, detail="Skipped"),
            SourceResult(source=Source.fuzzer, ran=False, detail="Skipped"),
        ],
        "Partial target",
        "Org",
        "Architecture only",
        "2026-12-25",
    )

    findings_path = tmp_path / "findings.json"
    findings_path.write_text(assessment.model_dump_json(indent=2), encoding="utf-8")
    out_zip = tmp_path / "partial-pack.zip"

    manifest = export_audit_pack(
        findings_path,
        out_zip,
        generated_at=datetime(2026, 12, 26, 8, 0, 0, tzinfo=UTC),
    )
    assert manifest["generated_at_utc"] == "2026-12-26T08:00:00Z"
    assert manifest["baseline_included"] is False

    with zipfile.ZipFile(out_zip, "r") as zf:
        # No sibling findings.sarif -> omitted cleanly
        assert "findings.sarif" not in zf.namelist()
        assert "report.html" not in zf.namelist()
        csv_rows = list(csv.DictReader(io.StringIO(zf.read("control-attestation-matrix.csv").decode("utf-8"))))
        scorecard = json.loads(zf.read("kri-scorecard.json").decode("utf-8"))

    by_id = {row["control_id"]: row for row in csv_rows}
    assert by_id["IAM-01"]["status"] == "Fail"
    assert by_id["IAM-01"]["linked_finding_ids"] == "TM-HIGH-1"
    assert by_id["DAT-01"]["status"] == "Attention"
    assert by_id["DAT-01"]["linked_finding_ids"] == "TM-MED-1"
    assert by_id["ACT-03"]["status"] == "Pass"
    assert by_id["OPS-01"]["status"] == "Pass"
    assert by_id["INP-02"]["status"] == "Not Assessed"
    assert by_id["TST-01"]["status"] == "Not Assessed"
    assert by_id["GOV-01"]["status"] == "Not Assessed"

    assert scorecard["layer_coverage"]["assessed_layers"] == 1
    assert scorecard["layer_coverage"]["coverage_pct"] == 25.0
    assert scorecard["regression"] is None
    kri04 = next(k for k in scorecard["kris"] if k["id"] == "KRI-04")
    assert kri04["status"] == "Not Assessed"
    assert kri04["rating"] == Rating.not_assessed.value
