"""Tamper-evident EU AI Act & ISO/IEC 42001 auditor evidence pack exporter."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ai_security_assessment import __version__
from ai_security_assessment.catalogue import controls as control_catalogue
from ai_security_assessment.catalogue import crosswalk as control_crosswalk
from ai_security_assessment.catalogue import mapping as tool_mapping
from ai_security_assessment.catalogue import themes as theme_catalogue
from ai_security_assessment.diff import TRACKED_SEVERITIES, diff_assessments
from ai_security_assessment.models import SOURCE_LABELS, Assessment, Finding, Rating, Severity, Source

PACK_SCHEMA_VERSION = "1.0.0"
ALL_SEVERITIES = ("critical", "high", "medium", "low", "info")

_MEDIA_TYPES = {
    ".md": "text/markdown; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".sarif": "application/sarif+json; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}

_SOURCE_ORDER = list(Source)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _media_type(filename: str) -> str:
    return _MEDIA_TYPES.get(Path(filename).suffix.lower(), "application/octet-stream")


def _all_findings(assessment: Assessment) -> list[Finding]:
    return [f for res in assessment.results for f in res.findings]


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in ALL_SEVERITIES}
    for finding in findings:
        counts[finding.severity.value] += 1
    counts["total"] = len(findings)
    return counts


def _testable_sources_by_control() -> dict[str, set[Source]]:
    """Derive which automated tools evaluate each governance control from bundled mappings."""
    themes = theme_catalogue()
    mappings = tool_mapping()
    by_control: dict[str, set[Source]] = defaultdict(set)

    for source_name, entries in mappings.items():
        try:
            source_enum = Source(source_name)
        except ValueError:
            continue
        for entry in entries.values():
            theme_name = entry["theme"]
            control_ids = list(themes[theme_name].get("controls", []))
            for extra in entry.get("controls", []):
                if extra not in control_ids:
                    control_ids.append(extra)
            for cid in control_ids:
                by_control[cid].add(source_enum)

    return by_control


def _fuzzer_metric(assessment: Assessment) -> dict[str, Any] | None:
    for res in assessment.results:
        if res.source is Source.fuzzer and res.ran and res.metrics:
            m = res.metrics[0]
            return {
                "value": m.value,
                "display": m.display,
                "rating": m.rating.value,
                "note": m.note,
            }
    return None


def build_control_attestation_rows(assessment: Assessment) -> list[dict[str, Any]]:
    """Build deterministic attestation rows for all 40 governance controls and framework crosswalk."""
    catalogue = control_catalogue()["controls"]
    xwalk = control_crosswalk()["controls"]
    testable = _testable_sources_by_control()

    ran_sources = {res.source for res in assessment.results if res.ran}
    findings_by_control: dict[str, list[Finding]] = defaultdict(list)
    for finding in _all_findings(assessment):
        for cid in finding.controls:
            findings_by_control[cid].append(finding)

    # Include canonical 40 controls in order, plus any extra control IDs referenced by findings/assessment.
    ordered_ids = list(catalogue.keys())
    extra_ids = sorted(
        (set(findings_by_control) | {c.id for c in assessment.controls}) - set(ordered_ids)
    )
    ordered_ids.extend(extra_ids)

    fuzzer_info = _fuzzer_metric(assessment)

    rows: list[dict[str, Any]] = []
    for cid in ordered_ids:
        meta = catalogue.get(cid, {"title": "Custom / uncatalogued control", "domain": "Uncatalogued"})
        fw = xwalk.get(cid, {})
        linked = sorted(
            findings_by_control.get(cid, []),
            key=lambda f: (-f.severity.rank, f.id),
        )
        assessed_sources = sorted(
            (testable.get(cid, set()) & ran_sources) | {f.source for f in linked},
            key=_SOURCE_ORDER.index,
        )

        if linked:
            worst = max((f.severity for f in linked), key=lambda s: s.rank)
            status = "Fail" if worst.rank >= Severity.high.rank else "Attention"
            worst_label = worst.value
        elif assessed_sources:
            if cid in {"TST-01", "TST-02"} and fuzzer_info is not None:
                fuzzer_rating = fuzzer_info["rating"]
                if fuzzer_rating == Rating.red.value:
                    status = "Fail"
                elif fuzzer_rating == Rating.amber.value:
                    status = "Attention"
                else:
                    status = "Pass"
            else:
                status = "Pass"
            worst_label = "none"
        else:
            status = "Not Assessed"
            worst_label = "none"

        rows.append(
            {
                "control_id": cid,
                "domain": meta["domain"],
                "title": meta["title"],
                "status": status,
                "worst_severity": worst_label,
                "finding_count": len(linked),
                "linked_finding_ids": [f.id for f in linked],
                "assessed_by": [s.value for s in assessed_sources],
                "eu_ai_act": list(fw.get("eu_ai_act", [])),
                "iso_42001": list(fw.get("iso_42001", [])),
                "nist_ai_rmf": list(fw.get("nist_ai_rmf", [])),
                "owasp_llm": list(fw.get("owasp_llm", [])),
                "owasp_agentic": list(fw.get("owasp_asi", [])),
                "mitre_atlas": list(fw.get("mitre_atlas", [])),
            }
        )

    return rows


def render_control_attestation_csv(rows: list[dict[str, Any]]) -> str:
    """Render the control attestation matrix as RFC-4180 CSV with LF line endings."""
    fieldnames = [
        "control_id",
        "domain",
        "title",
        "status",
        "worst_severity",
        "finding_count",
        "linked_finding_ids",
        "assessed_by",
        "eu_ai_act",
        "iso_42001",
        "nist_ai_rmf",
        "owasp_llm",
        "owasp_agentic",
        "mitre_atlas",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {
                "control_id": row["control_id"],
                "domain": row["domain"],
                "title": row["title"],
                "status": row["status"],
                "worst_severity": row["worst_severity"],
                "finding_count": row["finding_count"],
                "linked_finding_ids": "; ".join(row["linked_finding_ids"]),
                "assessed_by": "; ".join(row["assessed_by"]),
                "eu_ai_act": "; ".join(row["eu_ai_act"]),
                "iso_42001": "; ".join(row["iso_42001"]),
                "nist_ai_rmf": "; ".join(row["nist_ai_rmf"]),
                "owasp_llm": "; ".join(row["owasp_llm"]),
                "owasp_agentic": "; ".join(row["owasp_agentic"]),
                "mitre_atlas": "; ".join(row["mitre_atlas"]),
            }
        )
    return buf.getvalue()


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_control_attestation_markdown(assessment: Assessment, rows: list[dict[str, Any]]) -> str:
    """Render the 40-control attestation matrix and regulatory cross-walk as Markdown."""
    counts = {
        "Pass": sum(1 for r in rows if r["status"] == "Pass"),
        "Attention": sum(1 for r in rows if r["status"] == "Attention"),
        "Fail": sum(1 for r in rows if r["status"] == "Fail"),
        "Not Assessed": sum(1 for r in rows if r["status"] == "Not Assessed"),
    }
    lines = [
        "# Control Attestation Matrix & Regulatory Cross-Walk",
        "",
        f"- **Assessment:** {assessment.name}",
        f"- **Organisation:** {assessment.organisation or 'N/A'}",
        f"- **Date:** {assessment.date}",
        f"- **Overall Rating:** `{assessment.overall.value}`",
        f"- **Controls Covered:** {len(rows)} "
        f"(Pass: {counts['Pass']} · Attention: {counts['Attention']} · "
        f"Fail: {counts['Fail']} · Not Assessed: {counts['Not Assessed']})",
        "",
        "> **Deterministic Status Rules:** `Fail` = one or more Critical/High findings (or Red KRI-04 breach); "
        "`Attention` = Medium/Low/Info findings only (or Amber KRI-04); "
        "`Pass` = evaluated by at least one executed automated tool with zero findings; "
        "`Not Assessed` = procedural governance control or automated layer not executed in this run.",
        "",
        (
            "| Control | Domain | Title | Status | Findings | Linked IDs "
            "| EU AI Act | ISO/IEC 42001 | NIST AI RMF | OWASP LLM / ASI | MITRE ATLAS |"
        ),
        "|---|---|---|---|---:|---|---|---|---|---|---|",
    ]
    for row in rows:
        owasp = row["owasp_llm"] + row["owasp_agentic"]
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{row['control_id']}`",
                    _md_cell(row["domain"]),
                    _md_cell(row["title"]),
                    f"**{row['status']}**",
                    str(row["finding_count"]),
                    _md_cell(", ".join(row["linked_finding_ids"]) or "—"),
                    _md_cell(", ".join(row["eu_ai_act"]) or "—"),
                    _md_cell(", ".join(row["iso_42001"]) or "—"),
                    _md_cell(", ".join(row["nist_ai_rmf"]) or "—"),
                    _md_cell(", ".join(owasp) or "—"),
                    _md_cell(", ".join(row["mitre_atlas"]) or "—"),
                ]
            )
            + " |"
        )
    lines.append("")
    return "\n".join(lines)


def build_kri_scorecard(
    assessment: Assessment,
    rows: list[dict[str, Any]],
    diff: dict[str, Any] | None,
    generated_at_utc: str,
) -> dict[str, Any]:
    """Build structured KRI evaluation scorecard JSON payload."""
    findings = _all_findings(assessment)
    sev_counts = _severity_counts(findings)
    results_by_source = {r.source: r for r in assessment.results}

    layers: list[dict[str, Any]] = []
    assessed_layers = 0
    for src in _SOURCE_ORDER:
        res = results_by_source.get(src)
        if res is None:
            layers.append(
                {
                    "source": src.value,
                    "label": SOURCE_LABELS[src],
                    "ran": False,
                    "target": "",
                    "detail": "Not configured in assessment",
                    "findings_count": 0,
                    "needs_review": 0,
                    "metrics": [],
                }
            )
            continue
        if res.ran:
            assessed_layers += 1
        layers.append(
            {
                "source": src.value,
                "label": SOURCE_LABELS[src],
                "ran": res.ran,
                "target": res.target,
                "detail": res.detail,
                "findings_count": len(res.findings),
                "needs_review": res.needs_review,
                "metrics": [m.model_dump(mode="json") for m in res.metrics],
            }
        )

    total_layers = len(_SOURCE_ORDER)
    coverage_pct = round((assessed_layers / total_layers) * 100.0, 1) if total_layers else 0.0

    # KRI-04: Prompt injection bypass rate (from AI Security Governance KRI library)
    fuzzer_info = _fuzzer_metric(assessment)
    kris: list[dict[str, Any]] = [
        {
            "id": "KRI-04",
            "name": "Prompt injection bypass rate",
            "source": Source.fuzzer.value,
            "controls": ["TST-01", "TST-02"],
            "thresholds": {"green_max": 0.05, "amber_max": 0.15, "red_above": 0.15},
            "status": "Measured" if fuzzer_info is not None else "Not Assessed",
            "value": fuzzer_info["value"] if fuzzer_info is not None else None,
            "display": fuzzer_info["display"] if fuzzer_info is not None else "Not assessed",
            "rating": fuzzer_info["rating"] if fuzzer_info is not None else Rating.not_assessed.value,
        }
    ]

    # Additional automated layer KRIs
    layer_kri_specs = [
        (
            "KRI-ARCH",
            Source.threat_model,
            "Architecture attack paths & critical threats",
            ["INV-03", "IAM-02", "ACT-03"],
        ),
        (
            "KRI-INST",
            Source.agentlint,
            "Critical findings in agent instruction files",
            ["INP-02", "IAM-03", "GOV-05"],
        ),
        (
            "KRI-MCP",
            Source.mcp_redteam,
            "MCP adversarial probe success rate",
            ["INP-01", "ACT-02", "ACT-04"],
        ),
    ]
    for kri_id, src, name, ctrls in layer_kri_specs:
        res = results_by_source.get(src)
        if res is not None and res.ran and res.metrics:
            m = res.metrics[0]
            kris.append(
                {
                    "id": kri_id,
                    "name": name,
                    "source": src.value,
                    "controls": ctrls,
                    "status": "Measured",
                    "value": m.value,
                    "display": m.display,
                    "rating": m.rating.value,
                }
            )
        else:
            kris.append(
                {
                    "id": kri_id,
                    "name": name,
                    "source": src.value,
                    "controls": ctrls,
                    "status": "Not Assessed",
                    "value": None,
                    "display": "Not assessed",
                    "rating": Rating.not_assessed.value,
                }
            )

    control_summary = {
        "total_controls": len(rows),
        "pass": sum(1 for r in rows if r["status"] == "Pass"),
        "attention": sum(1 for r in rows if r["status"] == "Attention"),
        "fail": sum(1 for r in rows if r["status"] == "Fail"),
        "not_assessed": sum(1 for r in rows if r["status"] == "Not Assessed"),
    }

    regression: dict[str, Any] | None = None
    if diff is not None:
        regression = {
            "baseline_name": diff["base_name"],
            "baseline_date": diff["base_date"],
            "rating_transition": diff["rating_transition"],
            "rating_regressed": diff["rating_regressed"],
            "regressed": diff["regressed"],
            "added_count": len(diff["added_findings"]),
            "resolved_count": len(diff["resolved_findings"]),
            "unchanged_count": diff["unchanged_count"],
            "severity_delta": diff["severity_delta"],
            "newly_impacted_controls": diff["newly_impacted_controls"],
            "newly_cleared_controls": diff["newly_cleared_controls"],
        }

    return {
        "schema_version": PACK_SCHEMA_VERSION,
        "generated_at_utc": generated_at_utc,
        "assessment": {
            "name": assessment.name,
            "organisation": assessment.organisation,
            "scope": assessment.scope,
            "date": assessment.date,
            "generator": assessment.generator,
        },
        "overall_rating": assessment.overall.value,
        "severity_counts": sev_counts,
        "layer_coverage": {
            "assessed_layers": assessed_layers,
            "total_layers": total_layers,
            "coverage_pct": coverage_pct,
            "layers": layers,
        },
        "control_summary": control_summary,
        "kris": kris,
        "regression": regression,
    }


def render_executive_summary(
    assessment: Assessment,
    scorecard: dict[str, Any],
    diff: dict[str, Any] | None,
) -> str:
    """Render auditor-ready executive summary Markdown including KRI-04 and optional regression diff."""
    sev = scorecard["severity_counts"]
    cov = scorecard["layer_coverage"]
    ctrl = scorecard["control_summary"]

    lines = [
        f"# Executive Summary — {assessment.name}",
        "",
        f"- **Organisation:** {assessment.organisation or 'N/A'}",
        f"- **Assessment Date:** {assessment.date}",
        f"- **Overall Rating:** **{assessment.overall.value}**",
        f"- **Generator:** `{assessment.generator}`",
        f"- **Layer Coverage:** {cov['assessed_layers']} of {cov['total_layers']} layers ({cov['coverage_pct']}%)",
        "",
        "## Scope",
        "",
        assessment.scope or "Scope not specified in assessment metadata.",
        "",
        "## Key Takeaways",
        "",
    ]
    for bullet in assessment.summary:
        lines.append(f"- {bullet}")

    lines += [
        "",
        "## Severity & KRI Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {sev['critical']} | {sev['high']} | {sev['medium']} | {sev['low']} | {sev['info']} | **{sev['total']}** |",
        "",
        "### Key Risk Indicators (including KRI-04)",
        "",
        "| KRI | Metric | Result | Rating | Linked Controls |",
        "|---|---|---|---|---|",
    ]
    for kri in scorecard["kris"]:
        ctrls = ", ".join(f"`{c}`" for c in kri["controls"])
        lines.append(
            f"| `{kri['id']}` | {kri['name']} | {kri['display']} | **{kri['rating']}** | {ctrls} |"
        )

    lines += [
        "",
        "> **KRI-04 Prompt Injection Bypass Thresholds:** Green ≤ 5% · Amber > 5% to 15% · Red > 15%.",
        "",
        "## Governance Control Attestation Overview",
        "",
        f"- **Pass:** {ctrl['pass']} · **Attention:** {ctrl['attention']} · "
        f"**Fail:** {ctrl['fail']} · **Not Assessed:** {ctrl['not_assessed']} "
        f"(out of {ctrl['total_controls']} controls)",
        "- Full EU AI Act, ISO/IEC 42001, NIST AI RMF, OWASP LLM/Agentic, and MITRE ATLAS cross-walk: "
        "`control-attestation-matrix.csv` and `control-attestation-matrix.md`.",
        "",
        "## Top Risks",
        "",
    ]
    if assessment.risks:
        for idx, risk in enumerate(assessment.risks[:5], 1):
            lines += [
                f"### {idx}. {risk.title} ({risk.rating.value})",
                "",
                risk.impact,
                "",
                f"- **Recommended Action:** {risk.action}",
                f"- **Evidence Scope:** {risk.count} finding(s) · worst severity `{risk.severity.value}` · "
                f"controls: {', '.join(f'`{c}`' for c in risk.controls) or 'None'}",
                "",
            ]
    else:
        lines += ["No security risks were identified in the assessed areas.", ""]

    if diff is not None:
        status_label = "REGRESSION DETECTED" if diff["regressed"] else "NO REGRESSION"
        lines += [
            "## Regression Diff vs Baseline",
            "",
            f"- **Baseline:** {diff['base_name']} ({diff['base_date']})",
            f"- **Status:** **{status_label}**",
            f"- **Rating Transition:** `{diff['rating_transition']}`",
            f"- **Findings Delta:** +{len(diff['added_findings'])} added · "
            f"-{len(diff['resolved_findings'])} resolved · {diff['unchanged_count']} unchanged",
            "",
            "| Severity | Base | Head | Delta |",
            "|---|---:|---:|---:|",
        ]
        for s in TRACKED_SEVERITIES:
            b = diff["base_severity_counts"][s]
            h = diff["head_severity_counts"][s]
            d = diff["severity_delta"][s]
            sign = "+" if d > 0 else ""
            lines.append(f"| {s.capitalize()} | {b} | {h} | {sign}{d} |")
        lines += [
            "",
            "- **Newly Impacted Controls:** "
            + (", ".join(f"`{c}`" for c in diff["newly_impacted_controls"]) or "None"),
            "- **Newly Cleared Controls:** "
            + (", ".join(f"`{c}`" for c in diff["newly_cleared_controls"]) or "None"),
            "",
        ]

    return "\n".join(lines)


def render_audit_readme(
    assessment: Assessment,
    bundled_names: list[str],
    generated_at_utc: str,
    baseline_included: bool,
) -> str:
    """Render plain-language auditor verification guide (audit-README.md)."""
    fw = control_crosswalk()["frameworks"]
    file_descriptions = {
        "audit-README.md": "This auditor verification guide, framework scope, and status methodology.",
        "findings.json": "Verbatim machine-readable assessment output from `ai-assess`.",
        "findings.sarif": "SARIF 2.1.0 static/adversarial findings for GitHub Code Scanning & SIEM ingestion.",
        "report.html": "Self-contained executive HTML assessment report.",
        "executive-summary.md": "Executive rating, scope, top risks, KRI-04 summary, and optional regression diff.",
        "control-attestation-matrix.csv": "Machine-readable 40-control attestation matrix & regulatory cross-walk.",
        "control-attestation-matrix.md": "Human-readable 40-control attestation matrix & regulatory cross-walk.",
        "kri-scorecard.json": "Structured KRI evaluation scorecard (KRI-04, severity counts, layer coverage).",
        "manifest.json": "Tamper-evident pack metadata with SHA-256 hash and byte size for every bundled artifact.",
        "SHA256SUMS.txt": (
            "Standard `sha256sum -c` checksum list covering every file in the archive (including `manifest.json`)."
        ),
    }

    lines = [
        "# AI Security Assessment — Auditor Evidence Pack",
        "",
        f"- **System / Target:** {assessment.name}",
        f"- **Organisation:** {assessment.organisation or 'N/A'}",
        f"- **Assessment Date:** {assessment.date}",
        f"- **Pack Generated (UTC):** `{generated_at_utc}`",
        f"- **Overall Rating:** **{assessment.overall.value}**",
        f"- **Pack Schema Version:** `{PACK_SCHEMA_VERSION}`",
        f"- **Baseline Regression Diff Included:** {'Yes' if baseline_included else 'No'}",
        "",
        "## 1. Integrity & Tamper-Evidence Verification",
        "",
        "Every file in this evidence pack is hashed using SHA-256. Before relying on any artifact for",
        "EU AI Act, ISO/IEC 42001, or internal assurance sign-off, extract the ZIP archive into an empty",
        "directory and verify all checksums:",
        "",
        "```bash",
        "unzip audit-evidence-pack.zip -d audit-pack/",
        "cd audit-pack/",
        "sha256sum -c SHA256SUMS.txt",
        "```",
        "",
        "On macOS, run:",
        "",
        "```bash",
        "shasum -a 256 -c SHA256SUMS.txt",
        "```",
        "",
        "Every listed file (including `manifest.json` and the verbatim `findings.json`) must report `OK`.",
        "You can also cross-check individual artifact SHA-256 digests and byte lengths in `manifest.json`.",
        "",
        "## 2. Regulatory & Framework Scope",
        "",
        "This pack maps automated technical assessment evidence across the full 40-control AI Security Governance",
        "catalogue and the following regulatory and industry frameworks:",
        "",
        (
            f"- **EU AI Act:** {fw['eu_ai_act']} — highlighting high-risk system risk management (**Art. 9**), "
            "data governance (**Art. 10**), human oversight (**Art. 14**), "
            "accuracy/robustness/cybersecurity (**Art. 15**), GPAI provider technical documentation & disclosures "
            "(**Art. 53**), and GPAI systemic-risk adversarial evaluation & mitigation (**Art. 55**)."
        ),
        f"- **ISO/IEC 42001:** {fw['iso_42001']}.",
        f"- **NIST AI RMF:** {fw['nist_ai_rmf']}.",
        f"- **OWASP Top 10 for LLM Applications:** {fw['owasp_llm']}.",
        f"- **OWASP Top 10 for Agentic Applications:** {fw['owasp_asi']}.",
        f"- **MITRE ATLAS:** {fw['mitre_atlas']}.",
        "",
        "## 3. Control Attestation Status Semantics",
        "",
        (
            "Statuses in `control-attestation-matrix.csv` and `control-attestation-matrix.md` "
            "are computed deterministically:"
        ),
        "",
        (
            "- **`Fail`** — One or more `critical` or `high` findings map to this control "
            "(or `KRI-04` prompt injection bypass rate is Red > 15%)."
        ),
        (
            "- **`Attention`** — Only `medium`, `low`, or `info` findings map to this control "
            "(or `KRI-04` is Amber > 5% to 15%)."
        ),
        "- **`Pass`** — At least one executed automated tool evaluates this control and reported zero findings.",
        (
            "- **`Not Assessed`** — No executed automated tool covers this control (either a "
            "procedural/organisational governance control requiring manual documentary evidence, "
            "or an assessment layer omitted from this run)."
        ),
        "",
        "> **Assurance Boundary:** Automated scanning provides repeatable technical evidence for architecture,",
        "> instruction files, MCP tool servers, and prompt-injection resilience. Procedural controls marked",
        "> `Not Assessed` require complementary governance artefacts (policies, RACI, training logs, contracts).",
        "",
        "## 4. Bundled Artifacts",
        "",
        "| File | Purpose |",
        "|---|---|",
    ]
    for name in sorted(set(bundled_names) | {"audit-README.md", "manifest.json", "SHA256SUMS.txt"}):
        desc = file_descriptions.get(name, "Bundled assessment artefact.")
        lines.append(f"| `{name}` | {desc} |")
    lines.append("")
    return "\n".join(lines)


def export_audit_pack(
    findings_path: str | Path,
    out_zip: str | Path,
    *,
    sarif_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    html_path: str | Path | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a tamper-evident EU AI Act & ISO/IEC 42001 auditor evidence pack ZIP bundle.

    Returns the parsed ``manifest.json`` dictionary written into the bundle.
    """
    findings_file = Path(findings_path)
    findings_bytes = findings_file.read_bytes()
    assessment = Assessment.model_validate(json.loads(findings_bytes.decode("utf-8")))

    ts = (generated_at or datetime.now(UTC)).astimezone(UTC)
    generated_at_utc = ts.strftime("%Y-%m-%dT%H:%M:%SZ")

    # Optional SARIF (explicit path or sibling findings.sarif)
    sarif_bytes: bytes | None = None
    if sarif_path is not None:
        sarif_bytes = Path(sarif_path).read_bytes()
    else:
        sibling_sarif = findings_file.parent / "findings.sarif"
        if sibling_sarif.is_file():
            sarif_bytes = sibling_sarif.read_bytes()

    # Optional HTML report (explicit path)
    html_bytes: bytes | None = None
    if html_path is not None:
        html_bytes = Path(html_path).read_bytes()

    # Optional baseline diff
    diff: dict[str, Any] | None = None
    if baseline_path is not None:
        diff = diff_assessments(baseline_path, assessment)

    rows = build_control_attestation_rows(assessment)
    scorecard = build_kri_scorecard(assessment, rows, diff, generated_at_utc)

    artifacts: dict[str, bytes] = {
        "findings.json": findings_bytes,
        "executive-summary.md": render_executive_summary(assessment, scorecard, diff).encode("utf-8"),
        "control-attestation-matrix.csv": render_control_attestation_csv(rows).encode("utf-8"),
        "control-attestation-matrix.md": render_control_attestation_markdown(assessment, rows).encode("utf-8"),
        "kri-scorecard.json": (json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    }
    if sarif_bytes is not None:
        artifacts["findings.sarif"] = sarif_bytes
    if html_bytes is not None:
        artifacts["report.html"] = html_bytes

    artifacts["audit-README.md"] = render_audit_readme(
        assessment,
        list(artifacts.keys()),
        generated_at_utc,
        baseline_included=diff is not None,
    ).encode("utf-8")

    manifest_artifacts = [
        {
            "path": name,
            "sha256": _sha256_hex(artifacts[name]),
            "size_bytes": len(artifacts[name]),
            "media_type": _media_type(name),
        }
        for name in sorted(artifacts)
    ]

    manifest: dict[str, Any] = {
        "schema_version": PACK_SCHEMA_VERSION,
        "pack_type": "ai-security-assessment-audit-evidence-pack",
        "generated_at_utc": generated_at_utc,
        "generator": {
            "name": "ai-security-assessment",
            "version": __version__,
        },
        "assessment": {
            "name": assessment.name,
            "organisation": assessment.organisation,
            "scope": assessment.scope,
            "date": assessment.date,
            "overall": assessment.overall.value,
            "total_findings": scorecard["severity_counts"]["total"],
            "assessed_layers": scorecard["layer_coverage"]["assessed_layers"],
            "total_layers": scorecard["layer_coverage"]["total_layers"],
        },
        "baseline_included": diff is not None,
        "frameworks": control_crosswalk()["frameworks"],
        "artifacts": manifest_artifacts,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    all_hashed_files = dict(artifacts)
    all_hashed_files["manifest.json"] = manifest_bytes

    checksum_lines = [
        f"{_sha256_hex(all_hashed_files[name])}  {name}"
        for name in sorted(all_hashed_files)
    ]
    sha256sums_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")

    zip_files = dict(all_hashed_files)
    zip_files["SHA256SUMS.txt"] = sha256sums_bytes

    out_path = Path(out_zip)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(zip_files):
            zf.writestr(name, zip_files[name])

    return manifest
