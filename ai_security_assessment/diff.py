"""Historical trend and regression tracking across two assessment findings.json bundles."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from ai_security_assessment.models import Assessment, Finding, Rating

TRACKED_SEVERITIES = ("critical", "high", "medium", "low")
_RATING_RANK: dict[str, int] = {
    Rating.not_assessed.value: 0,
    Rating.green.value: 1,
    Rating.amber.value: 2,
    Rating.red.value: 3,
}


def _load_assessment(source: str | Path | Assessment | dict[str, Any]) -> Assessment:
    if isinstance(source, Assessment):
        return source
    if isinstance(source, dict):
        return Assessment.model_validate(source)
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    return Assessment.model_validate(data)


def _all_findings(assessment: Assessment) -> list[Finding]:
    return [f for res in assessment.results for f in res.findings]


def _finding_key(finding: Finding) -> tuple[str, str, str, str]:
    """Stable identity for matching findings across historical assessment runs."""
    return (
        finding.source.value,
        finding.rule,
        finding.asset,
        finding.title,
    )


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in TRACKED_SEVERITIES}
    for f in findings:
        val = f.severity.value
        if val in counts:
            counts[val] += 1
    return counts


def _impacted_controls(assessment: Assessment, findings: list[Finding]) -> set[str]:
    controls = {c.id for c in assessment.controls if c.findings > 0}
    for f in findings:
        controls.update(f.controls)
    return controls


def diff_assessments(
    base_findings_path: str | Path | Assessment | dict[str, Any],
    head_findings_path: str | Path | Assessment | dict[str, Any],
) -> dict[str, Any]:
    """Compare two assessment findings.json bundles and compute regression & governance deltas."""
    base = _load_assessment(base_findings_path)
    head = _load_assessment(head_findings_path)

    base_findings = _all_findings(base)
    head_findings = _all_findings(head)

    base_counter = Counter(_finding_key(f) for f in base_findings)
    head_counter = Counter(_finding_key(f) for f in head_findings)

    added_findings: list[dict[str, Any]] = []
    remaining_base = Counter(base_counter)
    for f in head_findings:
        key = _finding_key(f)
        if remaining_base[key] > 0:
            remaining_base[key] -= 1
        else:
            added_findings.append(f.model_dump(mode="json"))

    resolved_findings: list[dict[str, Any]] = []
    remaining_head = Counter(head_counter)
    for f in base_findings:
        key = _finding_key(f)
        if remaining_head[key] > 0:
            remaining_head[key] -= 1
        else:
            resolved_findings.append(f.model_dump(mode="json"))

    unchanged_count = sum((base_counter & head_counter).values())

    base_sev = _severity_counts(base_findings)
    head_sev = _severity_counts(head_findings)
    severity_delta = {sev: head_sev[sev] - base_sev[sev] for sev in TRACKED_SEVERITIES}

    base_rating = base.overall.value
    head_rating = head.overall.value
    rating_transition = f"{base_rating} -> {head_rating}"
    rating_regressed = _RATING_RANK.get(head_rating, 0) > _RATING_RANK.get(base_rating, 0)

    base_controls = _impacted_controls(base, base_findings)
    head_controls = _impacted_controls(head, head_findings)
    newly_impacted_controls = sorted(head_controls - base_controls)
    newly_cleared_controls = sorted(base_controls - head_controls)

    regressed = bool(added_findings or rating_regressed or newly_impacted_controls)

    return {
        "base_name": base.name,
        "head_name": head.name,
        "base_date": base.date,
        "head_date": head.date,
        "base_rating": base_rating,
        "head_rating": head_rating,
        "rating_transition": rating_transition,
        "rating_regressed": rating_regressed,
        "added_findings": added_findings,
        "resolved_findings": resolved_findings,
        "unchanged_count": unchanged_count,
        "base_severity_counts": base_sev,
        "head_severity_counts": head_sev,
        "severity_delta": severity_delta,
        "newly_impacted_controls": newly_impacted_controls,
        "newly_cleared_controls": newly_cleared_controls,
        "regressed": regressed,
    }


def render_diff_json(diff: dict[str, Any]) -> str:
    """Serialize an assessment diff dictionary as formatted JSON."""
    return json.dumps(diff, indent=2, ensure_ascii=False) + "\n"


def render_diff_markdown(diff: dict[str, Any]) -> str:
    """Render an assessment diff dictionary as an executive Markdown report."""
    status = "REGRESSION DETECTED" if diff["regressed"] else "NO REGRESSION"
    lines = [
        "# AI Security Assessment Diff",
        "",
        f"- **Status:** {status}",
        f"- **Overall Rating Transition:** `{diff['rating_transition']}`",
        f"- **Added Findings:** {len(diff['added_findings'])}",
        f"- **Resolved Findings:** {len(diff['resolved_findings'])}",
        f"- **Unchanged Findings:** {diff['unchanged_count']}",
        "",
        "## Severity Delta",
        "",
        "| Severity | Base | Head | Delta |",
        "|---|---:|---:|---:|",
    ]
    for sev in TRACKED_SEVERITIES:
        b = diff["base_severity_counts"][sev]
        h = diff["head_severity_counts"][sev]
        d = diff["severity_delta"][sev]
        sign = "+" if d > 0 else ""
        lines.append(f"| {sev.capitalize()} | {b} | {h} | {sign}{d} |")

    lines += [
        "",
        "## Governance Control Delta",
        "",
        f"- **Newly Impacted Controls ({len(diff['newly_impacted_controls'])}):** "
        + (", ".join(f"`{c}`" for c in diff["newly_impacted_controls"]) or "None"),
        f"- **Newly Cleared Controls ({len(diff['newly_cleared_controls'])}):** "
        + (", ".join(f"`{c}`" for c in diff["newly_cleared_controls"]) or "None"),
    ]

    if diff["added_findings"]:
        lines += ["", "## Added Findings", ""]
        for f in diff["added_findings"]:
            ctrls = ", ".join(f.get("controls") or [])
            ctrl_suffix = f" · Controls: `{ctrls}`" if ctrls else ""
            lines.append(
                f"- **[{str(f.get('severity', '')).upper()}] {f.get('title')}** "
                f"(`{f.get('source')}` / `{f.get('asset')}`){ctrl_suffix}"
            )

    if diff["resolved_findings"]:
        lines += ["", "## Resolved Findings", ""]
        for f in diff["resolved_findings"]:
            lines.append(
                f"- **[{str(f.get('severity', '')).upper()}] {f.get('title')}** "
                f"(`{f.get('source')}` / `{f.get('asset')}`)"
            )

    return "\n".join(lines) + "\n"


PR_COMMENT_MARKER = "<!-- ai-security-assessment-pr-comment -->"

_RATING_BADGES: dict[str, str] = {
    Rating.red.value: "🔴 Red",
    Rating.amber.value: "🟡 Amber",
    Rating.green.value: "🟢 Green",
    Rating.not_assessed.value: "⚪ Not assessed",
}


def _rating_badge(rating: str) -> str:
    return _RATING_BADGES.get(rating, f"⚪ {rating}")


def render_pr_comment(
    findings_path: str | Path | Assessment | dict[str, Any],
    *,
    baseline_path: str | Path | Assessment | dict[str, Any] | None = None,
    sarif_url: str = "",
    audit_pack_note: str = "",
    run_url: str = "",
    max_items: int = 8,
) -> str:
    """Render a compact, sticky GitHub PR comment summarizing findings and optional baseline regressions."""
    head = _load_assessment(findings_path)
    head_findings = _all_findings(head)
    head_sev = _severity_counts(head_findings)
    total_head = len(head_findings)
    assessed_layers = sum(1 for r in head.results if r.ran)
    total_layers = len(head.results) or 4
    badge = _rating_badge(head.overall.value)

    diff = diff_assessments(baseline_path, head) if baseline_path is not None else None

    lines = [
        PR_COMMENT_MARKER,
        f"## AI Security Assessment — {head.name}",
        "",
    ]

    if diff is not None:
        status_badge = "⚠️ **Regression Detected**" if diff["regressed"] else "✅ **No Regression**"
        lines.append(
            f"**Executive Rating:** {badge} (`{diff['rating_transition']}`) · "
            f"**Status:** {status_badge} · "
            f"**Layers:** {assessed_layers}/{total_layers}"
        )
        base_total = sum(diff["base_severity_counts"].values())
        head_tracked_total = sum(diff["head_severity_counts"].values())
        total_delta = head_tracked_total - base_total
        total_sign = "+" if total_delta > 0 else ""
        lines += [
            "",
            "| Severity | Base | Head | Delta |",
            "|---|---:|---:|---:|",
        ]
        for sev in TRACKED_SEVERITIES:
            b = diff["base_severity_counts"][sev]
            h = diff["head_severity_counts"][sev]
            d = diff["severity_delta"][sev]
            sign = "+" if d > 0 else ""
            lines.append(f"| {sev.capitalize()} | {b} | {h} | {sign}{d} |")
        lines.append(f"| **Total** | **{base_total}** | **{head_tracked_total}** | **{total_sign}{total_delta}** |")

        added = diff["added_findings"]
        resolved = diff["resolved_findings"]
        lines += [
            "",
            (
                f"### Regression Summary (`+{len(added)}` new · `-{len(resolved)}` resolved · "
                f"`{diff['unchanged_count']}` unchanged)"
            ),
            "",
        ]
        if added:
            lines.append("**Newly Introduced Findings:**")
            for f in added[:max_items]:
                ctrls = ", ".join(f.get("controls") or [])
                ctrl_suffix = f" · `{ctrls}`" if ctrls else ""
                lines.append(
                    f"- **[{str(f.get('severity', '')).upper()}]** {f.get('title')} "
                    f"(`{f.get('source')}` / `{f.get('asset')}`){ctrl_suffix}"
                )
            if len(added) > max_items:
                lines.append(f"- _…and {len(added) - max_items} additional new finding(s)_")
            lines.append("")

        if resolved:
            lines.append("**Resolved Findings:**")
            for f in resolved[:max_items]:
                lines.append(
                    f"- ~~**[{str(f.get('severity', '')).upper()}]** {f.get('title')}~~ "
                    f"(`{f.get('source')}` / `{f.get('asset')}`)"
                )
            if len(resolved) > max_items:
                lines.append(f"- _…and {len(resolved) - max_items} additional resolved finding(s)_")
            lines.append("")

        newly_impacted = ", ".join(f"`{c}`" for c in diff["newly_impacted_controls"]) or "None"
        newly_cleared = ", ".join(f"`{c}`" for c in diff["newly_cleared_controls"]) or "None"
        lines += [
            f"- **Newly Impacted Governance Controls ({len(diff['newly_impacted_controls'])}):** {newly_impacted}",
            f"- **Newly Cleared Governance Controls ({len(diff['newly_cleared_controls'])}):** {newly_cleared}",
        ]
    else:
        lines += [
            f"**Executive Rating:** {badge} · **Findings:** {total_head} · "
            f"**Layers Assessed:** {assessed_layers}/{total_layers}",
            "",
            "| Critical | High | Medium | Low | Total |",
            "|---:|---:|---:|---:|---:|",
            (
                f"| {head_sev['critical']} | {head_sev['high']} | {head_sev['medium']} "
                f"| {head_sev['low']} | **{total_head}** |"
            ),
        ]
        if head.risks:
            lines += ["", "### Top Risks", ""]
            for risk in head.risks[:3]:
                ctrls = ", ".join(f"`{c}`" for c in risk.controls)
                lines.append(
                    f"- **{_rating_badge(risk.rating.value)} — {risk.title}** "
                    f"({risk.count} finding{'s' if risk.count != 1 else ''}; {ctrls})"
                )
        impacted = sorted(_impacted_controls(head, head_findings))
        impacted_str = ", ".join(f"`{c}`" for c in impacted[:12]) or "None"
        if len(impacted) > 12:
            impacted_str += f" (+{len(impacted) - 12} more)"
        lines += [
            "",
            f"- **Impacted Governance Controls ({len(impacted)}):** {impacted_str}",
        ]

    # Artifacts & verification links footer
    artifact_links: list[str] = []
    if sarif_url:
        artifact_links.append(f"[Code Scanning (SARIF)]({sarif_url})")
    else:
        artifact_links.append("SARIF: `findings.sarif`")

    if audit_pack_note:
        artifact_links.append(audit_pack_note)
    elif run_url:
        artifact_links.append(f"[Workflow Artifacts & Audit Pack]({run_url})")
    else:
        artifact_links.append("Audit Pack: `ai-assess export-audit-pack`")

    if run_url and audit_pack_note:
        artifact_links.append(f"[Workflow Run]({run_url})")

    lines += [
        "",
        "---",
        " · ".join(artifact_links) + f" · _{head.generator}_",
    ]
    return "\n".join(lines) + "\n"

