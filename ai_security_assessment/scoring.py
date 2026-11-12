"""Combine tool results into risks, control status and an overall rating."""

from __future__ import annotations

from collections import defaultdict
from datetime import date

from ai_security_assessment import __version__
from ai_security_assessment.catalogue import controls as control_catalogue
from ai_security_assessment.catalogue import themes
from ai_security_assessment.models import (
    SOURCE_LABELS,
    Assessment,
    ControlStatus,
    Finding,
    Rating,
    Risk,
    Severity,
    Source,
    SourceResult,
)

RATING_ORDER = [Rating.green, Rating.amber, Rating.red]


def severity_rating(sev: Severity) -> Rating:
    if sev.rank >= Severity.high.rank:
        return Rating.red
    if sev is Severity.medium:
        return Rating.amber
    return Rating.green


def worst(ratings: list[Rating]) -> Rating:
    rated = [r for r in ratings if r in RATING_ORDER]
    return max(rated, key=RATING_ORDER.index) if rated else Rating.not_assessed


def build_risks(results: list[SourceResult]) -> list[Risk]:
    by_theme: dict[str, list[Finding]] = defaultdict(list)
    for r in results:
        for f in r.findings:
            by_theme[f.theme].append(f)
    metric_rating = {r.source: worst([m.rating for m in r.metrics]) for r in results if r.ran}

    risks = []
    for key, findings in by_theme.items():
        t = themes()[key]
        sev = max((f.severity for f in findings), key=lambda s: s.rank)
        rating = severity_rating(sev)
        # A measured rate is a better guide than the worst single payload for model injection.
        if key == "model-injection" and Source.fuzzer in metric_rating:
            rating = metric_rating[Source.fuzzer]
        ctrl: list[str] = []
        for f in findings:
            for c in f.controls:
                if c not in ctrl:
                    ctrl.append(c)
        ordered = sorted(findings, key=lambda f: -f.severity.rank)
        risks.append(Risk(
            theme=key,
            title=t["title"],
            impact=" ".join(t["impact"].split()),
            action=t["action"],
            rating=rating,
            severity=sev,
            count=len(findings),
            sources=sorted({f.source for f in findings}, key=list(Source).index),
            controls=ctrl,
            examples=[f.title for f in ordered[:3]],
        ))
    risks.sort(key=lambda r: (RATING_ORDER.index(r.rating), r.severity.rank, r.count), reverse=True)
    return risks


def build_controls(results: list[SourceResult]) -> list[ControlStatus]:
    cat = control_catalogue()["controls"]
    agg: dict[str, list[Finding]] = defaultdict(list)
    for r in results:
        for f in r.findings:
            for c in f.controls:
                agg[c].append(f)
    out = []
    for cid, findings in agg.items():
        meta = cat.get(cid, {"title": "Unknown control", "domain": ""})
        out.append(ControlStatus(
            id=cid,
            title=meta["title"],
            domain=meta["domain"],
            findings=len(findings),
            worst=max((f.severity for f in findings), key=lambda s: s.rank),
            tested_by=sorted({f.source for f in findings}, key=list(Source).index),
        ))
    out.sort(key=lambda c: (-c.worst.rank, -c.findings, c.id))
    return out


def _lower_first(text: str) -> str:
    return text[0].lower() + text[1:]


def summarise(overall: Rating, results: list[SourceResult], risks: list[Risk]) -> list[str]:
    ran = [r for r in results if r.ran]
    total = sum(len(r.findings) for r in ran)
    critical = sum(1 for r in ran for f in r.findings if f.severity is Severity.critical)
    lines = [
        f"Overall rating: {overall}. The assessment found {total} issue{'s' if total != 1 else ''} "
        f"across {len(ran)} of {len(results)} areas assessed, {critical} of them critical."
    ]
    if risks:
        top = risks[0]
        lines.append(f"The most serious risk is that {_lower_first(top.title)}. "
                     f"Fix first: {_lower_first(top.action)}")
    else:
        lines.append("No issues were found in the areas assessed.")
    missing = [_lower_first(SOURCE_LABELS[r.source]) for r in results if not r.ran]
    if missing:
        lines.append("Not assessed: " + ", ".join(missing) + ". Results do not cover these areas.")
    else:
        lines.append("All four areas were assessed: architecture, instruction files, "
                     "tool servers and model resilience.")
    return lines


def assess(results: list[SourceResult], name: str, organisation: str, scope: str,
           when: str | None = None) -> Assessment:
    risks = build_risks(results)
    ratings = [r.rating for r in risks] + [m.rating for r in results if r.ran for m in r.metrics]
    overall = worst(ratings) if any(r.ran for r in results) else Rating.not_assessed
    return Assessment(
        name=name,
        organisation=organisation,
        scope=scope,
        date=when or date.today().isoformat(),
        overall=overall,
        summary=summarise(overall, results, risks),
        results=results,
        risks=risks,
        controls=build_controls(results),
        generator=f"ai-security-assessment {__version__}",
    )
