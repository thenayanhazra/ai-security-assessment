"""Write the assessment as HTML, PDF, Markdown, JSON and SARIF."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from importlib.resources import files
from pathlib import Path

from jinja2 import Environment

from ai_security_assessment import __version__
from ai_security_assessment.models import SOURCE_LABELS, Assessment, Finding, Rating, Severity, Source

SARIF_LEVEL = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
    Severity.info: "note",
}
CHROME_NAMES = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge"]


def _rating_class(r: Rating | str) -> str:
    return "r-" + str(r).split()[0]


def _sarif_rule_name(rule_id: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", rule_id) if p]
    return "".join(p[0].upper() + p[1:] for p in parts) or "SecurityFinding"


def _sarif_location(f: Finding) -> dict:
    uri = f"assessment-target/{f.source.value}"
    start_line = 1
    if f.source is Source.agentlint and f.evidence and ":" in f.evidence[0]:
        path_part, _, line_part = f.evidence[0].rpartition(":")
        clean_path = path_part.strip().replace("\\", "/")
        if clean_path:
            uri = clean_path.lstrip("/") or uri
        if line_part.strip().isdigit():
            start_line = max(1, int(line_part.strip()))
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": start_line},
        }
    }


def render_html(a: Assessment) -> str:
    env = Environment(autoescape=True)
    env.filters["label"] = lambda s: SOURCE_LABELS[Source(s)]
    template = env.from_string((files("ai_security_assessment") / "data" / "report.html.j2").read_text())
    return template.render(a=a, rc=_rating_class)


def render_markdown(a: Assessment) -> str:
    out = [f"# {a.name}: AI security assessment\n",
           f"{a.organisation + ' · ' if a.organisation else ''}{a.date} · {a.generator}\n",
           f"**Overall rating: {a.overall}**\n"]
    out += [line + "\n" for line in a.summary]
    out.append("\n## Scorecard\n\n| Area | Result | Rating |\n|---|---|---|\n")
    for r in a.results:
        if r.ran:
            for m in r.metrics:
                out.append(f"| {r.label} | {m.name}: {m.display} | {m.rating} |\n")
        else:
            out.append(f"| {r.label} | Not assessed: {r.detail} | Not assessed |\n")
    out.append("\n## Top risks\n\n")
    for i, k in enumerate(a.risks[:5], 1):
        out.append(f"### {i}. {k.title} ({k.rating})\n\n{k.impact}\n\n**Action:** {k.action}\n\n"
                   f"{k.count} findings · worst {k.severity} · controls {', '.join(k.controls)}\n\n")
    out.append("## Controls affected\n\n| Control | Title | Findings | Worst |\n|---|---|---|---|\n")
    for c in a.controls:
        out.append(f"| {c.id} | {c.title} | {c.findings} | {c.worst} |\n")
    out.append("\n## Findings\n")
    for r in a.results:
        if not (r.ran and r.findings):
            continue
        out.append(f"\n### {r.label}\n\n| ID | Finding | Severity | Asset | Controls |\n|---|---|---|---|---|\n")
        for f in sorted(r.findings, key=lambda f: -f.severity.rank):
            title = f.title.replace("|", "\\|")
            out.append(f"| {f.id} | {title} | {f.severity} | {f.asset} | {', '.join(f.controls)} |\n")
    return "".join(out)


def render_sarif(a: Assessment) -> str:
    rules: dict[str, dict] = {}
    results = []
    for r in a.results:
        for f in r.findings:
            rule_id = f"{f.source}/{f.rule}"
            rules.setdefault(rule_id, {
                "id": rule_id,
                "name": _sarif_rule_name(rule_id),
                "shortDescription": {"text": f.title[:200]},
                "properties": {"tags": f.controls, "theme": f.theme},
            })
            result = {
                "ruleId": rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}. {' '.join(f.evidence)}".strip()},
                "locations": [_sarif_location(f)],
                "properties": {"severity": f.severity.value, "controls": f.controls, "source": f.source.value},
            }
            results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ai-security-assessment",
                "version": __version__,
                "informationUri": "https://github.com/thenayanhazra/ai-security-assessment",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def find_chrome() -> str | None:
    for name in CHROME_NAMES:
        if path := shutil.which(name):
            return path
    return None


def render_pdf(html_path: Path, pdf_path: Path) -> bool:
    """Print the HTML report to PDF with a local Chrome or Chromium. Returns False if none is found."""
    chrome = find_chrome()
    if not chrome:
        return False
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [chrome, "--headless=new", "--no-sandbox", "--disable-gpu", f"--user-data-dir={profile}",
             "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}", html_path.resolve().as_uri()],
            capture_output=True, timeout=120, check=False,
        )
    return pdf_path.exists() and pdf_path.stat().st_size > 0


def write_all(a: Assessment, out: Path, pdf: bool = True) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    html = out / "report.html"
    html.write_text(render_html(a))
    written.append(html)
    for name, content in [("report.md", render_markdown(a)),
                          ("findings.json", a.model_dump_json(indent=2)),
                          ("findings.sarif", render_sarif(a))]:
        (out / name).write_text(content)
        written.append(out / name)
    if pdf and render_pdf(html, out / "report.pdf"):
        written.append(out / "report.pdf")
    return written
