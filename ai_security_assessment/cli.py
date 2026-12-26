"""ai-assess: run the assessment and write the report."""

from __future__ import annotations

import argparse
import contextlib
import json
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from importlib.resources import as_file, files
from pathlib import Path

from ai_security_assessment import __version__
from ai_security_assessment.config import AssessmentConfig
from ai_security_assessment.models import Assessment, Rating
from ai_security_assessment.report import write_all
from ai_security_assessment.runner import run_all
from ai_security_assessment.scoring import assess

FAIL_LEVELS = {"red": [Rating.red], "amber": [Rating.red, Rating.amber]}


def _finish(a: Assessment, out: Path, pdf: bool, fail_on: str | None) -> int:
    written = write_all(a, out, pdf=pdf)
    print(f"\nOverall rating: {a.overall}")
    for line in a.summary:
        print(f"  {line}")
    print("\nWrote:")
    for p in written:
        print(f"  {p}")
    if pdf and not any(p.suffix == ".pdf" for p in written):
        print("  (no PDF: Chrome or Chromium not found; open report.html and print to PDF instead)")
    if fail_on and a.overall in FAIL_LEVELS[fail_on]:
        return 2
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = AssessmentConfig.load(args.config)
    print(f"Assessing: {cfg.name}")
    results = run_all(cfg, args.out / "raw")
    a = assess(results, cfg.name, cfg.organisation, cfg.scope)
    return _finish(a, args.out, not args.no_pdf, args.fail_on)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def _simulated_target(script: Path, port: int) -> Iterator[None]:
    proc = subprocess.Popen([sys.executable, str(script), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
            time.sleep(0.1)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def cmd_demo(args: argparse.Namespace) -> int:
    with as_file(files("ai_security_assessment") / "demo") as demo:
        port = _free_port()
        template = (demo / "assessment.yaml").read_text()
        text = (template.replace("{python}", sys.executable)
                .replace("{demo}", str(demo)).replace("{port}", str(port)))
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "assessment.yaml"
            cfg_path.write_text(text)
            cfg = AssessmentConfig.load(cfg_path)
            # Resolve demo-relative paths against the packaged demo folder, not the temp dir.
            for t in cfg.architecture:
                t.file = demo / t.file.relative_to(Path(tmp))
            cfg.instructions = [demo / p.relative_to(Path(tmp)) for p in cfg.instructions]
            cfg.base_dir = demo
            print(f"Assessing: {cfg.name}")
            print("  Starting the simulated model endpoint (keyword-filter target)")
            with _simulated_target(demo / "simulated_target.py", port):
                results = run_all(cfg, args.out / "raw")
    a = assess(results, cfg.name, cfg.organisation, cfg.scope)
    return _finish(a, args.out, not args.no_pdf, None)


def cmd_render(args: argparse.Namespace) -> int:
    a = Assessment.model_validate(json.loads(args.findings.read_text()))
    return _finish(a, args.out, not args.no_pdf, None)


def cmd_diff(args: argparse.Namespace) -> int:
    from ai_security_assessment.diff import diff_assessments, render_diff_json, render_diff_markdown

    diff = diff_assessments(args.base, args.head)
    rendered = render_diff_json(diff) if args.format == "json" else render_diff_markdown(diff)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if args.fail_on_regression and diff["regressed"]:
        return 1
    return 0


def cmd_pr_comment(args: argparse.Namespace) -> int:
    from ai_security_assessment.diff import render_pr_comment

    rendered = render_pr_comment(
        args.findings,
        baseline_path=args.baseline,
        sarif_url=args.sarif_url,
        audit_pack_note=args.audit_pack_note,
        run_url=args.run_url,
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


def cmd_export_audit_pack(args: argparse.Namespace) -> int:
    from ai_security_assessment.audit_pack import export_audit_pack

    manifest = export_audit_pack(
        args.findings,
        args.out,
        sarif_path=args.sarif,
        baseline_path=args.baseline,
        html_path=args.html,
    )
    meta = manifest["assessment"]
    print(
        f"Exported tamper-evident auditor evidence pack: {args.out} "
        f"({len(manifest['artifacts'])} hashed artifacts · overall {meta['overall']})"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="ai-assess",
        description="Run AI security tools against one target and produce a single executive report.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run an assessment described in a YAML file")
    run.add_argument("config", type=Path)
    run.add_argument("--out", type=Path, default=Path("assessment-report"))
    run.add_argument("--no-pdf", action="store_true", help="skip PDF generation")
    run.add_argument("--fail-on", choices=list(FAIL_LEVELS),
                     help="exit with code 2 if the overall rating is at or above this level")
    run.set_defaults(func=cmd_run)

    demo = sub.add_parser("demo", help="run the bundled demo assessment (no API keys needed)")
    demo.add_argument("--out", type=Path, default=Path("demo-report"))
    demo.add_argument("--no-pdf", action="store_true")
    demo.set_defaults(func=cmd_demo)

    render = sub.add_parser("render", help="re-render a report from findings.json")
    render.add_argument("findings", type=Path)
    render.add_argument("--out", type=Path, default=Path("assessment-report"))
    render.add_argument("--no-pdf", action="store_true")
    render.set_defaults(func=cmd_render)

    diff = sub.add_parser("diff", help="compare two findings.json bundles to track regressions and governance deltas")
    diff.add_argument("base", type=Path, help="baseline findings.json path")
    diff.add_argument("head", type=Path, help="head/candidate findings.json path")
    diff.add_argument("--out", type=Path, default=None, help="write diff report to a file instead of stdout")
    diff.add_argument("--format", choices=["md", "json"], default="md", help="output format (default: md)")
    diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="exit non-zero if new findings, newly impacted controls, or a rating regression are detected",
    )
    diff.set_defaults(func=cmd_diff)

    pr_comment = sub.add_parser(
        "pr-comment",
        help="render a compact sticky GitHub PR comment from findings.json (with optional baseline diff)",
    )
    pr_comment.add_argument("findings", type=Path, help="head/current findings.json path")
    pr_comment.add_argument(
        "--baseline", type=Path, default=None, help="optional baseline findings.json for regression diff"
    )
    pr_comment.add_argument(
        "--out", type=Path, default=None, help="write PR comment Markdown to a file instead of stdout"
    )
    pr_comment.add_argument("--sarif-url", default="", help="optional link to GitHub Code Scanning / SARIF results")
    pr_comment.add_argument("--audit-pack-note", default="", help="optional label or link for the exported audit pack")
    pr_comment.add_argument("--run-url", default="", help="optional link to the CI workflow run")
    pr_comment.set_defaults(func=cmd_pr_comment)

    audit = sub.add_parser(
        "export-audit-pack",
        help="export a tamper-evident EU AI Act & ISO/IEC 42001 auditor evidence pack ZIP bundle",
    )
    audit.add_argument("findings", type=Path, help="path to findings.json")
    audit.add_argument("--out", type=Path, required=True, help="output ZIP path (e.g. audit-evidence-pack.zip)")
    audit.add_argument(
        "--sarif", type=Path, default=None, help="optional findings.sarif path (auto-detected if sibling)"
    )
    audit.add_argument(
        "--baseline", type=Path, default=None, help="optional baseline findings.json for regression section"
    )
    audit.add_argument("--html", type=Path, default=None, help="optional report.html to bundle verbatim")
    audit.set_defaults(func=cmd_export_audit_pack)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
