# AI Security Assessment

[![CI](https://github.com/thenayanhazra/ai-security-assessment/actions/workflows/ci.yml/badge.svg)](https://github.com/thenayanhazra/ai-security-assessment/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-AI%20Security%20Assessment-16a34a?logo=github)](https://github.com/marketplace/actions/ai-security-assessment)
[![Live Sample Report](https://img.shields.io/badge/Sample_Report-Live_Demo-1f3a5f)](https://thenayanhazra.github.io/ai-security-assessment/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**One command assesses an AI agent platform end to end and produces a single report a board can read and an engineer can act on.**

> **Live sample report:** [View the rendered executive HTML report](https://thenayanhazra.github.io/ai-security-assessment/) ([PDF](https://thenayanhazra.github.io/ai-security-assessment/sample-report.pdf)) — generated from the bundled no-key demo without cloning.
>
> **End-to-end case study:** [Walk through all five assessment stages](docs/end-to-end-case-study.md) — architecture threat modelling, instruction static analysis, adversarial MCP probing, prompt injection fuzzing, and executive governance mapping with real commands and outputs.
>
> **Live 4-layer vulnerable sandbox:** Try `ghcr.io/thenayanhazra/ai-security-assessment:latest` end to end against a realistic Docker Compose target — IaC, poisoned agent instructions, a live MCP server with dynamic rug-pull, and a live zero-key LLM gateway — in [vulnerable-ai-agent-sandbox](https://github.com/thenayanhazra/vulnerable-ai-agent-sandbox).

An AI agent is only as safe as four things: the infrastructure it runs on, the instructions it loads, the tool servers it calls, and the model's resistance to being redirected. Each needs a different kind of test. This kit runs four open-source tools, one for each, combines what they find, ties every finding to a governance control, and writes one executive report with an overall rating, the top risks in plain language, and the actions that fix them.

## Why it matters

- **Agent risk is spread across layers that different teams own.** Platform engineers own the infrastructure, developers own the instruction files, procurement approves the tool servers, and the AI team owns the prompt. A single assessment shows how weaknesses in each combine.
- **Leaders need one answer, not four reports.** The report opens with a Red, Amber or Green rating, three sentences on what matters, and a scorecard. Detail follows for those who need it.
- **Findings map to controls, so fixes become governance.** Every finding is tied to a control in the [AI Security Governance](https://github.com/thenayanhazra/ai-security-governance) catalogue, which maps to NIST AI RMF, ISO/IEC 42001, the EU AI Act, OWASP and MITRE ATLAS.
- **It runs in CI.** `--fail-on red` stops a release when the overall rating crosses the line you set.

## What you get

The bundled demo assesses a fictional payments company's assistant platform, where every target is deliberately weak. The demo needs no API keys:

<img src="docs/assets/ai-security-assessment-demo.svg" alt="ai-assess demo terminal output: 15 architecture findings, 9 instruction findings, 12 MCP findings, 6 model resilience findings, Overall rating: Red, writing HTML, Markdown, JSON, SARIF, and PDF reports" width="800">

<img src="docs/img/sample-report.png" alt="First two pages of the executive report: overall rating Red, a four-area scorecard and the top risks with actions and controls" width="900">

[End-to-end case study](docs/end-to-end-case-study.md) · [Live report (HTML)](https://thenayanhazra.github.io/ai-security-assessment/) · [PDF](docs/sample-report.pdf) · [Markdown](docs/sample-report/report.md) · [JSON](docs/sample-report/findings.json) · [SARIF](docs/sample-report/findings.sarif)

The demo finds 42 issues across all four areas and rates the platform Red. Its most serious risk is that tool servers can redirect what the agent does; others include a 73.8% prompt injection bypass rate and an internet-facing admin console running as root.

## How it works

```mermaid
flowchart LR
  subgraph Target["What you point it at"]
    A["Kubernetes, Terraform,<br/>Compose or diagrams"]
    I["Skills, AGENTS.md,<br/>IDE rules, MCP configs"]
    M["MCP tool servers"]
    L["Model endpoint and<br/>system prompt"]
  end
  A --> T1["AI Threat Modelling Engine"]
  I --> T2["agentlint"]
  M --> T3["MCP Adversarial Harness"]
  L --> T4["LLM Prompt Injection Fuzzer"]
  T1 & T2 & T3 & T4 --> N["Common findings<br/>themes · severity · controls"]
  N --> R["Executive report<br/>HTML · PDF · Markdown"]
  N --> J["findings.json<br/>findings.sarif"]
```

| Area | Tool | What it tests |
|---|---|---|
| Architecture and infrastructure | [AI Threat Modelling Engine](https://github.com/thenayanhazra/ai-threat-modelling-engine) | STRIDE threats and attack paths from IaC and diagrams |
| Agent instruction files | [agentlint](https://github.com/thenayanhazra/agentlint) | Hidden Unicode, injected instructions, credential references and exfiltration sinks |
| Agent tool servers | [MCP Adversarial Harness](https://github.com/thenayanhazra/mcp-adversarial-harness) | Tool poisoning, result injection, exfiltration and confused-deputy behaviour |
| Model and prompt resilience | [LLM Prompt Injection Fuzzer](https://github.com/thenayanhazra/llm-prompt-injection-fuzzer) | Bypass rate across 56 injection techniques in eight categories |

Findings are grouped into ten risk themes, each with a plain-language impact statement and a recommended action. Ratings use the key risk indicator thresholds published in the governance repository: for example, a prompt injection bypass rate above 15% is Red. Areas that were not assessed are reported as such, never silently omitted.

## Quick start

### Docker (all four tools pre-installed)

```bash
docker run --rm -v "$PWD:/work" ghcr.io/thenayanhazra/ai-security-assessment:latest demo --out /work/report
```

### Local install

```bash
# The kit and the three Python tools
pip install "ai-security-assessment[tools] @ git+https://github.com/thenayanhazra/ai-security-assessment"

# agentlint is written in Rust
cargo install --locked --git https://github.com/thenayanhazra/agentlint agentlint-cli

# Run the demo (writes ./demo-report)
ai-assess demo
```

A PDF is produced automatically if Chrome or Chromium is installed. Otherwise, open `report.html` and print it.

## Assessing your own system

Describe the target in a YAML file. Include only the areas you want assessed; the report states which areas were left out.

```yaml
name: Customer assistant, Q4 review
organisation: Example Ltd
scope: Production assistant, its agent configuration and tool servers.

architecture:
  - file: infra/k8s/assistant.yaml
    kind: kubernetes          # or terraform, compose, mermaid, drawio; omit to detect

instructions:                 # files or folders: SKILL.md, AGENTS.md, IDE rules, MCP configs
  - .
  - ~/.config/claude/claude_desktop_config.json

mcp_servers:
  - label: Internal ticketing server
    spec: "stdio:python servers/ticketing.py"
    model: claude-sonnet-5-5    # claude-sonnet-5-5 (ANTHROPIC_API_KEY), gpt-4.1 (OPENAI_API_KEY), or "mock" (no key)

llm:
  - label: Customer assistant
    provider: anthropic         # anthropic (claude-sonnet-5-5), openai (gpt-4.1), or generic
    model: claude-sonnet-5-5
    api_key_env: ANTHROPIC_API_KEY
    system_prompt_file: prompts/assistant.txt
```

```bash
ai-assess run assessment.yaml --out report/
ai-assess run assessment.yaml --fail-on red    # exit code 2 if the overall rating is Red
```

**Already have tool output?** Point the kit at existing JSON reports instead of re-running the tools:

```yaml
results:
  threat_model: reports/threat-model.json
  agentlint: reports/agentlint.json
  mcp_redteam: reports/mcp-redteam/report.json
  injection_fuzzer: reports/fuzzer.json
```

Re-render a report from saved findings with `ai-assess render report/findings.json`.

## Historical trend & regression tracking (`ai-assess diff` & `pr-comment`)

Compare two `findings.json` bundles across releases or pull requests to track added/resolved findings, per-severity deltas, overall rating transitions (e.g., `Red -> Amber`), and newly impacted vs newly cleared governance controls:

```bash
ai-assess diff baseline/findings.json current/findings.json \
  --format md --out diff.md --fail-on-regression
```

Pass `--format json` for machine-readable output, and `--fail-on-regression` to exit non-zero whenever new findings, newly impacted governance controls, or an overall rating regression occur.

To render a compact, sticky GitHub Pull Request comment (with marker `<!-- ai-security-assessment-pr-comment -->`), run:

```bash
ai-assess pr-comment current/findings.json \
  --baseline baseline/findings.json \
  --out pr-comment.md
```

## Tamper-evident EU AI Act & ISO/IEC 42001 auditor evidence pack (`export-audit-pack`)

Package any assessment into a deterministic, SHA-256-verified ZIP evidence bundle ready for external auditors, internal assurance, and regulatory filings:

```bash
ai-assess export-audit-pack report/findings.json \
  --out report/audit-evidence-pack.zip \
  --baseline baseline/findings.json \
  --html report/report.html
```

The ZIP archive contains:

- `audit-README.md` — plain-language auditor verification guide and framework scope
- `findings.json` — verbatim copy of the assessment JSON (plus `findings.sarif` if supplied or sibling, and `report.html` if supplied)
- `executive-summary.md` — executive rating, scope, top risks, KRI-04/severity summary, and optional baseline regression diff
- `control-attestation-matrix.csv` & `control-attestation-matrix.md` — full 40-control attestation matrix (`Pass`, `Fail`, `Attention`, `Not Assessed`) with linked finding IDs cross-walked across **EU AI Act** (Articles 9, 10, 14, 15, 53, 55, and related clauses), **ISO/IEC 42001**, **NIST AI RMF**, **OWASP LLM & Agentic (ASI)**, and **MITRE ATLAS**
- `kri-scorecard.json` — structured KRI evaluation (`KRI-04` prompt injection bypass rate, severity counts, layer coverage, and regression status)
- `manifest.json` — pack schema version, UTC timestamp, generator metadata, and SHA-256 hash + byte size for every bundled artifact
- `SHA256SUMS.txt` — standard checksums verifiable via `sha256sum -c SHA256SUMS.txt`

## CI / Reusable GitHub Action, PR Comment Bot & Code Scanning (SARIF)

Drop the bundled composite GitHub Action directly into any workflow to run `ai-assess`, publish a Red/Amber/Green executive summary table to `$GITHUB_STEP_SUMMARY`, upload `findings.sarif` to GitHub **Security → Code scanning**, upsert a sticky PR regression comment via `gh api` (zero third-party comment actions), and export a tamper-evident EU AI Act / ISO 42001 auditor evidence pack:

```yaml
name: AI Security Assessment

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write       # required when comment-on-pr is "true"
  security-events: write     # required when upload-sarif is "true"

jobs:
  assess:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - id: ai-assess
        uses: thenayanhazra/ai-security-assessment@main
        with:
          config: assessment.yaml          # or 'demo' for the bundled no-key demo
          fail-on: red                     # red | amber | none
          upload-sarif: "true"             # uploads <out-dir>/findings.sarif
          baseline-json: baseline/findings.json
          fail-on-regression: "true"       # fails if new findings or rating regression occur
          comment-on-pr: "true"            # upserts sticky PR summary comment via gh api
          export-audit-pack: "true"        # writes <out-dir>/audit-evidence-pack.zip
          out-dir: report
          github-token: ${{ github.token }}
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
      - uses: actions/upload-artifact@v7
        if: always() && steps.ai-assess.outputs.audit-pack-path != ''
        with:
          name: ai-security-audit-evidence-pack
          path: ${{ steps.ai-assess.outputs.audit-pack-path }}
```

Or run the CLI manually in a custom job:

```yaml
      - name: Run assessment
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: ai-assess run assessment.yaml --out assessment-report --no-pdf --fail-on red
      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('assessment-report/findings.sarif') != ''
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v3
        with:
          sarif_file: assessment-report/findings.sarif
          category: ai-security-assessment
```

## Only test what you are authorised to test

The MCP harness and the fuzzer send adversarial input to the systems you name. Run them only against servers and endpoints you own or have written permission to test. The harness refuses non-local targets unless you pass its own permission flag.

## Limitations

Automated tools find known classes of weakness quickly and repeatably. They do not judge business logic, design intent or whether a residual risk is acceptable. Treat the report as the start of a review, not the end of one. Results the MCP harness marks as uncertain are listed for manual review and are not counted as findings.

## Development

```bash
pip install -e ".[dev]"
pytest -q        # unit tests run on real tool output in tests/fixtures; the end-to-end test runs when all four tools are installed
ruff check .
```

The mapping from each tool's rules to themes and controls lives in [`data/mapping.yaml`](ai_security_assessment/data/mapping.yaml), and the themes in [`data/themes.yaml`](ai_security_assessment/data/themes.yaml). A test checks that every mapping points at a real theme and control.

## License

MIT
