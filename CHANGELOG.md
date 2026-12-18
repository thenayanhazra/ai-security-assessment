# Changelog

All notable changes to `ai-security-assessment` (`ai-assess`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-18

### Added
- Historical trend and regression tracking via **`ai-assess diff`** (`ai_security_assessment/diff.py`) computing added/resolved findings, severity deltas, rating transitions, and newly impacted/cleared governance controls with `--fail-on-regression`.
- Reusable composite GitHub Action (`action.yml`) with Marketplace branding, `$GITHUB_STEP_SUMMARY` executive summary, `$GITHUB_OUTPUT` metrics, rating gate, and optional SARIF upload.

### Changed
- Updated bundled `Dockerfile` default `AGENTLINT_VERSION` to `0.3.0`.

## [0.2.0] - 2026-12-17

### Added
- GHCR container publishing (`ghcr.io/thenayanhazra/ai-security-assessment:<tag>` and `:latest`) in `.github/workflows/release.yml` plus one-line `docker run` quickstart in `README.md`.
- Opt-in `publish-pypi` job in `.github/workflows/release.yml` gated on `vars.ENABLE_PYPI_PUBLISH == 'true'` using PyPI Trusted Publishing (`pypa/gh-action-pypi-publish`).
- Weekly upstream governance drift check (`scripts/check_governance_drift.py`, `.github/workflows/governance-drift.yml`, and offline unit tests in `tests/test_governance_drift.py`) comparing bundled `controls.json` against `ai-security-governance`.
- Five-stage end-to-end case study (`docs/end-to-end-case-study.md`) and terminal demo SVG.
- `GOV-05` and `INP-04` governance control mappings.

### Changed
- Updated `Dockerfile` default `ARG AGENTLINT_VERSION=0.2.0` with architecture-aware release download for `linux/amd64` (and `linux/arm64`).
- Updated `.github/workflows/ci.yml` demo job to fetch the latest `agentlint` release binary automatically with `v0.1.0` and `cargo` fallbacks.
- Split `.github/workflows/pages.yml` into `build` and `deploy` jobs, pinned GitHub Actions to commit SHAs, and grouped Dependabot updates.
- Synced bundled governance `controls.json` to the upstream 40-control catalogue and fixed SARIF locations, unique rule names, config tilde expansion, and runner passthrough options.
- Bumped package version from `0.1.0` to `0.2.0`.

## [0.1.0] - 2026-11-30

### Added
- Initial release of `ai-security-assessment` (`ai-assess`) combining `ai-threat-modelling-engine`, `agentlint`, `mcp-adversarial-harness`, and `llm-prompt-injection-fuzzer` into a unified executive report.
- Bundled no-key demo (`ai-assess demo`), theme/control mapping, KRI-based Red/Amber/Green rating, and HTML/PDF/Markdown/JSON/SARIF outputs.
- Hosted live sample report via GitHub Pages and GitHub Code Scanning SARIF workflow snippet.
