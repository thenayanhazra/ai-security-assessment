#!/usr/bin/env python3
"""Check bundled governance controls.json for drift against upstream governance.json."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_BUNDLED_PATH = (
    Path(__file__).resolve().parent.parent / "ai_security_assessment" / "data" / "controls.json"
)
DEFAULT_UPSTREAM_URL = (
    "https://raw.githubusercontent.com/thenayanhazra/ai-security-governance/main/dist/governance.json"
)


def _extract_upstream_controls(upstream: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Normalize upstream governance.json controls into {id: {title, domain}}."""
    raw_controls = upstream.get("controls")
    if isinstance(raw_controls, list):
        result: dict[str, dict[str, str]] = {}
        for item in raw_controls:
            cid = item["id"]
            result[cid] = {
                "title": item["title"],
                "domain": item["domain"],
            }
        return result
    if isinstance(raw_controls, dict):
        return {
            cid: {"title": entry["title"], "domain": entry["domain"]}
            for cid, entry in raw_controls.items()
        }
    raise ValueError("Upstream governance.json is missing a valid 'controls' list or mapping")


def compare_catalogs(bundled: dict[str, Any], upstream: dict[str, Any]) -> list[str]:
    """Compare bundled controls.json against upstream governance.json.

    Returns a list of human-readable drift descriptions (empty if fully aligned).
    """
    drifts: list[str] = []

    bundled_domains = bundled.get("domains", {})
    upstream_domains = upstream.get("domains", {})
    if not isinstance(bundled_domains, dict) or not isinstance(upstream_domains, dict):
        drifts.append("Invalid 'domains' section: expected mapping in both bundled and upstream")
    else:
        for code in sorted(set(upstream_domains) - set(bundled_domains)):
            drifts.append(f"Domain missing from bundled controls.json: {code} ({upstream_domains[code]!r})")
        for code in sorted(set(bundled_domains) - set(upstream_domains)):
            drifts.append(f"Extra domain in bundled controls.json: {code} ({bundled_domains[code]!r})")
        for code in sorted(set(bundled_domains) & set(upstream_domains)):
            if bundled_domains[code] != upstream_domains[code]:
                drifts.append(
                    f"Domain label drift for {code}: bundled={bundled_domains[code]!r} "
                    f"!= upstream={upstream_domains[code]!r}"
                )

    bundled_controls = bundled.get("controls", {})
    if not isinstance(bundled_controls, dict):
        drifts.append("Invalid 'controls' section in bundled controls.json: expected mapping")
        return drifts

    upstream_controls = _extract_upstream_controls(upstream)

    for cid in sorted(set(upstream_controls) - set(bundled_controls)):
        drifts.append(f"Control missing from bundled controls.json: {cid} ({upstream_controls[cid]['title']!r})")
    for cid in sorted(set(bundled_controls) - set(upstream_controls)):
        drifts.append(f"Extra control in bundled controls.json: {cid}")

    for cid in sorted(set(bundled_controls) & set(upstream_controls)):
        b_entry = bundled_controls[cid]
        u_entry = upstream_controls[cid]
        if b_entry.get("title") != u_entry["title"]:
            drifts.append(
                f"Control {cid} title drift: bundled={b_entry.get('title')!r} != upstream={u_entry['title']!r}"
            )
        if b_entry.get("domain") != u_entry["domain"]:
            drifts.append(
                f"Control {cid} domain drift: bundled={b_entry.get('domain')!r} != upstream={u_entry['domain']!r}"
            )

    return drifts


def load_upstream(upstream_file: Path | None, upstream_url: str, timeout: int = 30) -> dict[str, Any]:
    """Load upstream governance.json from a local file or remote URL."""
    if upstream_file is not None:
        return json.loads(upstream_file.read_text(encoding="utf-8"))
    req = urllib.request.Request(
        upstream_url,
        headers={"User-Agent": "ai-security-assessment-governance-drift-check"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check bundled ai_security_assessment/data/controls.json against upstream governance.json."
    )
    parser.add_argument(
        "--bundled",
        type=Path,
        default=DEFAULT_BUNDLED_PATH,
        help=f"Path to bundled controls.json (default: {DEFAULT_BUNDLED_PATH})",
    )
    parser.add_argument(
        "--upstream-file",
        type=Path,
        default=None,
        help="Local path to upstream governance.json (skips network fetch)",
    )
    parser.add_argument(
        "--upstream-url",
        default=DEFAULT_UPSTREAM_URL,
        help=f"URL to upstream governance.json (default: {DEFAULT_UPSTREAM_URL})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    bundled = json.loads(args.bundled.read_text(encoding="utf-8"))
    upstream = load_upstream(args.upstream_file, args.upstream_url)
    drifts = compare_catalogs(bundled, upstream)

    if drifts:
        print(f"DRIFT DETECTED ({len(drifts)} differences):", file=sys.stderr)
        for item in drifts:
            print(f"  - {item}", file=sys.stderr)
        return 1

    control_count = len(bundled.get("controls", {}))
    domain_count = len(bundled.get("domains", {}))
    print(f"OK: {control_count} controls across {domain_count} domains match upstream governance catalogue.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
