"""Offline unit tests for scripts/check_governance_drift.py."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_governance_drift.py"
BUNDLED_PATH = REPO_ROOT / "ai_security_assessment" / "data" / "controls.json"


def _load_drift_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_governance_drift", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _upstream_from_bundled(bundled: dict) -> dict:
    """Build a matching upstream governance.json payload from bundled controls.json."""
    return {
        "schema_version": "1.0.0",
        "domains": copy.deepcopy(bundled["domains"]),
        "controls": [
            {
                "id": cid,
                "title": entry["title"],
                "domain": entry["domain"],
                "requirement": "Example requirement",
            }
            for cid, entry in bundled["controls"].items()
        ],
    }


def test_matching_catalog_passes_offline(tmp_path: Path, capsys) -> None:
    mod = _load_drift_module()
    bundled = json.loads(BUNDLED_PATH.read_text(encoding="utf-8"))
    upstream_file = tmp_path / "governance.json"
    upstream_file.write_text(json.dumps(_upstream_from_bundled(bundled)), encoding="utf-8")

    rc = mod.main(["--bundled", str(BUNDLED_PATH), "--upstream-file", str(upstream_file)])
    captured = capsys.readouterr()

    assert rc == 0
    assert "OK:" in captured.out
    assert f"{len(bundled['controls'])} controls" in captured.out


def test_missing_and_extra_controls_detected(tmp_path: Path, capsys) -> None:
    mod = _load_drift_module()
    bundled = json.loads(BUNDLED_PATH.read_text(encoding="utf-8"))
    upstream = _upstream_from_bundled(bundled)

    # Remove one control from upstream (making it "extra" in bundled) and add a new one ("missing" in bundled)
    upstream["controls"] = [c for c in upstream["controls"] if c["id"] != "GOV-01"]
    upstream["controls"].append(
        {"id": "GOV-99", "title": "New upstream control", "domain": "Governance and accountability"}
    )

    upstream_file = tmp_path / "governance.json"
    upstream_file.write_text(json.dumps(upstream), encoding="utf-8")

    rc = mod.main(["--bundled", str(BUNDLED_PATH), "--upstream-file", str(upstream_file)])
    captured = capsys.readouterr()

    assert rc == 1
    assert "GOV-99" in captured.err
    assert "GOV-01" in captured.err


def test_title_and_domain_drift_detected(tmp_path: Path, capsys) -> None:
    mod = _load_drift_module()
    bundled = json.loads(BUNDLED_PATH.read_text(encoding="utf-8"))
    upstream = _upstream_from_bundled(bundled)

    for ctrl in upstream["controls"]:
        if ctrl["id"] == "INP-01":
            ctrl["title"] = "Updated title upstream"
        if ctrl["id"] == "ACT-01":
            ctrl["domain"] = "Renamed domain"
    upstream["domains"]["ACT"] = "Renamed domain"

    upstream_file = tmp_path / "governance.json"
    upstream_file.write_text(json.dumps(upstream), encoding="utf-8")

    rc = mod.main(["--bundled", str(BUNDLED_PATH), "--upstream-file", str(upstream_file)])
    captured = capsys.readouterr()

    assert rc == 1
    assert "INP-01 title drift" in captured.err
    assert "ACT-01 domain drift" in captured.err
    assert "Domain label drift for ACT" in captured.err
