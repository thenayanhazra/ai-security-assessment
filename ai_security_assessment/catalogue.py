"""Reference data bundled with the kit: themes, tool mappings and governance controls."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from typing import Any

import yaml

_DATA = files("ai_security_assessment") / "data"


@cache
def themes() -> dict[str, dict[str, Any]]:
    return yaml.safe_load((_DATA / "themes.yaml").read_text())


@cache
def mapping() -> dict[str, dict[str, dict[str, Any]]]:
    return yaml.safe_load((_DATA / "mapping.yaml").read_text())


@cache
def controls() -> dict[str, Any]:
    return json.loads((_DATA / "controls.json").read_text())


@cache
def crosswalk() -> dict[str, Any]:
    return json.loads((_DATA / "crosswalk.json").read_text())


def classify(source: str, key: str, default_theme: str) -> tuple[str, list[str]]:
    """Return (theme, controls) for a tool-native identifier."""
    entry = mapping().get(source, {}).get(key, {"theme": default_theme})
    theme = entry["theme"]
    merged = list(themes()[theme]["controls"])
    for c in entry.get("controls", []):
        if c not in merged:
            merged.append(c)
    return theme, merged
