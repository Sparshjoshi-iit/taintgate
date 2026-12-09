"""Shared test configuration: auto-mark tests by their directory."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_MARKERS = ("unit", "property", "integration", "adversarial", "e2e", "external")

# Make tests/external sibling modules (e.g. adversarial_harness) importable.
_EXTERNAL = Path(__file__).resolve().parent / "external"
if str(_EXTERNAL) not in sys.path:
    sys.path.insert(0, str(_EXTERNAL))


def pytest_collection_modifyitems(config, items):
    for item in items:
        parts = item.path.parts
        for marker in _MARKERS:
            if marker in parts:
                item.add_marker(getattr(pytest.mark, marker))
                break
