"""Shared test configuration: auto-mark tests by their directory."""

from __future__ import annotations

import pytest

_MARKERS = ("unit", "property", "integration", "adversarial", "e2e")


def pytest_collection_modifyitems(config, items):
    for item in items:
        parts = item.path.parts
        for marker in _MARKERS:
            if marker in parts:
                item.add_marker(getattr(pytest.mark, marker))
                break
