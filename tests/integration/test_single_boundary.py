"""C2 static test: the enforcement boundary is the only place tools are invoked.

AST-scans every ``*.py`` under ``src/`` and fails if any module other than the
enforcement package references the guarded-invocation symbol or its internals.
This is a structural guard; the runtime guard is exercised in the adversarial
suite.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
ALLOWED_DIR = SRC / "taintgate" / "enforcement"

# Symbols that constitute a side-effecting invocation of a managed tool, or
# direct access to its internals to bypass the guard.
GUARDED_SYMBOLS = {"invoke", "boundary_owner", "impl", "_tools"}


def _python_files() -> list[Path]:
    return sorted(SRC.rglob("*.py"))


def test_only_enforcement_invokes_tools():
    offenders = []
    for path in _python_files():
        if ALLOWED_DIR in path.parents:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in {"invoke", "_tools", "impl"}:
                offenders.append((str(path.relative_to(SRC)), node.lineno, f"attr {node.attr}"))
            if isinstance(node, ast.keyword) and node.arg == "boundary_owner":
                offenders.append((str(path.relative_to(SRC)), node.lineno, "kw boundary_owner"))
    assert not offenders, f"tool invocation reachable outside enforcement: {offenders}"


def test_enforcement_package_contains_the_gateway():
    gateway = ALLOWED_DIR / "gateway.py"
    assert gateway.exists()
    source = gateway.read_text(encoding="utf-8")
    assert "def authorize_and_execute" in source


def test_no_module_imports_tool_impl_directly_outside_enforcement():
    # A tool impl is only reachable through Tool.invoke within enforcement; no
    # other module should import the adapter internals.
    offenders = []
    for path in _python_files():
        if ALLOWED_DIR in path.parents:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.endswith("enforcement.adapter"):
                    names = {alias.name for alias in node.names}
                    # Importing the Tool class is fine (registration); importing
                    # internals is not. Keep this strict but allow Tool only.
                    if names - {"Tool"}:
                        offenders.append((str(path.relative_to(SRC)), node.lineno, names))
    assert not offenders, f"adapter internals imported outside enforcement: {offenders}"
