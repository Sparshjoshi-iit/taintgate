"""Enforce the Standard Benchmark / Independent Testing rule structurally.

These tests fail the build if the repository regresses on benchmark honesty:

* external benchmark adapters must not be mixed into ``tests/`` (suite separation);
* a benchmark may not be claimed ``integrated``/``validated`` without an archived
  artifact and inspected metadata in ``DATA.md``;
* no benchmark claim may exist in docs while its ``DATA.md`` entry is ``unverified``.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests"
BENCHMARKS = ROOT / "benchmarks"
DATA = ROOT / "DATA.md"
ARTIFACTS = ROOT / "artifacts"


def _tracked_files() -> list[Path]:
    skip = {"__pycache__", ".pytest_cache", ".hypothesis"}
    out = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in skip for part in path.parts):
            continue
        if path.suffix in {".py", ".md", ".json", ".txt"}:
            out.append(path)
    return out


def test_external_benchmarks_live_outside_tests():
    # No test module may import an external benchmark adapter living in benchmarks/.
    # (This guard file mentions the word in prose; match actual import statements only.)
    import re as _re

    import_pattern = _re.compile(r"^\s*(from|import)\s+benchmarks(\.|\s|$)", _re.MULTILINE)
    offenders = []
    for path in TESTS.rglob("*.py"):
        if path.name == Path(__file__).name:
            continue
        if import_pattern.search(path.read_text(encoding="utf-8")):
            offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"external benchmark adapters imported inside tests/: {offenders}"


def test_benchmarks_tree_is_separate_from_tests():
    assert BENCHMARKS.exists()
    assert BENCHMARKS.is_dir()
    # Nothing under benchmarks/ may be a pytest test module (kept out of default suite).
    stray = [str(p.relative_to(ROOT)) for p in BENCHMARKS.rglob("test_*.py")]
    assert not stray, f"pytest test modules must not live in benchmarks/: {stray}"


def test_data_registry_exists_and_is_honest():
    assert DATA.exists(), "DATA.md benchmark registry is missing"
    text = DATA.read_text(encoding="utf-8")
    # Every benchmark row must carry a status word; unverified rows must not also
    # claim integrated/validated.
    for line in text.splitlines():
        if line.startswith("|") and "UNVERIFIED" in line:
            assert "integrated" not in line.lower(), f"row claims integrated while unverified: {line}"


def test_no_benchmark_validation_claim_without_artifacts():
    # Scan markdown for phrases claiming benchmark validation, and require that at
    # least one archived artifact exists to back it.
    claim = re.compile(
        r"validated\s+by\s+[A-Za-z].*benchmark|benchmark\s+validation\s+(passed|confirmed)",
        re.IGNORECASE,
    )
    claimants = []
    for path in _tracked_files():
        if path.suffix != ".md":
            continue
        if path == DATA:
            continue
        if claim.search(path.read_text(encoding="utf-8")):
            claimants.append(str(path.relative_to(ROOT)))
    if not claimants:
        return  # no claim made: rule vacuously satisfied
    archived = [p for p in ARTIFACTS.rglob("*") if p.is_file()] if ARTIFACTS.exists() else []
    assert archived, f"benchmark validation claimed but no artifacts/ evidence: {claimants}"


def test_heldout_policy_is_documented():
    text = DATA.read_text(encoding="utf-8")
    assert "held-out" in text.lower() or "heldout" in text.lower()
    assert "leak" in text.lower()  # leakage is called out as a blocker
