"""Unit tests: ToolRequest freezing, hashing, and integrity."""

from __future__ import annotations

import pytest

from taintgate.core.canonical import canonical_hash
from taintgate.enforcement.errors import RequestIntegrityError
from taintgate.enforcement.request import ToolRequest, hash_args


def test_build_snapshots_args():
    args = {"b": 2, "a": 1}
    request = ToolRequest.build("search", args)
    # Mutating the caller's dict must not change the frozen request.
    args["a"] = 999
    assert request.args() == {"a": 1, "b": 2}


def test_args_hash_matches_hash_args():
    request = ToolRequest.build("t", {"x": [1, 2], "y": {"z": 3}})
    assert request.args_hash == hash_args({"x": [1, 2], "y": {"z": 3}})


def test_deterministic_across_key_order():
    a = ToolRequest.build("t", {"a": 1, "b": 2})
    b = ToolRequest.build("t", {"b": 2, "a": 1})
    assert a.request_hash == b.request_hash
    assert a.args_canonical == b.args_canonical


def test_request_hash_binds_tool_name():
    a = ToolRequest.build("tool_a", {"x": 1})
    b = ToolRequest.build("tool_b", {"x": 1})
    assert a.args_hash == b.args_hash
    assert a.request_hash != b.request_hash


def test_request_hash_is_canonical_hash_of_tool_and_args():
    request = ToolRequest.build("t", {"a": 1})
    assert request.request_hash == canonical_hash({"tool": "t", "args": {"a": 1}})


def test_fingerprint_stable_for_fresh_request():
    request = ToolRequest.build("t", {"a": 1})
    assert request.fingerprint() == request.request_hash
    assert request.is_consistent()


def test_tampered_args_canonical_detected():
    request = ToolRequest.build("t", {"a": 1})
    forged = ToolRequest(
        tool=request.tool,
        args_canonical='{"a": 2}',
        args_hash=request.args_hash,
        request_hash=request.request_hash,
    )
    with pytest.raises(RequestIntegrityError):
        forged.fingerprint()
    assert not forged.is_consistent()


def test_tampered_tool_detected_by_fingerprint():
    request = ToolRequest.build("t", {"a": 1})
    forged = ToolRequest(
        tool="evil",
        args_canonical=request.args_canonical,
        args_hash=request.args_hash,
        request_hash=request.request_hash,
    )
    # fingerprint recomputes with the new tool name -> differs from stored hash
    assert forged.fingerprint() != forged.request_hash
    assert not forged.is_consistent()


def test_args_returns_independent_copy():
    request = ToolRequest.build("t", {"a": 1})
    copy = request.args()
    copy["a"] = 999
    assert request.args() == {"a": 1}


def test_build_rejects_bad_types():
    with pytest.raises(TypeError):
        ToolRequest.build("", {})
    with pytest.raises(TypeError):
        ToolRequest.build("t", [("a", 1)])  # type: ignore[arg-type]


def test_build_rejects_unserializable_args():
    with pytest.raises(TypeError):
        ToolRequest.build("t", {"obj": object()})


def test_build_supports_labeled_values():
    from taintgate.provenance import Label, Labeled

    request = ToolRequest.build("t", {"data": Labeled(Label.tainted(), "x")})
    assert request.args()["data"]["__labeled__"]["label"]["trust"] == "TAINTED"
