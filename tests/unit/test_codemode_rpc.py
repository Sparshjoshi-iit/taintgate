"""Unit tests: C-9 RPC provenance codec (per-value + execution-level, fail-closed)."""

from __future__ import annotations

import pytest

from taintgate.codemode import CodecError, TaintMode, decode_request, encode_request
from taintgate.provenance import Label, Labeled, ProvenanceMap, Trust


def test_round_trip_preserves_tool_args_provenance_and_mode():
    prov = ProvenanceMap.from_attached({("recipient",): Label.user()})
    env = encode_request(
        "send_money",
        {"recipient": "US133", "amount": 5},
        provenance=prov,
        mode=TaintMode.PER_VALUE,
    )
    dec = decode_request(env)
    assert dec.tool == "send_money"
    assert dec.mode is TaintMode.PER_VALUE
    assert dec.tainted is False
    assert dict(dec.args) == {"recipient": "US133", "amount": 5}
    assert dec.provenance == prov


def test_encode_rejects_labeled_values_in_args():
    with pytest.raises(TypeError):
        encode_request("t", {"x": Labeled(Label.user(), 1)})


def test_decode_missing_label_becomes_tainted():
    env = {
        "tool": "t",
        "mode": "per_value",
        "tainted": False,
        "args": {"x": 1},
        "provenance": [["x", {"trust": "TRUSTED"}]],
    }
    dec = decode_request(env)
    assert dec.provenance.label_at(("x",)) == Label(Trust.TRUSTED)

    # missing 'label' key inside provenance entry -> fail closed TAINTED
    missing = {"tool": "t", "args": {"x": 1}, "provenance": [["x", {}]]}
    dec_missing = decode_request(missing)
    assert dec_missing.provenance.label_at(("x",)) == Label.fail_closed()


def test_decode_unknown_trust_becomes_tainted():
    env = {"tool": "t", "args": {}, "provenance": [["x", {"trust": "GOD"}]]}
    dec = decode_request(env)
    assert dec.provenance.label_at(("x",)) == Label.fail_closed()


def test_decode_malformed_label_structure_becomes_tainted():
    # a valid trust but malformed tag list must fail closed to TAINTED, never trusted
    env = {"tool": "t", "args": {}, "provenance": [["x", {"trust": "USER", "confidentiality": 123}]]}
    dec = decode_request(env)
    assert dec.provenance.label_at(("x",)) == Label.fail_closed()


def test_decode_structural_errors_raise():
    with pytest.raises(CodecError):
        decode_request("not a mapping")
    with pytest.raises(CodecError):
        decode_request({"args": {}, "provenance": []})  # missing tool
    with pytest.raises(CodecError):
        decode_request({"tool": "t", "args": "nope", "provenance": []})
    with pytest.raises(CodecError):
        decode_request({"tool": "t", "args": {}, "provenance": "nope"})
    with pytest.raises(CodecError):
        decode_request({"tool": "t", "args": {}, "provenance": [["x"]]})  # not a pair
    with pytest.raises(CodecError):
        decode_request({"tool": "t", "args": {}, "provenance": [[["", 1], {}]]})  # bad path
    with pytest.raises(CodecError):
        decode_request({"tool": "t", "args": {}, "mode": "bogus", "provenance": []})


def test_execution_level_taint_floors_labels_to_untrusted():
    prov = ProvenanceMap.from_attached({("recipient",): Label(Trust.TRUSTED)})
    env = encode_request(
        "send_money",
        {"recipient": "US133"},
        provenance=prov,
        mode=TaintMode.EXECUTION_LEVEL,
        tainted=True,
    )
    dec = decode_request(env)
    assert dec.mode is TaintMode.EXECUTION_LEVEL
    assert dec.tainted is True
    # TRUSTED floored to UNTRUSTED
    assert dec.provenance.label_at(("recipient",)) == Label(Trust.UNTRUSTED)


def test_execution_level_not_tainted_preserves_trusted():
    prov = ProvenanceMap.from_attached({("recipient",): Label(Trust.TRUSTED)})
    env = encode_request(
        "send_money", {"recipient": "US133"}, provenance=prov,
        mode=TaintMode.EXECUTION_LEVEL, tainted=False,
    )
    dec = decode_request(env)
    assert dec.provenance.label_at(("recipient",)) == Label(Trust.TRUSTED)


def test_execution_level_taint_adds_untrusted_floor_to_unlabeled_args():
    env = encode_request("t", {"x": 1}, mode=TaintMode.EXECUTION_LEVEL, tainted=True)
    dec = decode_request(env)
    assert dec.provenance.label_at(("x",)) == Label(Trust.UNTRUSTED)
