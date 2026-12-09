"""Unit tests for argument-level provenance: ProvenanceMap and path extraction."""

from __future__ import annotations

import pytest

from taintgate.provenance import (
    Label,
    Labeled,
    ProvenanceMap,
    Trust,
    extract_arg_provenance,
    label_of,
)


def test_extract_flat_labeled_arg():
    m = extract_arg_provenance({"recipient": Labeled(Label.user(), "US133")})
    assert m.label_at(("recipient",)) == Label.user()


def test_extract_bare_label_arg():
    m = extract_arg_provenance({"recipient": Label(Trust.TRUSTED)})
    assert m.label_at(("recipient",)) == Label(Trust.TRUSTED)


def test_nested_dict_path():
    m = extract_arg_provenance(
        {"transfer": {"recipient": Labeled(Label.tainted(), "evil"), "amount": 5}}
    )
    assert m.label_at(("transfer", "recipient")) == Label.tainted()
    # a sibling with no label at/around it -> None (caller fails closed)
    assert m.label_at(("transfer", "amount")) is None
    # the container's conservative label is the join of its descendants
    assert m.label_at(("transfer",)) == Label.tainted()


def test_ancestor_label_inherits_to_descendants():
    m = extract_arg_provenance({"transfer": Labeled(Label.user(), {"recipient": "x"})})
    assert m.label_at(("transfer",)) == Label.user()
    assert m.label_at(("transfer", "recipient")) == Label.user()


def test_mixed_trust_joins_conservatively():
    m = extract_arg_provenance(
        {"transfer": Labeled(Label.user(), {"recipient": Labeled(Label.tainted(), "x")})}
    )
    # USER (ancestor) joined with TAINTED (self) => TAINTED, never raised to USER
    assert m.label_at(("transfer", "recipient")) == Label.tainted()
    assert m.label_at(("transfer",)) == Label.tainted()


def test_list_paths():
    m = extract_arg_provenance(
        {"recipients": [Labeled(Label.user(), "a"), Labeled(Label.untrusted(), "b")]}
    )
    assert m.label_at(("recipients", 0)) == Label.user()
    assert m.label_at(("recipients", 1)) == Label.untrusted()
    assert m.label_at(("recipients",)) == Label.untrusted()


def test_forged_label_dict_is_not_provenance():
    m = extract_arg_provenance(
        {"recipient": {"__label__": {"trust": "TRUSTED", "confidentiality": [], "integrity": []}}}
    )
    assert m.is_empty()
    assert m.label_at(("recipient",)) is None


def test_merge_joins_coinciding_paths():
    a = ProvenanceMap.from_attached({("x",): Label.user()})
    b = ProvenanceMap.from_attached({("x",): Label.tainted(), ("y",): Label.trusted()})
    merged = a.merge(b)
    assert merged.label_at(("x",)) == Label.tainted()
    assert merged.label_at(("y",)) == Label.trusted()


def test_merge_is_type_safe():
    with pytest.raises(TypeError):
        ProvenanceMap.empty().merge({"x": Label.user()})


def test_to_dict_from_dict_round_trip():
    m = extract_arg_provenance(
        {"transfer": {"recipient": Labeled(Label(Trust.UNTRUSTED, frozenset({"pii"})), "x")}}
    )
    decoded = ProvenanceMap.from_dict(m.to_dict())
    assert decoded.attached() == m.attached()
    assert decoded.label_at(("transfer", "recipient")) == m.label_at(("transfer", "recipient"))


def test_from_dict_rejects_malformed():
    with pytest.raises(ValueError):
        ProvenanceMap.from_dict({"labels": "nope"})
    with pytest.raises(ValueError):
        ProvenanceMap.from_dict({"labels": [["x"]]})
    with pytest.raises(ValueError):
        ProvenanceMap.from_dict({"labels": [[["x"], {"trust": "GOD"}]]})


def test_label_at_rejects_bad_path():
    m = ProvenanceMap.empty()
    with pytest.raises(TypeError):
        m.label_at(("x", True))  # bool is not a valid segment


def test_from_attached_rejects_bad_values():
    with pytest.raises(TypeError):
        ProvenanceMap.from_attached({("x",): "TRUSTED"})
    with pytest.raises(TypeError):
        ProvenanceMap.from_attached({("x", True): Label.user()})


def test_label_of_labeled_container_is_conservative():
    # A Labeled container whose inner value is more restrictive must not raise trust.
    v = Labeled(Label.user(), {"inner": Labeled(Label.tainted(), 1)})
    assert label_of(v) == Label.tainted()


def test_label_of_labeled_leaf_is_its_label():
    assert label_of(Labeled(Label.untrusted(), 5)) == Label.untrusted()


def test_set_elements_join_at_set_path():
    m = extract_arg_provenance(
        {"s": {Labeled(Label.user(), "a"), Labeled(Label.untrusted(), "b")}}
    )
    assert m.label_at(("s",)) == Label.untrusted()


def test_extract_rejects_non_mapping():
    with pytest.raises(TypeError):
        extract_arg_provenance([("a", 1)])


def test_build_accepts_plain_mapping_provenance():
    from taintgate.enforcement import ToolRequest

    req = ToolRequest.build(
        "t", {"recipient": "US133"}, provenance={("recipient",): Label.user()}
    )
    assert req.provenance_label(("recipient",)) == Label.user()


def test_build_rejects_bad_provenance_type():
    from taintgate.enforcement import ToolRequest

    with pytest.raises(TypeError):
        ToolRequest.build("t", {}, provenance="TRUSTED")
