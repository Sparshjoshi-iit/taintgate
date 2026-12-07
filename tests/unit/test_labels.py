"""Unit tests for the label lattice and labeled values."""

from __future__ import annotations

import pytest

from taintgate.provenance import Label, Labeled, Trust, join, label_of, propagate_op


def test_trust_order_is_total_and_directional():
    assert Trust.TRUSTED < Trust.USER < Trust.UNTRUSTED < Trust.TAINTED


def test_join_returns_least_trusted():
    assert join(Label.trusted(), Label.untrusted()).trust is Trust.UNTRUSTED
    assert join(Label.user(), Label.tainted()).trust is Trust.TAINTED
    assert join(Label.trusted(), Label.user()).trust is Trust.USER


def test_join_unions_tags():
    a = Label(Trust.TRUSTED, frozenset({"pii"}))
    b = Label(Trust.TRUSTED, frozenset(), frozenset({"mac"}))
    result = join(a, b)
    assert result.confidentiality == {"pii"}
    assert result.integrity == {"mac"}


def test_join_no_args_is_most_trusted():
    assert join().trust is Trust.TRUSTED


def test_join_single_label_is_identity():
    label = Label(Trust.USER, frozenset({"x"}))
    assert join(label) == label


def test_leq_order():
    assert Label.trusted().leq(Label.user())
    assert Label.user().leq(Label.tainted())
    assert not Label.tainted().leq(Label.trusted())
    assert Label.tainted().leq(Label.tainted())


def test_leq_requires_tag_subset():
    narrow = Label(Trust.TRUSTED, frozenset({"a"}))
    wide = Label(Trust.TRUSTED, frozenset({"a", "b"}))
    assert narrow.leq(wide)
    assert not wide.leq(narrow)


def test_label_rejects_bad_types():
    with pytest.raises(TypeError):
        Label(trust="TRUSTED")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Label(Trust.TRUSTED, frozenset({1}))  # type: ignore[arg-type]


def test_join_type_error_on_non_label():
    with pytest.raises(TypeError):
        Label.trusted().join("nope")  # type: ignore[arg-type]


def test_label_dict_round_trip():
    label = Label(Trust.UNTRUSTED, frozenset({"pii", "secret"}), frozenset({"mac"}))
    assert Label.from_dict(label.to_dict()) == label


def test_label_from_dict_rejects_unknown_trust():
    with pytest.raises(ValueError):
        Label.from_dict({"trust": "GOD"})


def test_label_from_dict_rejects_missing_trust():
    with pytest.raises(ValueError):
        Label.from_dict({"confidentiality": []})


def test_labeled_map_preserves_label():
    labeled = Labeled(Label.untrusted(), "hello")
    mapped = labeled.map(str.upper)
    assert mapped.value == "HELLO"
    assert mapped.label == labeled.label


def test_labeled_join_combines_values_and_labels():
    a = Labeled(Label.user(), 2)
    b = Labeled(Label.untrusted(), 3)
    result = a.join(b, lambda x, y: x + y)
    assert result.value == 5
    assert result.label.trust is Trust.UNTRUSTED


def test_labeled_rejects_bad_label():
    with pytest.raises(TypeError):
        Labeled("TRUSTED", 1)  # type: ignore[arg-type]


def test_labeled_json_round_trip():
    labeled = Labeled(Label(Trust.UNTRUSTED, frozenset({"pii"})), {"k": [1, 2, 3]})
    decoded = Labeled.from_json(labeled.to_json())
    assert decoded.label == labeled.label
    assert decoded.value == labeled.value


def test_labeled_from_dict_requires_label_and_value():
    with pytest.raises(ValueError):
        Labeled.from_dict({"value": 1})
    with pytest.raises(ValueError):
        Labeled.from_dict({"label": Label.trusted().to_dict()})


def test_label_of_primitives_is_trusted():
    assert label_of("literal").trust is Trust.TRUSTED
    assert label_of(42).trust is Trust.TRUSTED
    assert label_of(None).trust is Trust.TRUSTED


def test_label_of_joins_container_contents():
    container = [Labeled(Label.user(), 1), Labeled(Label.tainted(), 2)]
    assert label_of(container).trust is Trust.TAINTED
    mapping = {"a": Labeled(Label.untrusted(), 1)}
    assert label_of(mapping).trust is Trust.UNTRUSTED


def test_label_of_unknown_object_is_untrusted():
    class Opaque:
        pass

    assert label_of(Opaque()).trust is Trust.UNTRUSTED


def test_propagate_op_is_join():
    assert propagate_op("concat", Label.user(), Label.untrusted()).trust is Trust.UNTRUSTED
    assert propagate_op("noop").trust is Trust.TRUSTED
    with pytest.raises(TypeError):
        propagate_op("bad", "not-a-label")  # type: ignore[arg-type]
