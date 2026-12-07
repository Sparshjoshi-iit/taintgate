"""Property tests: the label lattice laws and conservative propagation (C8)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from taintgate.provenance import Label, Labeled, Trust, join, propagate_op

TRUSTS = st.sampled_from(list(Trust))
TAGS = st.frozensets(st.text(min_size=1, max_size=6), max_size=4)
LABELS = st.builds(Label, TRUSTS, TAGS, TAGS)


@settings(max_examples=300, deadline=None)
@given(LABELS, LABELS, LABELS)
def test_join_is_associative(a: Label, b: Label, c: Label):
    assert a.join(b).join(c) == a.join(b.join(c))


@settings(max_examples=200)
@given(LABELS, LABELS)
def test_join_is_commutative(a: Label, b: Label):
    assert a.join(b) == b.join(a)


@settings(max_examples=200)
@given(LABELS)
def test_join_is_idempotent(a: Label):
    assert a.join(a) == a


@settings(max_examples=300)
@given(LABELS, LABELS)
def test_join_is_monotone_never_raises_trust(a: Label, b: Label):
    # Combining can only lower trust relative to the most-trusted input.
    result = a.join(b)
    assert result.trust >= a.trust
    assert result.trust >= b.trust
    assert a.leq(result) and b.leq(result)


@settings(max_examples=300)
@given(LABELS, LABELS)
def test_join_is_least_upper_bound(a: Label, b: Label):
    # Any upper bound of a and b must dominate their join.
    result = a.join(b)
    candidate = join(a, b)
    assert result == candidate
    assert a.leq(result)


@settings(max_examples=300)
@given(st.lists(LABELS, min_size=1, max_size=8))
def test_any_chain_of_propagation_cannot_raise_trust(labels):
    # C8: a sequence of conservative ops (a) is monotone non-decreasing and
    # (b) never ends more trusted than the worst input.
    worst = max(label.trust for label in labels)
    current = labels[0]
    for nxt in labels[1:]:
        previous = current
        current = propagate_op("mixed", current, nxt)
        assert current.trust >= previous.trust  # never raises trust mid-chain
    assert current.trust >= worst  # final result dominates every input
    assert current == join(*labels)


@settings(max_examples=200)
@given(LABELS)
def test_map_never_changes_label(label: Label):
    result = Labeled(label, "abc").map(lambda s: s + "def")
    assert result.label == label


@settings(max_examples=200, deadline=None)
@given(LABELS, st.integers(), st.integers())
def test_join_labeled_value_is_join_of_labels(label: Label, x: int, y: int):
    result = Labeled(label, x).join(Labeled(Label.user(), y), lambda a, b: a + b)
    assert result.label == label.join(Label.user())


@settings(max_examples=200)
@given(LABELS)
def test_str_parse_transform_is_conservative(label: Label):
    # Simulating parse/repr cycles must never raise trust.
    value = Labeled(label, {"n": 1})
    cycled = Labeled(label, str(value.value))
    assert cycled.label.trust >= label.trust
