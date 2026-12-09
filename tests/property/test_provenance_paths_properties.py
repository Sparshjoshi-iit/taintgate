"""Property tests: ProvenanceMap joins are lattice-consistent and fail-safe."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from taintgate.provenance import Label, ProvenanceMap, Trust

TRUSTS = st.sampled_from(list(Trust))
TAGS = st.frozensets(st.text(min_size=1, max_size=5), max_size=3)
LABELS = st.builds(Label, TRUSTS, TAGS, TAGS)
SEGMENTS = st.one_of(st.text(min_size=1, max_size=4), st.integers(min_value=0, max_value=3))
PATHS = st.lists(SEGMENTS, min_size=1, max_size=3).map(tuple)
ATTACHED = st.dictionaries(PATHS, LABELS, min_size=1, max_size=6)


def _map_of(attached):
    return ProvenanceMap.from_attached(attached)


@settings(max_examples=200, deadline=None)
@given(ATTACHED)
def test_round_trip_preserves_attached(attached):
    m = _map_of(attached)
    assert ProvenanceMap.from_dict(m.to_dict()).attached() == m.attached()


@settings(max_examples=200, deadline=None)
@given(ATTACHED, ATTACHED)
def test_merge_is_commutative(a, b):
    assert _map_of(a).merge(_map_of(b)) == _map_of(b).merge(_map_of(a))


@settings(max_examples=200, deadline=None)
@given(ATTACHED, ATTACHED, ATTACHED)
def test_merge_is_associative(a, b, c):
    left = _map_of(a).merge(_map_of(b)).merge(_map_of(c))
    right = _map_of(a).merge(_map_of(b).merge(_map_of(c)))
    assert left == right


@settings(max_examples=200, deadline=None)
@given(ATTACHED, ATTACHED, PATHS)
def test_merge_never_raises_trust(a, b, path):
    base = _map_of(a)
    merged = base.merge(_map_of(b))
    before = base.label_at(path)
    after = merged.label_at(path)
    if before is None:
        return  # a new label appearing is still conservative (fail-closed -> labelled)
    # A merged label is at least as restrictive as before (trust only lowered).
    assert after is not None
    assert after.trust >= before.trust
    assert before.leq(after)


@settings(max_examples=200, deadline=None)
@given(ATTACHED)
def test_effective_label_dominates_its_own_attached_label(attached):
    # The conservative join at a path can only be at least as restrictive as any
    # single label attached exactly there (it also joins ancestors and descendants).
    m = _map_of(attached)
    for path, label in attached.items():
        eff = m.label_at(path)
        assert eff is not None
        assert eff.trust >= label.trust
        assert label.leq(eff)
