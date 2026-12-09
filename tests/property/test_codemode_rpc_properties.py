"""Property tests: C-9 codec round-trips provenance and never raises trust on taint."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from taintgate.codemode import TaintMode, decode_request, encode_request
from taintgate.provenance import Label, ProvenanceMap, Trust

TRUSTS = st.sampled_from(list(Trust))
TAGS = st.frozensets(st.text(min_size=1, max_size=4), max_size=3)
LABELS = st.builds(Label, TRUSTS, TAGS, TAGS)
SEGMENTS = st.one_of(st.text(min_size=1, max_size=4), st.integers(min_value=0, max_value=3))
PATHS = st.lists(SEGMENTS, min_size=1, max_size=3).map(tuple)
ATTACHED = st.dictionaries(PATHS, LABELS, min_size=1, max_size=6)

PLAIN = st.one_of(st.integers(), st.text(max_size=6), st.booleans(), st.none())
NESTED = st.recursive(
    PLAIN,
    lambda c: st.one_of(
        st.lists(c, max_size=3),
        st.dictionaries(st.text(min_size=1, max_size=4), c, max_size=3),
    ),
    max_leaves=5,
)
ARGS = st.dictionaries(st.text(min_size=1, max_size=4), NESTED, max_size=4)


@settings(max_examples=200, deadline=None)
@given(ARGS, ATTACHED)
def test_round_trip_preserves_args_and_provenance(args, attached):
    prov = ProvenanceMap.from_attached(attached)
    env = encode_request("t", args, provenance=prov, mode=TaintMode.PER_VALUE)
    dec = decode_request(env)
    assert dec.tool == "t"
    assert dec.mode is TaintMode.PER_VALUE
    assert dec.tainted is False
    assert dict(dec.args) == dict(args)
    assert dec.provenance == prov


@settings(max_examples=200, deadline=None)
@given(ATTACHED, st.lists(st.text(min_size=1, max_size=4), min_size=1, max_size=4, unique=True))
def test_execution_level_taint_never_leaves_trusted(attached, keys):
    prov = ProvenanceMap.from_attached(attached)
    args = {k: 1 for k in keys}
    env = encode_request("t", args, provenance=prov, mode=TaintMode.EXECUTION_LEVEL, tainted=True)
    dec = decode_request(env)
    for key in keys:
        label = dec.provenance.label_at((key,))
        assert label is not None
        assert label.trust is not Trust.TRUSTED
        assert label.trust >= Trust.UNTRUSTED
