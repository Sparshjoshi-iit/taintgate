"""Unit tests: C-6 provenance-preserving memory and deterministic compaction."""

from __future__ import annotations

import pytest

from taintgate.memory import SUMMARY_KEY, Compactor, MemoryStore
from taintgate.provenance import Label, Labeled, Trust


def test_put_get_preserves_label_and_value():
    store = MemoryStore()
    store.put("k", Labeled(Label(Trust.UNTRUSTED, frozenset({"pii"})), "secret"))
    got = store.get("k")
    assert got is not None
    assert got.label == Label(Trust.UNTRUSTED, frozenset({"pii"}))
    assert got.value == "secret"


def test_update_overwrites():
    store = MemoryStore()
    store.put("k", Labeled(Label.user(), 1))
    store.update("k", Labeled(Label.tainted(), 2))
    assert store.get("k").value == 2
    assert store.get("k").label == Label.tainted()


def test_delete_removes_and_returns():
    store = MemoryStore()
    store.put("k", Labeled(Label.user(), 1))
    removed = store.delete("k")
    assert removed.value == 1
    assert "k" not in store
    assert store.get("k") is None


def test_context_label_is_conservative_join():
    store = MemoryStore()
    store.put("a", Labeled(Label.user(), 1))
    store.put("b", Labeled(Label.tainted(), 2))
    assert store.context_label().trust is Trust.TAINTED


def test_compactor_summary_label_is_join():
    comp = Compactor()
    summary = comp.summarize([Labeled(Label.user(), "a"), Labeled(Label.tainted(), "b")])
    assert summary.label.trust is Trust.TAINTED
    assert "a" in summary.value and "b" in summary.value


def test_compactor_empty_is_trusted():
    comp = Compactor()
    summary = comp.summarize([])
    assert summary.label.trust is Trust.TRUSTED
    assert summary.value == ""


def test_compact_folds_oldest_into_summary_with_joined_label():
    store = MemoryStore()
    store.put("old1", Labeled(Label.user(), "oldest"))
    store.put("old2", Labeled(Label.tainted(), "older"))
    store.put("recent", Labeled(Label.trusted(), "now"))

    store.compact(max_entries=2)

    # recent entry preserved; the two oldest folded into a TAINTED summary
    assert store.get("recent").value == "now"
    summary = store.get(SUMMARY_KEY)
    assert summary is not None
    assert summary.label.trust is Trust.TAINTED
    assert "oldest" in summary.value and "older" in summary.value
    assert len(store) == 2


def test_compact_noop_when_under_limit():
    store = MemoryStore()
    store.put("a", Labeled(Label.user(), 1))
    store.compact(max_entries=5)
    assert len(store) == 1 and "a" in store


def test_memory_rejects_bad_input():
    store = MemoryStore()
    with pytest.raises(TypeError):
        store.put("", Labeled(Label.user(), 1))
    with pytest.raises(TypeError):
        store.put("k", "not-labeled")  # type: ignore[arg-type]
