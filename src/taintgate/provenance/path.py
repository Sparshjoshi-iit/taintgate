"""Argument-level provenance map — the trusted, out-of-band label channel.

A :class:`ProvenanceMap` records, for every *explicitly labelled* value in an
argument tree, the path to that value and its :class:`Label`. It is the channel
the policy evaluator reads for ``trust_at_most``; it is populated ONLY from
genuine ``Label`` / ``Labeled`` objects (or an explicit map supplied by a trusted
in-process producer) — never reconstructed from serialized argument data. This is
what makes serialized user data unable to create or upgrade trust (VULN-1).

Path semantics
    A path is a tuple of segments: ``str`` for mapping keys and ``int`` for
    sequence indices. ``label_at(path)`` returns the conservative join of every
    label attached *at* the path, *above* it (ancestors) or *below* it
    (descendants), so a value is never more trusted than the most-restrictive
    label on or around it. A path with no attached label yields ``None``; callers
    must fail closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .label import Label, join
from .labeled import Labeled

__all__ = ["ProvenanceMap", "extract_arg_provenance", "is_prefix"]


def is_prefix(prefix: tuple, path: tuple) -> bool:
    """True when ``prefix`` is a (possibly equal) leading segment of ``path``."""
    return len(prefix) <= len(path) and path[: len(prefix)] == prefix


def _path_sort_key(path: tuple) -> tuple:
    return tuple(("s", seg) if isinstance(seg, str) else ("i", seg) for seg in path)


def _valid_segment(seg: object) -> bool:
    return (isinstance(seg, str) and seg != "") or (
        isinstance(seg, int) and not isinstance(seg, bool)
    )


def _attach(attached: dict, path: tuple, label: Label) -> None:
    if path in attached:
        attached[path] = attached[path].join(label)
    else:
        attached[path] = label


def _walk(value: object, path: tuple, attached: dict) -> None:
    if isinstance(value, Labeled):
        _attach(attached, path, value.label)
        _walk(value.value, path, attached)
        return
    if isinstance(value, Label):
        _attach(attached, path, value)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            _walk(item, path + (str(key),), attached)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _walk(item, path + (index,), attached)
        return
    if isinstance(value, (set, frozenset)):
        # Set elements have no stable address; conservatively attach the join of
        # any labelled elements at the set's own path.
        acc: Label | None = None
        for item in value:
            if isinstance(item, Labeled):
                acc = item.label if acc is None else acc.join(item.label)
            elif isinstance(item, Label):
                acc = item if acc is None else acc.join(item)
        if acc is not None:
            _attach(attached, path, acc)
        return
    # primitives and unknown objects carry no attached label of their own


def extract_arg_provenance(args: Mapping[str, object]) -> "ProvenanceMap":
    """Walk ``args`` and collect the trusted provenance of every labelled value."""
    if not isinstance(args, Mapping):
        raise TypeError("args must be a mapping")
    attached: dict[tuple, Label] = {}
    for key, value in args.items():
        _walk(value, (str(key),), attached)
    return ProvenanceMap.from_attached(attached)


@dataclass(frozen=True, slots=True)
class ProvenanceMap:
    """An immutable map from argument paths to genuine security labels."""

    _attached: tuple[tuple[tuple, Label], ...]

    # -- construction -------------------------------------------------------
    @classmethod
    def empty(cls) -> "ProvenanceMap":
        return cls(())

    @classmethod
    def from_attached(cls, attached: Mapping) -> "ProvenanceMap":
        if not isinstance(attached, Mapping):
            raise TypeError("attached must be a mapping of path -> Label")
        normalized: dict[tuple, Label] = {}
        for raw_path, label in attached.items():
            path = tuple(raw_path)
            if not all(_valid_segment(seg) for seg in path):
                raise TypeError(f"path segments must be non-empty str or int: {path!r}")
            if not isinstance(label, Label):
                raise TypeError("provenance values must be Label instances")
            _attach(normalized, path, label)
        items = tuple(sorted(normalized.items(), key=lambda kv: _path_sort_key(kv[0])))
        return cls(items)

    # -- queries ------------------------------------------------------------
    def is_empty(self) -> bool:
        return not self._attached

    def attached(self) -> dict[tuple, Label]:
        return dict(self._attached)

    def label_at(self, path: object) -> Label | None:
        """Conservative label for ``path`` (ancestor/self/descendant join)."""
        p = tuple(path)  # type: ignore[arg-type]
        if not all(_valid_segment(seg) for seg in p):
            raise TypeError(f"path segments must be non-empty str or int: {p!r}")
        result: Label | None = None
        for q, label in self._attached:
            if is_prefix(q, p) or is_prefix(p, q):
                result = label if result is None else result.join(label)
        return result

    def merge(self, other: "ProvenanceMap") -> "ProvenanceMap":
        """Combine two maps; coinciding paths are joined (never raised in trust)."""
        if not isinstance(other, ProvenanceMap):
            raise TypeError("can only merge ProvenanceMap with ProvenanceMap")
        merged = dict(self._attached)
        for q, label in other._attached:
            _attach(merged, q, label)
        return ProvenanceMap.from_attached(merged)

    # -- serialization ------------------------------------------------------
    def to_dict(self) -> dict[str, object]:
        return {
            "labels": [
                [list(path), label.to_dict()]
                for path, label in sorted(
                    self._attached, key=lambda kv: _path_sort_key(kv[0])
                )
            ]
        }

    @classmethod
    def from_dict(cls, data: object) -> "ProvenanceMap":
        """Strict decode; any malformed entry raises ``ValueError`` (fail closed)."""
        if not isinstance(data, Mapping) or not isinstance(data.get("labels"), (list, tuple)):
            raise ValueError("provenance map must be a mapping with a 'labels' list")
        attached: dict[tuple, Label] = {}
        for entry in data["labels"]:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                raise ValueError("provenance entry must be [path, label]")
            raw_path, label_data = entry
            path = tuple(raw_path)  # type: ignore[arg-type]
            if not all(_valid_segment(seg) for seg in path):
                raise ValueError(f"bad provenance path: {raw_path!r}")
            label = Label.from_dict(label_data)
            _attach(attached, path, label)
        return cls.from_attached(attached)
