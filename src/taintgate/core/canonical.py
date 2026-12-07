"""Deterministic canonical serialization for hashing and audit.

``canonical_json`` must produce byte-identical output for semantically identical
inputs regardless of dict insertion order or set iteration order. This is the
basis for the ``arg_hash`` used by the enforcement gateway (C3): the arguments
authorized must hash identically to the arguments executed.

A ``Labeled`` value serializes with its label *inside* the canonical form, so
label and value are covered by the same hash (C9).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

__all__ = ["canonical_json", "canonical_hash", "canonicalize"]


def _sort_key(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def canonicalize(obj: object) -> object:
    """Recursively convert ``obj`` into a JSON-canonical, order-stable structure."""
    from taintgate.provenance.label import Label
    from taintgate.provenance.labeled import Labeled

    if isinstance(obj, Labeled):
        return {
            "__labeled__": {
                "label": obj.label.to_dict(),
                "value": canonicalize(obj.value),
            }
        }
    if isinstance(obj, Label):
        return {"__label__": obj.to_dict()}
    if isinstance(obj, Mapping):
        return {str(k): canonicalize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [canonicalize(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        items = [canonicalize(v) for v in obj]
        return {"__set__": sorted(items, key=_sort_key)}
    if isinstance(obj, bytes):
        return {"__bytes__": obj.hex()}
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, (int, float, str)):
        return obj
    raise TypeError(f"cannot canonicalize object of type {type(obj).__name__}")


def canonical_json(obj: object) -> str:
    """Return a deterministic JSON string for ``obj``."""
    return json.dumps(
        canonicalize(obj), sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )


def canonical_hash(obj: object) -> str:
    """Return the SHA-256 hex digest of the canonical JSON form of ``obj``."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()
