"""Immutable, canonical tool-invocation request (C3).

A ``ToolRequest`` snapshots its arguments into a deterministic canonical JSON
string at construction. Because execution always re-derives arguments from that
frozen snapshot — never from the caller's (mutable) object — later mutation of
the caller's dict cannot change what executes. Tampering with the request's own
fields is detected by :meth:`ToolRequest.fingerprint` (raises
``RequestIntegrityError``).

Provenance (C2) travels out-of-band: a :class:`~taintgate.provenance.ProvenanceMap`
is captured at build time from genuine ``Label``/``Labeled`` objects in the
arguments (and/or an explicit trusted map supplied by an in-process producer).
The policy evaluator reads that channel, never the serialized arguments, so a
forged ``{"__label__": {...}}`` dict cannot create or upgrade trust.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field

from taintgate.core.canonical import canonical_hash, canonical_json
from taintgate.provenance import ProvenanceMap, extract_arg_provenance

from .errors import RequestIntegrityError

__all__ = ["ToolRequest", "hash_args"]


def hash_args(args: Mapping[str, object]) -> str:
    """Canonical SHA-256 of an argument mapping.

    This is the single hashing rule used both at request-build time and at the
    pre-execution re-check, so "authorized args" and "executed args" are hashed
    identically (C3).
    """
    return hashlib.sha256(canonical_json(dict(args)).encode("utf-8")).hexdigest()


def _provenance_hash(provenance: ProvenanceMap) -> str:
    """Deterministic hash of the trusted provenance channel (for the audit trail)."""
    return canonical_hash(provenance.to_dict())


_EMPTY_PROVENANCE = ProvenanceMap.empty()
_EMPTY_PROVENANCE_HASH = _provenance_hash(_EMPTY_PROVENANCE)


def _coerce_provenance(provenance: object) -> ProvenanceMap:
    if provenance is None:
        return ProvenanceMap.empty()
    if isinstance(provenance, ProvenanceMap):
        return provenance
    if isinstance(provenance, Mapping):
        return ProvenanceMap.from_attached(provenance)
    raise TypeError("provenance must be a ProvenanceMap or a mapping of path -> Label")


@dataclass(frozen=True, slots=True)
class ToolRequest:
    """A frozen, canonicalized request to invoke ``tool`` with ``args``."""

    tool: str
    args_canonical: str
    args_hash: str
    request_hash: str
    # Trusted provenance channel: labels captured ONLY from genuine Label/Labeled
    # objects (or an explicit trusted map) at build time. Never reconstructed from
    # serialized args, so it cannot be forged by an attacker who supplies a dict
    # shaped like a serialized label.
    provenance: ProvenanceMap = field(default_factory=ProvenanceMap.empty)
    provenance_hash: str = field(default=_EMPTY_PROVENANCE_HASH)

    def __post_init__(self) -> None:
        if not isinstance(self.tool, str) or not self.tool:
            raise TypeError("tool must be a non-empty str")
        for field_name in ("args_canonical", "args_hash", "request_hash", "provenance_hash"):
            if not isinstance(getattr(self, field_name), str):
                raise TypeError(f"{field_name} must be str")
        if not isinstance(self.provenance, ProvenanceMap):
            raise TypeError("provenance must be a ProvenanceMap")

    # -- construction -------------------------------------------------------
    @classmethod
    def build(
        cls,
        tool: str,
        args: Mapping[str, object],
        *,
        provenance: object = None,
    ) -> "ToolRequest":
        """Snapshot ``args`` into a frozen request bound to ``tool``.

        ``provenance`` is an optional trusted out-of-band map (``ProvenanceMap`` or
        ``Mapping[path, Label]``). Genuine ``Label``/``Labeled`` objects embedded in
        ``args`` also contribute their labels; coinciding paths are conservatively
        joined.
        """
        if not isinstance(tool, str) or not tool:
            raise TypeError("tool must be a non-empty str")
        if not isinstance(args, Mapping):
            raise TypeError("args must be a mapping")

        args_canonical = canonical_json(dict(args))
        args_hash = hash_args(args)
        parsed = json.loads(args_canonical)
        request_hash = canonical_hash({"tool": tool, "args": parsed})

        embedded = extract_arg_provenance(args)
        explicit = _coerce_provenance(provenance)
        provenance_map = embedded.merge(explicit)
        provenance_hash = _provenance_hash(provenance_map)

        return cls(
            tool=tool,
            args_canonical=args_canonical,
            args_hash=args_hash,
            request_hash=request_hash,
            provenance=provenance_map,
            provenance_hash=provenance_hash,
        )

    def provenance_label(self, path: object):
        """Return the genuine ``Label`` for ``path`` if one was supplied.

        ``path`` may be a top-level key string (``"recipient"``) or a tuple/list of
        segments (``("transfer", "recipient")``, ``("recipients", 0)``). Returns
        ``None`` when no genuine label is attached at/around the path, so
        provenance-aware rules fail closed instead of trusting forged JSON.
        """
        if isinstance(path, (str, int)):
            p = (path,)
        else:
            p = tuple(path)  # type: ignore[arg-type]
        return self.provenance.label_at(p)

    # -- access -------------------------------------------------------------
    def args(self) -> dict:
        """A fresh parse of the frozen arguments (mutating it affects nothing)."""
        return json.loads(self.args_canonical)

    def fingerprint(self) -> str:
        """Recompute the request's true hash from its current content.

        Raises :class:`RequestIntegrityError` if the stored ``args_hash`` does not
        match the stored ``args_canonical``, or if the stored ``provenance_hash``
        does not match the stored provenance (content was mutated after build).
        The returned value is bound to both ``tool`` and ``args``.
        """
        actual_args_hash = hashlib.sha256(self.args_canonical.encode("utf-8")).hexdigest()
        if actual_args_hash != self.args_hash:
            raise RequestIntegrityError("args_hash does not match args_canonical")
        if _provenance_hash(self.provenance) != self.provenance_hash:
            raise RequestIntegrityError("provenance_hash does not match provenance")
        parsed = json.loads(self.args_canonical)
        return canonical_hash({"tool": self.tool, "args": parsed})

    def is_consistent(self) -> bool:
        """True iff the stored ``request_hash`` matches the recomputed fingerprint."""
        try:
            return self.fingerprint() == self.request_hash
        except RequestIntegrityError:
            return False
