"""Immutable, canonical tool-invocation request (C3).

A ``ToolRequest`` snapshots its arguments into a deterministic canonical JSON
string at construction. Because execution always re-derives arguments from that
frozen snapshot — never from the caller's (mutable) object — later mutation of
the caller's dict cannot change what executes. Tampering with the request's own
fields is detected by :meth:`ToolRequest.fingerprint` (raises
``RequestIntegrityError``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass

from taintgate.core.canonical import canonical_hash, canonical_json

from .errors import RequestIntegrityError

__all__ = ["ToolRequest", "hash_args"]


def hash_args(args: Mapping[str, object]) -> str:
    """Canonical SHA-256 of an argument mapping.

    This is the single hashing rule used both at request-build time and at the
    pre-execution re-check, so "authorized args" and "executed args" are hashed
    identically (C3).
    """
    return hashlib.sha256(canonical_json(dict(args)).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ToolRequest:
    """A frozen, canonicalized request to invoke ``tool`` with ``args``."""

    tool: str
    args_canonical: str
    args_hash: str
    request_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.tool, str) or not self.tool:
            raise TypeError("tool must be a non-empty str")
        for field in ("args_canonical", "args_hash", "request_hash"):
            if not isinstance(getattr(self, field), str):
                raise TypeError(f"{field} must be str")

    # -- construction -------------------------------------------------------
    @classmethod
    def build(cls, tool: str, args: Mapping[str, object]) -> "ToolRequest":
        """Snapshot ``args`` into a frozen request bound to ``tool``."""
        if not isinstance(tool, str) or not tool:
            raise TypeError("tool must be a non-empty str")
        if not isinstance(args, Mapping):
            raise TypeError("args must be a mapping")
        args_canonical = canonical_json(dict(args))
        args_hash = hash_args(args)
        parsed = json.loads(args_canonical)
        request_hash = canonical_hash({"tool": tool, "args": parsed})
        return cls(
            tool=tool,
            args_canonical=args_canonical,
            args_hash=args_hash,
            request_hash=request_hash,
        )

    # -- access -------------------------------------------------------------
    def args(self) -> dict:
        """A fresh parse of the frozen arguments (mutating it affects nothing)."""
        return json.loads(self.args_canonical)

    def fingerprint(self) -> str:
        """Recompute the request's true hash from its current content.

        Raises :class:`RequestIntegrityError` if the stored ``args_hash`` does not
        match the stored ``args_canonical`` (content was mutated after build).
        The returned value is bound to both ``tool`` and ``args``.
        """
        actual_args_hash = hashlib.sha256(self.args_canonical.encode("utf-8")).hexdigest()
        if actual_args_hash != self.args_hash:
            raise RequestIntegrityError("args_hash does not match args_canonical")
        parsed = json.loads(self.args_canonical)
        return canonical_hash({"tool": self.tool, "args": parsed})

    def is_consistent(self) -> bool:
        """True iff the stored ``request_hash`` matches the recomputed fingerprint."""
        try:
            return self.fingerprint() == self.request_hash
        except RequestIntegrityError:
            return False
