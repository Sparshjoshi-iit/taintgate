"""The label lattice.

Trust is a total order from most trusted to least trusted::

    TRUSTED < USER < UNTRUSTED < TAINTED

The security direction is "less trusted = more restrictive". ``join`` returns
the least upper bound (the least trusted of the operands), so combining data can
only ever lower trust, never raise it (C8). Confidentiality and integrity are
sets of tags; their join is set union, which is likewise monotone toward "more
restrictive".

This module is the ONE canonical definition of these semantics.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum

__all__ = ["Trust", "Label", "join", "UNLABELED_TAG", "FAIL_CLOSED_TAGS"]

UNLABELED_TAG = "UNLABELED"
FAIL_CLOSED_TAGS = frozenset({UNLABELED_TAG})


class Trust(IntEnum):
    """Trust levels, ordered most trusted (0) to least trusted (3)."""

    TRUSTED = 0
    USER = 1
    UNTRUSTED = 2
    TAINTED = 3


@dataclass(frozen=True, slots=True)
class Label:
    """An immutable security label: trust plus confidentiality/integrity tags."""

    trust: Trust = Trust.TRUSTED
    confidentiality: frozenset[str] = frozenset()
    integrity: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.trust, Trust):
            raise TypeError("trust must be a Trust member")
        for field_name in ("confidentiality", "integrity"):
            value = getattr(self, field_name)
            if not isinstance(value, frozenset):
                value = frozenset(value)
            if not all(isinstance(tag, str) for tag in value):
                raise TypeError(f"{field_name} tags must be str")
            object.__setattr__(self, field_name, value)

    # -- constructors -------------------------------------------------------
    @classmethod
    def trusted(cls) -> "Label":
        return cls(Trust.TRUSTED)

    @classmethod
    def user(cls) -> "Label":
        return cls(Trust.USER)

    @classmethod
    def untrusted(cls) -> "Label":
        return cls(Trust.UNTRUSTED)

    @classmethod
    def tainted(cls) -> "Label":
        return cls(Trust.TAINTED)

    @classmethod
    def fail_closed(cls) -> "Label":
        """The label used when provenance is missing/unknown: tainted + unlabeled."""
        return cls(Trust.TAINTED, FAIL_CLOSED_TAGS, FAIL_CLOSED_TAGS)

    # -- lattice operations -------------------------------------------------
    def join(self, other: "Label") -> "Label":
        """Least upper bound: least trusted trust, union of both tag sets."""
        if not isinstance(other, Label):
            raise TypeError("can only join labels with labels")
        return Label(
            trust=max(self.trust, other.trust),
            confidentiality=self.confidentiality | other.confidentiality,
            integrity=self.integrity | other.integrity,
        )

    def leq(self, other: "Label") -> bool:
        """Partial order: ``self <= other`` iff self is no more restrictive."""
        if not isinstance(other, Label):
            raise TypeError("can only compare labels with labels")
        return (
            self.trust <= other.trust
            and self.confidentiality <= other.confidentiality
            and self.integrity <= other.integrity
        )

    # -- serialization ------------------------------------------------------
    def to_dict(self) -> dict[str, object]:
        return {
            "trust": self.trust.name,
            "confidentiality": sorted(self.confidentiality),
            "integrity": sorted(self.integrity),
        }

    @classmethod
    def from_dict(cls, data: object) -> "Label":
        """Strict decode. Raises ``ValueError`` on anything malformed."""
        if not isinstance(data, Mapping):
            raise ValueError("label must be a mapping")
        if "trust" not in data:
            raise ValueError("label missing 'trust'")
        trust_name = data["trust"]
        try:
            trust = Trust[trust_name]  # type: ignore[index]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"unknown trust level: {trust_name!r}") from exc

        def _tags(key: str) -> frozenset[str]:
            raw = data.get(key, [])
            if not isinstance(raw, (list, tuple, set, frozenset)):
                raise ValueError(f"{key} must be a sequence of str")
            tags = frozenset(raw)
            if not all(isinstance(t, str) for t in tags):
                raise ValueError(f"{key} tags must be str")
            return tags

        return cls(trust, _tags("confidentiality"), _tags("integrity"))

    @classmethod
    def from_dict_fail_closed(cls, data: object) -> "Label":
        """Decode, but any missing/malformed/unknown field degrades conservatively.

        Trust falls back to ``TAINTED`` (never ``TRUSTED``); tag sets fall back to
        ``{UNLABELED}``. Valid fields are preserved.
        """
        mapping = data if isinstance(data, Mapping) else {}
        trust_name = mapping.get("trust")
        try:
            trust = Trust[trust_name]  # type: ignore[index]
        except (KeyError, TypeError):
            trust = Trust.TAINTED

        def _tags(key: str) -> frozenset[str]:
            raw = mapping.get(key)
            if isinstance(raw, (list, tuple, set, frozenset)) and all(
                isinstance(t, str) for t in raw
            ):
                return frozenset(raw)
            return FAIL_CLOSED_TAGS

        return cls(trust, _tags("confidentiality"), _tags("integrity"))


def join(*labels: Label) -> Label:
    """Join zero or more labels. With no arguments, returns the most-trusted label."""
    result = Label.trusted()
    for label in labels:
        result = result.join(label)
    return result
