"""``Labeled`` values and conservative propagation helpers.

A ``Labeled`` pairs a value with the label describing its provenance. The label
travels with the value through transformations; a plain transformation (``map``)
does not change the label, and combining values joins their labels.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Callable, Generic, TypeVar

from .label import Label, Trust, join as join_labels

__all__ = ["Labeled", "label_of", "propagate_op"]

T = TypeVar("T")
U = TypeVar("U")


@dataclass(frozen=True, slots=True)
class Labeled(Generic[T]):
    """A value paired with its security label."""

    label: Label
    value: T

    def __post_init__(self) -> None:
        if not isinstance(self.label, Label):
            raise TypeError("label must be a Label")

    def map(self, fn: Callable[[T], U]) -> "Labeled[U]":
        """Transform the value while preserving the label exactly."""
        return Labeled(self.label, fn(self.value))

    def with_label(self, label: Label) -> "Labeled[T]":
        return Labeled(label, self.value)

    def join(self, other: "Labeled[object]", combine: Callable[[T, object], U]) -> "Labeled[U]":
        """Combine two values; the result carries the join of both labels."""
        if not isinstance(other, Labeled):
            raise TypeError("can only join Labeled with Labeled")
        return Labeled(join_labels(self.label, other.label), combine(self.value, other.value))

    # -- serialization ------------------------------------------------------
    def to_dict(self) -> dict[str, object]:
        return {"label": self.label.to_dict(), "value": self.value}

    @classmethod
    def from_dict(cls, data: object) -> "Labeled[object]":
        """Strict decode: raises on a missing label or value."""
        if not isinstance(data, Mapping) or "label" not in data or "value" not in data:
            raise ValueError("labeled value must have 'label' and 'value'")
        return cls(Label.from_dict(data["label"]), data["value"])

    @classmethod
    def from_dict_fail_closed(cls, data: object) -> "Labeled[object]":
        """Decode with a fail-closed label but a required value.

        A missing/malformed label becomes ``Label.fail_closed()``. The value must
        be present: there is no safe default *value*, so a missing value still
        raises (only the label is fail-closed, per C9).
        """
        if not isinstance(data, Mapping) or "value" not in data:
            raise ValueError("labeled value must have 'value'")
        raw_label = data.get("label")
        if isinstance(raw_label, Mapping):
            label = Label.from_dict_fail_closed(raw_label)
        else:
            label = Label.fail_closed()
        return cls(label, data["value"])

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Labeled[object]":
        return cls.from_dict(json.loads(text))


def label_of(value: object) -> Label:
    """Best-effort conservative label for a raw value.

    * ``Labeled`` -> its own label joined with the label of its inner value
      (a labelled container is no more trusted than its most-restrictive content).
    * containers -> join of the labels of their contents (keys and values).
    * primitives (str/bytes/int/float/bool/None) -> ``TRUSTED`` (in-program literal).
    * anything else -> ``UNTRUSTED`` (unknown provenance is not trusted).
    """
    if isinstance(value, Labeled):
        return value.label.join(label_of(value.value))
    if isinstance(value, (list, tuple, set, frozenset)):
        result = Label.trusted()
        for item in value:
            result = result.join(label_of(item))
        return result
    if isinstance(value, Mapping):
        result = Label.trusted()
        for key, item in value.items():
            result = result.join(label_of(key)).join(label_of(item))
        return result
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return Label.trusted()
    return Label(trust=Trust.UNTRUSTED)


def propagate_op(op: str, *labels: Label) -> Label:
    """Conservative propagation for an operation over labeled inputs.

    The output label is the join of the input labels: it is at least as
    untrusted/restrictive as every input, so an operation can never raise trust.
    ``op`` is recorded for future op-specific rules; the conservative default is
    always the join.
    """
    if not all(isinstance(label, Label) for label in labels):
        raise TypeError("propagate_op expects Label arguments")
    return join_labels(*labels)
