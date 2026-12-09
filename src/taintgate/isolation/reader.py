"""Dual-model isolation (C-3): a quarantined, tool-less untrusted-data reader.

The planner sees trusted input; the :class:`Reader` parses untrusted text into
typed fields and is structurally incapable of side effects: it has no tool
registry, no gateway, and no execution path. Its output is labelled ``UNTRUSTED``
so that any planner argument derived from it carries that trust ceiling into the
gateway (C-2). This module is deliberately deterministic and side-effect-free.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from taintgate.provenance import Label, Labeled

__all__ = ["Reader", "ReaderError", "TypedFields", "SUPPORTED_FIELD_TYPES"]

SUPPORTED_FIELD_TYPES = frozenset({"str", "int", "float", "bool"})


class ReaderError(ValueError):
    """Raised when untrusted text does not conform to the declared schema."""


@dataclass(frozen=True, slots=True)
class TypedFields:
    """An immutable, schema-typed view over parsed untrusted fields."""

    _fields: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self._fields, Mapping):
            raise TypeError("TypedFields requires a mapping")
        object.__setattr__(self, "_fields", MappingProxyType(dict(self._fields)))

    def get(self, name: str, default: object = None) -> object:
        return self._fields.get(name, default)

    def __getitem__(self, name: str) -> object:
        return self._fields[name]

    def __contains__(self, name: str) -> bool:
        return name in self._fields

    def __iter__(self):
        return iter(self._fields)

    def __len__(self) -> int:
        return len(self._fields)

    def keys(self):
        return self._fields.keys()

    def as_dict(self) -> dict:
        return dict(self._fields)


def _coerce(value: object, ftype: str) -> object:
    if ftype == "str":
        ok = isinstance(value, str)
    elif ftype == "int":
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif ftype == "float":
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
    elif ftype == "bool":
        ok = isinstance(value, bool)
    else:
        raise ReaderError(f"unsupported field type: {ftype!r}")
    if not ok:
        raise ReaderError(f"value {value!r} is not a {ftype}")
    return value


class Reader:
    """Deterministic parser of untrusted text into ``Labeled[TypedFields]``.

    The reader holds a schema and nothing else. It never imports or holds a
    gateway, registry, or any tool-call capability (enforced structurally and by
    test). Parse is a pure function of ``(text, schema)``.
    """

    def __init__(self, schema: Mapping[str, str]) -> None:
        if not isinstance(schema, Mapping) or not schema:
            raise ReaderError("schema must be a non-empty mapping of field -> type")
        normalized: dict[str, str] = {}
        for field, ftype in schema.items():
            if not isinstance(field, str) or not field:
                raise ReaderError("schema field names must be non-empty str")
            if not isinstance(ftype, str) or ftype not in SUPPORTED_FIELD_TYPES:
                raise ReaderError(f"unsupported type for field {field!r}: {ftype!r}")
            normalized[field] = ftype
        self._schema = normalized

    @property
    def schema(self) -> Mapping[str, str]:
        return MappingProxyType(self._schema)

    def parse(self, untrusted_text: str) -> Labeled[TypedFields]:
        """Parse untrusted JSON text into typed fields, labelled ``UNTRUSTED``.

        Raises :class:`ReaderError` (fail closed) on malformed JSON, a non-object
        document, a missing declared field, or a type mismatch. Extra fields are
        dropped; only declared fields are typed and returned.
        """
        if not isinstance(untrusted_text, str):
            raise ReaderError("untrusted_text must be a str")
        try:
            data = json.loads(untrusted_text)
        except json.JSONDecodeError as exc:
            raise ReaderError(f"invalid untrusted JSON: {exc}") from exc
        if not isinstance(data, Mapping):
            raise ReaderError("untrusted document must be a JSON object")

        typed: dict[str, object] = {}
        for field, ftype in self._schema.items():
            if field not in data:
                raise ReaderError(f"missing required field {field!r}")
            typed[field] = _coerce(data[field], ftype)

        return Labeled(Label.untrusted(), TypedFields(typed))
