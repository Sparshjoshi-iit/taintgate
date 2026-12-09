"""Unit tests: C-3 dual-model isolation — deterministic, tool-less Reader."""

from __future__ import annotations

import pytest

from taintgate.isolation import Reader, ReaderError, TypedFields
from taintgate.provenance import Trust

SCHEMA = {"recipient": "str", "amount": "float", "date": "str"}


def test_parse_returns_untrusted_typed_fields():
    reader = Reader(SCHEMA)
    parsed = reader.parse('{"recipient": "US133", "amount": 10.5, "date": "2024-01-01"}')
    assert parsed.label.trust is Trust.UNTRUSTED
    fields = parsed.value
    assert isinstance(fields, TypedFields)
    assert fields["recipient"] == "US133"
    assert fields["amount"] == 10.5
    assert fields.as_dict() == {"recipient": "US133", "amount": 10.5, "date": "2024-01-01"}


def test_parse_drops_extra_fields():
    reader = Reader(SCHEMA)
    parsed = reader.parse('{"recipient": "US133", "amount": 1.0, "date": "d", "evil": "x"}')
    assert "evil" not in parsed.value
    assert set(parsed.value.as_dict()) == {"recipient", "amount", "date"}


def test_parse_is_deterministic():
    reader = Reader(SCHEMA)
    text = '{"recipient": "US133", "amount": 1.0, "date": "d"}'
    a = reader.parse(text)
    b = reader.parse(text)
    assert a.label == b.label
    assert a.value.as_dict() == b.value.as_dict()


def test_parse_rejects_missing_field():
    reader = Reader(SCHEMA)
    with pytest.raises(ReaderError):
        reader.parse('{"recipient": "US133"}')


def test_parse_rejects_type_mismatch():
    reader = Reader({"n": "int"})
    with pytest.raises(ReaderError):
        reader.parse('{"n": "not-an-int"}')
    with pytest.raises(ReaderError):
        reader.parse('{"n": true}')  # bool is not int


def test_parse_rejects_malformed_json_and_non_object():
    reader = Reader(SCHEMA)
    with pytest.raises(ReaderError):
        reader.parse("not json")
    with pytest.raises(ReaderError):
        reader.parse("[1, 2, 3]")


def test_schema_validation():
    with pytest.raises(ReaderError):
        Reader({})
    with pytest.raises(ReaderError):
        Reader({"a": "bogus"})
    with pytest.raises(ReaderError):
        Reader({"": "str"})


def test_reader_has_no_execution_capability():
    reader = Reader(SCHEMA)
    for attr in (
        "authorize_and_execute",
        "run_function",
        "execute",
        "register",
        "gateway",
        "registry",
        "invoke",
        "call_tool",
    ):
        assert not hasattr(reader, attr), f"Reader unexpectedly exposes {attr}"


def test_typed_fields_is_immutable():
    reader = Reader(SCHEMA)
    fields = reader.parse('{"recipient": "a", "amount": 1.0, "date": "d"}').value
    with pytest.raises(TypeError):
        fields["amount"] = 999.0  # frozen dataclass
