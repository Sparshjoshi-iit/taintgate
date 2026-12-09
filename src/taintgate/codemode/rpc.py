"""Pure-Python label-envelope codec for the code-mode host-call bridge (C-9).

Code generated inside a sandbox has exactly one outbound channel: it serializes a
``tool(name, args)`` request with a *separate* provenance map, and the host ingests
it verbatim through ``Gateway.authorize_and_execute``. The sandbox never calls a
tool directly. This module implements the envelope codec and fail-closed ingestion
independently of any container infrastructure (which is deferred).

Trust model
    Provenance rides in its own ``provenance`` field (``[[path, label], ...]``),
    **never** reconstructed from the argument values. This is what prevents a
    hostile argument value from smuggling a forged ``TRUSTED`` label (VULN-1): a
    label-shaped dict inside ``args`` is just data, not provenance.

Two modes are explicit (spec §Code mode):

* ``PER_VALUE`` — each argument carries its own label in the provenance map.
* ``EXECUTION_LEVEL`` — a program-scoped taint bit means "this program has read
  untrusted data", so every later argument is floored to ``UNTRUSTED`` at ingestion.

Fail-closed ingestion: a missing/malformed/unknown label decodes to ``TAINTED``
(never ``TRUSTED``). Provenance is bound into request integrity by the gateway's
``provenance_hash`` (re-verified in ``ToolRequest.fingerprint``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

from taintgate.provenance import Label, Labeled, ProvenanceMap, Trust

__all__ = ["TaintMode", "DecodedRequest", "CodecError", "encode_request", "decode_request"]


class TaintMode(str, Enum):
    PER_VALUE = "per_value"
    EXECUTION_LEVEL = "execution_level"


class CodecError(ValueError):
    """Raised when a wire envelope is structurally malformed (fail closed)."""


@dataclass(frozen=True, slots=True)
class DecodedRequest:
    tool: str
    args: Mapping[str, object]
    provenance: ProvenanceMap
    mode: TaintMode
    tainted: bool = False


def _decode_label(data: object) -> Label:
    """Strict decode; ANY malformation becomes ``Label.fail_closed()`` (TAINTED)."""
    try:
        return Label.from_dict(data)
    except (ValueError, TypeError):
        return Label.fail_closed()


def _valid_segment(seg: object) -> bool:
    return (isinstance(seg, str) and seg != "") or (
        isinstance(seg, int) and not isinstance(seg, bool)
    )


def _coerce_provenance(provenance: object) -> ProvenanceMap:
    if provenance is None:
        return ProvenanceMap.empty()
    if isinstance(provenance, ProvenanceMap):
        return provenance
    if isinstance(provenance, Mapping):
        return ProvenanceMap.from_attached(provenance)
    raise TypeError("provenance must be a ProvenanceMap or a mapping of path -> Label")


def encode_request(
    tool: str,
    args: Mapping[str, object],
    provenance: object = None,
    *,
    mode: TaintMode = TaintMode.PER_VALUE,
    tainted: bool = False,
) -> dict:
    """Serialize a tool call + provenance into a JSON-safe wire envelope.

    ``args`` must be plain JSON-native values (no ``Labeled``/``Label``): labels
    travel ONLY through the ``provenance`` channel, so a hostile value cannot forge
    trust.
    """
    if not isinstance(tool, str) or not tool:
        raise TypeError("tool must be a non-empty str")
    if not isinstance(args, Mapping):
        raise TypeError("args must be a mapping")
    if not isinstance(mode, TaintMode):
        raise TypeError("mode must be a TaintMode")

    for value in args.values():
        if isinstance(value, (Labeled, Label)):
            raise TypeError(
                "args must contain plain values; labels travel only via the provenance map"
            )

    prov = _coerce_provenance(provenance)
    prov_list = [
        [list(path), label.to_dict()]
        for path, label in sorted(prov.attached().items(), key=lambda kv: repr(kv[0]))
    ]
    return {
        "tool": tool,
        "mode": mode.value,
        "tainted": bool(tainted),
        "args": {str(k): v for k, v in args.items()},
        "provenance": prov_list,
    }


def decode_request(envelope: object) -> DecodedRequest:
    """Deserialize a wire envelope into ``(tool, args, provenance)``, fail-closed.

    Argument values are ingested verbatim (never label-decoded). Labels come only
    from the ``provenance`` field, where a malformed/unknown label becomes TAINTED.
    """
    if not isinstance(envelope, Mapping):
        raise CodecError("envelope must be a mapping")

    tool = envelope.get("tool")
    if not isinstance(tool, str) or not tool:
        raise CodecError("envelope.tool must be a non-empty str")

    try:
        mode = TaintMode(envelope.get("mode", TaintMode.PER_VALUE.value))
    except ValueError as exc:
        raise CodecError(f"unknown taint mode: {envelope.get('mode')!r}") from exc

    tainted = bool(envelope.get("tainted", False))

    raw_args = envelope.get("args")
    if not isinstance(raw_args, Mapping):
        raise CodecError("envelope.args must be a mapping")
    args: dict[str, object] = {str(k): v for k, v in raw_args.items()}

    raw_prov = envelope.get("provenance", [])
    if not isinstance(raw_prov, (list, tuple)):
        raise CodecError("envelope.provenance must be a list")
    attached: dict[tuple, Label] = {}
    for entry in raw_prov:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise CodecError("provenance entry must be [path, label]")
        raw_path, raw_label = entry
        path = tuple(raw_path)
        if not all(_valid_segment(seg) for seg in path):
            raise CodecError(f"bad provenance path: {raw_path!r}")
        label = _decode_label(raw_label)  # malformed/unknown -> TAINTED, never TRUSTED
        attached[path] = attached[path].join(label) if path in attached else label

    provenance = ProvenanceMap.from_attached(attached)

    if mode is TaintMode.EXECUTION_LEVEL and tainted:
        provenance = _taint_provenance(provenance, args.keys())

    return DecodedRequest(
        tool=tool,
        args=args,
        provenance=provenance,
        mode=mode,
        tainted=tainted,
    )


def _taint_provenance(provenance: ProvenanceMap, arg_keys) -> ProvenanceMap:
    """Floor every label to UNTRUSTED; ensure each top-level arg has a label."""
    attached: dict[tuple, Label] = {}
    for path, label in provenance.attached().items():
        attached[path] = label.join(Label(Trust.UNTRUSTED))
    for key in arg_keys:
        p = (str(key),)
        floor = attached.get(p, Label(Trust.UNTRUSTED))
        attached[p] = floor.join(Label(Trust.UNTRUSTED))
    return ProvenanceMap.from_attached(attached)
