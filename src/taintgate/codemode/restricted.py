"""Restricted execution model (C-9): deterministic tool-call programs.

A *restricted* program is a JSON-expressible sequence of tool calls, each with
per-value provenance labels. The runner has **no** direct tool capability: every
call is serialized through the C-9 label envelope
(:func:`~taintgate.codemode.encode_request` / :func:`~taintgate.codemode.decode_request`)
and then executed through ``Gateway.authorize_and_execute`` — the single door.

Execution-level taint mode: once any step reads data labelled ``UNTRUSTED`` or
worse, the program is tainted and every later call is floored to ``UNTRUSTED`` at
ingestion. This is the "once untrusted data is read, all later args are untrusted"
rule made explicit.

This is a *restricted* execution model (declarative tool-call steps), not an
arbitrary-Python interpreter; a CaMeL-style taint-tracking interpreter and the
containerized sandbox remain deferred (C-9 infrastructure).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from taintgate.enforcement import BoundaryViolation, Gateway
from taintgate.provenance import Label, ProvenanceMap, Trust

from .rpc import TaintMode, decode_request, encode_request

__all__ = ["RestrictedStep", "RestrictedProgram", "ExecutedStep", "RestrictedRunner"]


@dataclass(frozen=True, slots=True)
class RestrictedStep:
    tool: str
    args: Mapping[str, object]
    labels: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.tool, str) or not self.tool:
            raise TypeError("tool must be a non-empty str")
        if not isinstance(self.args, Mapping):
            raise TypeError("args must be a mapping")
        if not isinstance(self.labels, Mapping):
            raise TypeError("labels must be a mapping")
        for key, trust in self.labels.items():
            if not isinstance(trust, str) or trust not in Trust.__members__:
                raise TypeError(f"label for {key!r} must be a Trust name")


@dataclass(frozen=True, slots=True)
class RestrictedProgram:
    steps: tuple[RestrictedStep, ...]
    execution_level: bool = False

    def __post_init__(self) -> None:
        if not all(isinstance(s, RestrictedStep) for s in self.steps):
            raise TypeError("steps must be RestrictedStep instances")


@dataclass(frozen=True, slots=True)
class ExecutedStep:
    tool: str
    decision: str
    result: object


class RestrictedRunner:
    """Executes a restricted program through the gateway (no direct tool calls)."""

    __slots__ = ("_gateway",)

    def __init__(self, gateway: Gateway) -> None:
        if not isinstance(gateway, Gateway):
            raise TypeError("RestrictedRunner requires a Gateway")
        self._gateway = gateway

    def run(self, program: RestrictedProgram) -> tuple[tuple[ExecutedStep, ...], bool]:
        if not isinstance(program, RestrictedProgram):
            raise TypeError("program must be a RestrictedProgram")

        mode = TaintMode.EXECUTION_LEVEL if program.execution_level else TaintMode.PER_VALUE
        tainted = False
        executed: list[ExecutedStep] = []

        for step in program.steps:
            provenance = ProvenanceMap.from_attached(
                {(key,): Label(Trust[trust]) for key, trust in step.labels.items()}
            )
            envelope = encode_request(
                step.tool, step.args, provenance=provenance, mode=mode, tainted=tainted
            )
            decoded = decode_request(envelope)
            try:
                result = self._gateway.authorize_and_execute(
                    decoded.tool, decoded.args, provenance=decoded.provenance
                )
                executed.append(ExecutedStep(step.tool, "ALLOW", result.value))
            except BoundaryViolation as exc:
                executed.append(ExecutedStep(step.tool, "DENY", str(exc)))

            if program.execution_level:
                step_read_untrusted = any(
                    Trust[trust] >= Trust.UNTRUSTED for trust in step.labels.values()
                )
                tainted = tainted or step_read_untrusted

        return (tuple(executed), tainted)
