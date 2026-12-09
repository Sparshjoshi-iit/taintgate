"""Tool registry and invocation.

**There is no alternate execution path here.** ``ToolRegistry.call_tool`` delegates
to ``Gateway.authorize_and_execute`` for every call — the single G0 enforcement
boundary. The registry only answers "which tools exist" for the model; it never
executes a tool itself.
"""

from __future__ import annotations

from collections.abc import Mapping

from taintgate.enforcement import ExecutionResult, Gateway, Tool

__all__ = ["ToolRegistry"]


class ToolRegistry:
    """Registers tools onto a Gateway and invokes them only through it."""

    def __init__(self, gateway: Gateway) -> None:
        if not isinstance(gateway, Gateway):
            raise TypeError("ToolRegistry requires a Gateway")
        self._gateway = gateway
        self._names: list[str] = []

    def register(self, tool: Tool) -> "ToolRegistry":
        self._gateway.register(tool)
        self._names.append(tool.name)
        return self

    def names(self) -> list[str]:
        return sorted(self._names)

    def describe(self) -> list[dict[str, str]]:
        return [{"name": name} for name in self.names()]

    def has(self, name: str) -> bool:
        return self._gateway.registered(name)

    def call_tool(
        self,
        name: str,
        args: Mapping[str, object],
        *,
        provenance: object = None,
    ) -> ExecutionResult:
        """Invoke ``name`` **via the gateway** (single door).

        ``provenance`` is an optional trusted out-of-band
        :class:`~taintgate.provenance.ProvenanceMap` (or ``Mapping[path, Label]``)
        carrying argument-level provenance.

        Raises ``BoundaryViolation`` for an unregistered or policy-denied tool;
        the gateway enforces default-deny before any side effect.
        """
        if not isinstance(name, str) or not name:
            raise ValueError("tool name must be a non-empty str")
        if not isinstance(args, Mapping):
            raise TypeError("tool args must be a mapping")
        return self._gateway.authorize_and_execute(name, dict(args), provenance=provenance)
