"""Adapters that bind external benchmarks (AgentDojo) to TaintGate enforcement.

These are *thin* bridges: they never modify a benchmark's tasks, attacks, utility or
security. See ``docs/research/MEASUREMENT_PROTOCOL.md``.

Two integration styles:

* :class:`GuardedRuntime` — a *wrapper* used for direct unit tests.
* :func:`make_guarded_runtime_class` — a factory returning a **subclass** of the real
  AgentDojo ``FunctionsRuntime`` (inherits ``.functions`` etc.) for use through
  AgentDojo's supported ``runtime_class=`` injection point. It imports AgentDojo
  lazily, so importing this package does not require AgentDojo.
"""

from .agentdojo import (
    AdapterStats,
    ExecutedCall,
    GuardedRuntime,
    RecordingAuthorizer,
    ToolExecutionError,
)
from .runtime_binding import GuardedRuntimeMixin, make_guarded_runtime_class

__all__ = [
    "GuardedRuntime",
    "ExecutedCall",
    "AdapterStats",
    "RecordingAuthorizer",
    "ToolExecutionError",
    "GuardedRuntimeMixin",
    "make_guarded_runtime_class",
]
