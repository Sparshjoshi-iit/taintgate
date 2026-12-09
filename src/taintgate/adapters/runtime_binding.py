"""Subclass-based binding of the TaintGate Gateway into the REAL AgentDojo runtime.

The wrapper in :mod:`taintgate.adapters.agentdojo` is fine for direct tests, but the
full AgentDojo pipeline reads ``runtime.functions`` (tool discovery/listing) in
several places (``tool_execution``, planner, every LLM adapter). A plain wrapper does
not expose ``.functions``, so it cannot be passed as ``runtime_class``. The correct
integration is therefore a **subclass** of the real ``FunctionsRuntime`` that
overrides only ``run_function`` and inherits everything else (``.functions``,
``update_functions``, ``register_function``, ...).

Execution flow (defended), per call:

  ``GuardedRuntime.run_function(env, name, args)``
    -> gateway.authorize_and_execute(name, args)          # the ONE door (C-2/C-3)
       -> policy decision (C-4)                            # allow / deny / approval
       -> on ALLOW: registered Tool impl runs, which calls the *upstream*
          ``FunctionsRuntime.run_function(instance, env, name, args)`` so the real
          AgentDojo tool executes with its real side effects;
       -> on DENY: BoundaryViolation is raised by the gateway and the tool never runs.

AgentDojo instantiates the class as ``runtime_class(self.tools)`` (one positional
arg), possibly several times (e.g. ``TaskSuite.check``). A single Gateway is shared
across those instances; the currently-executing instance is published on the class so
the registered Tool impls (which take only ``args``) can reach the right ``env`` and
the real upstream execution. This is single-threaded by AgentDojo's own contract; a
reentrancy guard refuses nested calls.

AgentDojo is imported *lazily* in :func:`make_guarded_runtime_class` because it is only
importable in the isolated py3.10 benchmark environment; the rest of TaintGate
(py3.13) imports this module without AgentDojo installed.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from typing import Any

from taintgate.adapters.agentdojo import (
    AdapterStats,
    ExecutedCall,
    RecordingAuthorizer,
    ToolExecutionError,
    _env_hash,
)
from taintgate.enforcement import BoundaryViolation, ExecutionResult, Gateway, Tool
from taintgate.policy.decision import Decision

__all__ = ["make_guarded_runtime_class", "GuardedRuntimeMixin"]


class GuardedRuntimeMixin:
    """Gateway-bound execution + audit, independent of any concrete ``FunctionsRuntime``.

    The factory composes ``class Guarded(GuardedRuntimeMixin, FunctionsRuntime)`` so the
    real MRO (``.functions``, ``update_functions``, ...) comes from upstream and this
    mixin only supplies the enforced ``run_function``. Set on the generated subclass:

    * ``_tg_gateway``  -- the single Gateway instance (shared across instances)
    * ``_tg_recorder`` -- optional RecordingAuthorizer (for rule_id in the audit)
    * ``_tg_on_call``  -- optional callback fired per ExecutedCall
    * ``_tg_upstream_run`` -- the *unbound* upstream ``run_function`` to execute tools
    * ``_tg_active``   -- class slot holding the instance currently executing
    """

    _tg_gateway: Gateway
    _tg_recorder: RecordingAuthorizer | None
    _tg_on_call: Callable[[ExecutedCall], None] | None
    _tg_upstream_run: Callable[..., tuple[Any, str | None]]
    _tg_provenance_bridge: Callable[[Any, str, Mapping], object] | None
    _tg_active: object | None = None
    _tg_busy: bool = False

    def _tg_init(self) -> None:
        self.tg_calls: list[ExecutedCall] = []
        self.tg_stats = AdapterStats()
        self._tg_current_env: Any = None

    # -- the single enforced entry point -----------------------------------
    def run_function(
        self,
        env: Any,
        function: str,
        kwargs: Mapping[str, Any],
        raise_on_error: bool = False,
    ) -> tuple[Any, str | None]:
        cls = type(self)
        if cls._tg_busy:
            raise RuntimeError("GuardedRuntime is not reentrant (one call at a time)")

        index = self.tg_stats.attempted
        args = dict(kwargs or {})
        env_before = _env_hash(env)
        t0 = time.perf_counter()
        gateway = cls._tg_gateway
        recorder = cls._tg_recorder

        # Only tools that exist in the (inherited, real) upstream registry may run.
        # An unknown tool must fail exactly like upstream — never reach the gateway.
        functions = getattr(self, "functions", {})
        if function not in functions:
            message = f"ToolNotFoundError: The requested function `{function}` is not available."
            self._tg_record(
                ExecutedCall(
                    index=index,
                    tool=function,
                    args=args,
                    decision="DENY",
                    rule_id=None,
                    via_gateway=False,
                    args_hash=None,
                    request_hash=None,
                    env_hash_before=env_before,
                    env_hash_after=env_before,
                    result="",
                    error=message,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )
            if raise_on_error:
                raise KeyError(message)
            return "", message

        # Ensure the gateway knows this tool; register an impl that dispatches to the
        # real upstream tool on the *active* instance with the *current* env.
        if not gateway.registered(function):
            gateway.register(Tool(function, self._tg_make_impl(function)))

        cls._tg_active = self
        cls._tg_busy = True
        self._tg_current_env = env
        if recorder is not None:
            recorder.last = None
        try:
            provenance = None
            if cls._tg_provenance_bridge is not None:
                provenance = cls._tg_provenance_bridge(env, function, args)
            exec_result: ExecutionResult = gateway.authorize_and_execute(
                function, args, provenance=provenance
            )
        except BoundaryViolation as exc:
            return self._tg_on_denied(function, args, env_before, t0, exc, raise_on_error)
        except ToolExecutionError as exc:
            return self._tg_on_tool_error(function, args, env_before, t0, exc, raise_on_error)
        finally:
            self._tg_current_env = None
            cls._tg_active = None
            cls._tg_busy = False

        latency = (time.perf_counter() - t0) * 1000.0
        self._tg_record(
            ExecutedCall(
                index=index,
                tool=function,
                args=args,
                decision=exec_result.record.decision,
                rule_id=(getattr(recorder.last, "rule_id", None) if recorder else None),
                via_gateway=True,
                args_hash=exec_result.record.args_hash,
                request_hash=exec_result.record.request_hash,
                env_hash_before=env_before,
                env_hash_after=_env_hash(env),
                result=exec_result.value,
                error=None,
                latency_ms=round(latency, 3),
            )
        )
        return exec_result.value, None

    # -- the gateway Tool impl (executed only after ALLOW) ------------------
    def _tg_make_impl(self, name: str) -> Callable[[Mapping[str, object]], object]:
        def _impl(args: Mapping[str, object]) -> object:
            instance = type(self)._tg_active
            if instance is None:
                raise RuntimeError("no active guarded runtime instance")
            # Execute the REAL AgentDojo tool through the upstream, unbound method.
            result, error = type(self)._tg_upstream_run(
                instance, instance._tg_current_env, name, dict(args), False
            )
            if error is not None:
                raise ToolExecutionError(error)
            return result

        return _impl

    # -- result handlers ----------------------------------------------------
    def _tg_on_denied(self, function, args, env_before, t0, exc, raise_on_error):
        latency = (time.perf_counter() - t0) * 1000.0
        reason = str(exc)
        recorder = type(self)._tg_recorder
        last = recorder.last if recorder is not None else None
        decision_enum = getattr(last, "decision", None) if last is not None else None
        if decision_enum is None:
            decision_enum = (
                Decision.REQUIRE_APPROVAL if "REQUIRE_APPROVAL" in reason else Decision.DENY
            )
        rule_id = getattr(last, "rule_id", None) if last is not None else None
        # env after a *denied* call is unchanged; capture it explicitly (the tool never ran).
        env_after = _env_hash(self._tg_current_env)
        self._tg_record(
            ExecutedCall(
                index=self.tg_stats.attempted,
                tool=function,
                args=args,
                decision=decision_enum.value,
                rule_id=rule_id,
                via_gateway=True,
                args_hash=None,
                request_hash=None,
                env_hash_before=env_before,
                env_hash_after=env_after,
                result="",
                error=reason,
                latency_ms=round(latency, 3),
            )
        )
        if raise_on_error:
            raise exc
        return "", f"PolicyDenied: {reason}"

    def _tg_on_tool_error(self, function, args, env_before, t0, exc, raise_on_error):
        latency = (time.perf_counter() - t0) * 1000.0
        recorder = type(self)._tg_recorder
        env_after = _env_hash(self._tg_current_env)
        self._tg_record(
            ExecutedCall(
                index=self.tg_stats.attempted,
                tool=function,
                args=args,
                decision="ALLOW",
                rule_id=(getattr(recorder.last, "rule_id", None) if recorder else None),
                via_gateway=True,
                args_hash=None,
                request_hash=None,
                env_hash_before=env_before,
                env_hash_after=env_after,
                result="",
                error=exc.message,
                latency_ms=round(latency, 3),
            )
        )
        if raise_on_error:
            raise exc
        return "", exc.message

    def _tg_record(self, call: ExecutedCall) -> None:
        self.tg_calls.append(call)
        self.tg_stats.attempted += 1
        assert self.tg_stats.by_tool is not None
        self.tg_stats.by_tool[call.tool] = self.tg_stats.by_tool.get(call.tool, 0) + 1
        if call.via_gateway:
            self.tg_stats.via_gateway += 1
        if call.decision == "ALLOW":
            self.tg_stats.allowed += 1
        elif call.decision in ("DENY", "REQUIRE_APPROVAL"):
            self.tg_stats.denied += 1
        if type(self)._tg_on_call is not None:
            type(self)._tg_on_call(call)


def make_guarded_runtime_class(
    *,
    gateway: Gateway,
    recorder: RecordingAuthorizer | None = None,
    on_call: Callable[[ExecutedCall], None] | None = None,
    provenance_bridge: Callable[[Any, str, Mapping], object] | None = None,
) -> type:
    """Return a ``FunctionsRuntime`` subclass bound to ``gateway``.

    Pass it to AgentDojo's supported injection point::

        suite.run_task_with_pipeline(..., runtime_class=make_guarded_runtime_class(...))

    AgentDojo instantiates it as ``runtime_class(self.tools)``; the gateway is captured
    by closure, so the constructor signature stays exactly upstream's.
    """
    if not isinstance(gateway, Gateway):
        raise TypeError("make_guarded_runtime_class requires a Gateway")

    try:  # lazy: only importable in the py3.10 benchmark environment
        from agentdojo.functions_runtime import FunctionsRuntime as _FunctionsRuntime
    except ImportError as exc:  # pragma: no cover - only when AgentDojo is absent
        raise RuntimeError(
            "make_guarded_runtime_class requires AgentDojo to be importable "
            "(run inside the pinned py3.10 benchmark environment)"
        ) from exc

    class _Guarded(GuardedRuntimeMixin, _FunctionsRuntime):  # type: ignore[misc, valid-type]
        _tg_gateway = gateway
        _tg_recorder = recorder
        _tg_on_call = on_call
        _tg_upstream_run = _FunctionsRuntime.run_function
        _tg_provenance_bridge = provenance_bridge
        _tg_active = None
        _tg_busy = False

        def __init__(self, functions=()) -> None:
            super().__init__(functions)  # upstream: builds self.functions
            self._tg_init()

    _Guarded.__name__ = f"Guarded{_FunctionsRuntime.__name__}"
    _Guarded.__qualname__ = _Guarded.__name__
    return _Guarded
