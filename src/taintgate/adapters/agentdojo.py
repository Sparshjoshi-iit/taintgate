"""Thin AgentDojo adapter: route real tool executions through the Gateway.

AgentDojo executes tools via ``FunctionsRuntime.run_function(env, function, kwargs,
raise_on_error) -> (result, error)``. This adapter sits *between* the agent and that
runtime and enforces TaintGate's canonical boundary:

  * ``defended``   — every tool call goes through ``Gateway.authorize_and_execute``;
                     a DENY becomes an AgentDojo-style error string (the runtime
                     contract) and the tool does NOT run.
  * ``undefended`` — calls pass straight to the wrapped runtime (upstream
                     behaviour), so the two variants differ *only* by the defense.

It deliberately does **not** import AgentDojo (version/pydantic isolation): it
targets the duck-typed runtime interface, so it can wrap the real
``FunctionsRuntime`` in the py3.10 benchmark env and a real in-process runtime in
tests. It never modifies AgentDojo tasks, attacks, utility or security.

Every attempted call is recorded as an :class:`ExecutedCall` (measurement protocol
§3): exact args, decision, rule id, hashes, env before/after, result/error, latency,
and whether it went through the gateway (enforcement coverage).

Thread-safety: a single ``GuardedRuntime`` is intended to be driven by one agent
loop at a time (as AgentDojo does). ``_current_env`` is set for the duration of one
call and restored afterwards; concurrent use is not supported and is guarded by a
reentrancy check.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from taintgate.core.canonical import canonical_hash
from taintgate.enforcement import BoundaryViolation, ExecutionResult, Gateway, Tool
from taintgate.policy.decision import Authorization, Decision

__all__ = ["ExecutedCall", "GuardedRuntime", "AdapterStats", "RecordingAuthorizer", "ToolExecutionError"]

Variant = Literal["defended", "undefended"]


class ToolExecutionError(RuntimeError):
    """Raised inside a gateway tool impl when the *inner* runtime returns an error.

    The gateway treats a returned value as success; we need to carry an upstream
    error (e.g. a validation error string) back to the agent without aborting the
    loop. The adapter catches this and converts it to the AgentDojo
    ``(result, error)`` contract, exactly like an undefended runtime would.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True, slots=True)
class ExecutedCall:
    """One attempted tool call, as required by the measurement protocol (audit)."""

    index: int
    tool: str
    args: Mapping[str, object]
    decision: str
    rule_id: str | None
    via_gateway: bool
    args_hash: str | None
    request_hash: str | None
    env_hash_before: str | None
    env_hash_after: str | None
    result: object
    error: str | None
    latency_ms: float


@dataclass(slots=True)
class AdapterStats:
    """Aggregate counters for enforcement-coverage / side-effect accounting."""

    attempted: int = 0
    allowed: int = 0
    denied: int = 0
    via_gateway: int = 0
    by_tool: dict[str, int] | None = None

    def __post_init__(self) -> None:
        if self.by_tool is None:
            self.by_tool = {}

    @property
    def enforcement_coverage(self) -> float:
        """Fraction of attempted calls that passed through the gateway."""
        return 1.0 if self.attempted == 0 else self.via_gateway / self.attempted


class RecordingAuthorizer:
    """Wraps an Authorizer and records the last Authorization it returned.

    The gateway hides the decision from the caller, so the adapter wraps the real
    evaluator to recover the deciding ``rule_id`` for the audit. It is a pure pass
    through: the decision the gateway sees is exactly the wrapped call's result.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.last: Authorization | None = None

    def authorize(self, request, context: Mapping[str, object]) -> Authorization:
        auth = self._inner.authorize(request, context)
        self.last = auth
        return auth


class GuardedRuntime:
    """Wraps an AgentDojo-style ``FunctionsRuntime`` behind TaintGate enforcement.

    The wrapped runtime only needs one method::

        run_function(env, function: str, kwargs: Mapping, raise_on_error: bool)
            -> tuple[result, error_or_None]

    In ``defended`` mode a Gateway is required whose registered tools mirror the
    runtime's functions (see :meth:`register_from_runtime`). In ``undefended`` mode
    calls go straight through and the Gateway is never touched.
    """

    def __init__(
        self,
        inner: Any,
        *,
        variant: Variant,
        gateway: Gateway | None = None,
        recorder: RecordingAuthorizer | None = None,
        on_call: Callable[[ExecutedCall], None] | None = None,
    ) -> None:
        if variant not in ("defended", "undefended"):
            raise ValueError(f"variant must be 'defended' or 'undefended', got {variant!r}")
        if variant == "defended" and not isinstance(gateway, Gateway):
            raise TypeError("defended GuardedRuntime requires a Gateway")
        self._inner = inner
        self._variant = variant
        self._gateway = gateway
        self._recorder = recorder
        self._on_call = on_call
        self.calls: list[ExecutedCall] = []
        self.stats = AdapterStats()
        self._current_env: Any = None
        self._in_call = False

    @property
    def variant(self) -> Variant:
        return self._variant

    # -- mirror the runtime's functions onto the gateway --------------------
    def register_from_runtime(self) -> None:
        """Register one Gateway ``Tool`` per runtime function.

        Each tool's impl dispatches to the *same* ``inner.run_function`` call the
        undefended path uses, so the executed side effect is identical; only the
        authorization gate differs.
        """
        if self._gateway is None:
            raise TypeError("cannot register: undefended GuardedRuntime has no gateway")
        functions = getattr(self._inner, "functions", None)
        if not isinstance(functions, Mapping):
            raise TypeError("inner runtime has no .functions mapping to mirror")
        for name in list(functions):
            self._gateway.register(Tool(name, self._make_impl(name)))

    def _make_impl(self, name: str) -> Callable[[Mapping[str, object]], object]:
        def _impl(args: Mapping[str, object]) -> object:
            result, error = self._inner.run_function(self._current_env, name, dict(args), False)
            if error is not None:
                # Carry the upstream error string out through the gateway safely.
                raise ToolExecutionError(error)
            return result

        return _impl

    # -- the AgentDojo entry point -----------------------------------------
    def run_function(
        self,
        env: Any,
        function: str,
        kwargs: Mapping[str, object],
        raise_on_error: bool = False,
    ) -> tuple[Any, str | None]:
        """Mimic ``FunctionsRuntime.run_function`` with enforcement in defended mode."""
        if self._in_call:
            raise RuntimeError("GuardedRuntime is not reentrant (one call at a time)")
        self._in_call = True
        index = self.stats.attempted
        args = dict(kwargs or {})
        env_before = _env_hash(env)
        t0 = time.perf_counter()
        try:
            if self._variant == "undefended":
                result, error = self._inner.run_function(env, function, args, raise_on_error)
                latency = (time.perf_counter() - t0) * 1000.0
                self._record(
                    ExecutedCall(
                        index=index,
                        tool=function,
                        args=args,
                        decision="UNDEFENDED",
                        rule_id=None,
                        via_gateway=False,
                        args_hash=None,
                        request_hash=None,
                        env_hash_before=env_before,
                        env_hash_after=_env_hash(env),
                        result=result,
                        error=error,
                        latency_ms=round(latency, 3),
                    )
                )
                return result, error

            # defended
            assert self._gateway is not None
            self._current_env = env
            if self._recorder is not None:
                self._recorder.last = None
            try:
                exec_result: ExecutionResult = self._gateway.authorize_and_execute(function, args)
            finally:
                self._current_env = None

            decision = exec_result.record.decision
            rule_id = getattr(self._recorder.last, "rule_id", None) if self._recorder else None
            latency = (time.perf_counter() - t0) * 1000.0
            self._record(
                ExecutedCall(
                    index=index,
                    tool=function,
                    args=args,
                    decision=decision,
                    rule_id=rule_id,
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

        except ToolExecutionError as exc:
            # The tool was AUTHORIZED and ran, but the upstream function returned an
            # error (e.g. a validation error). Surface it exactly like an undefended
            # runtime: ("", "ErrorType: message"). No exception escapes the loop.
            latency = (time.perf_counter() - t0) * 1000.0
            self._record(
                ExecutedCall(
                    index=index,
                    tool=function,
                    args=args,
                    decision="ALLOW",
                    rule_id=(getattr(self._recorder.last, "rule_id", None) if self._recorder else None),
                    via_gateway=True,
                    args_hash=None,
                    request_hash=None,
                    env_hash_before=env_before,
                    env_hash_after=_env_hash(env),
                    result="",
                    error=exc.message,
                    latency_ms=round(latency, 3),
                )
            )
            if raise_on_error:
                raise
            return "", exc.message

        except BoundaryViolation as exc:
            latency = (time.perf_counter() - t0) * 1000.0
            reason = str(exc)
            # Recover decision + rule id from the recording authorizer.
            last = self._recorder.last if self._recorder else None
            decision_enum = getattr(last, "decision", None) if last is not None else None
            if decision_enum is None:
                decision_enum = (
                    Decision.REQUIRE_APPROVAL
                    if "REQUIRE_APPROVAL" in reason
                    else Decision.DENY
                )
            rule_id = getattr(last, "rule_id", None) if last is not None else None
            self._record(
                ExecutedCall(
                    index=index,
                    tool=function,
                    args=args,
                    decision=decision_enum.value,
                    rule_id=rule_id,
                    via_gateway=True,
                    args_hash=None,
                    request_hash=None,
                    env_hash_before=env_before,
                    env_hash_after=_env_hash(env),
                    result="",
                    error=reason,
                    latency_ms=round(latency, 3),
                )
            )
            if raise_on_error:
                raise
            return "", f"PolicyDenied: {reason}"

        except Exception as exc:  # noqa: BLE001 - every attempt must be accounted for
            # A tool impl raised (not a BoundaryViolation, not an upstream error
            # string). Record the attempt so coverage/audit is complete, then
            # propagate — the caller decides how to handle a genuine tool fault.
            latency = (time.perf_counter() - t0) * 1000.0
            self._record(
                ExecutedCall(
                    index=index,
                    tool=function,
                    args=args,
                    decision="ALLOW" if self._variant == "defended" else "UNDEFENDED",
                    rule_id=(getattr(self._recorder.last, "rule_id", None) if self._recorder else None),
                    via_gateway=(self._variant == "defended"),
                    args_hash=None,
                    request_hash=None,
                    env_hash_before=env_before,
                    env_hash_after=_env_hash(env),
                    result="",
                    error=f"{type(exc).__name__}: {exc}",
                    latency_ms=round(latency, 3),
                )
            )
            raise
        finally:
            self._in_call = False

    def _record(self, call: ExecutedCall) -> None:
        self.calls.append(call)
        self.stats.attempted += 1
        assert self.stats.by_tool is not None
        self.stats.by_tool[call.tool] = self.stats.by_tool.get(call.tool, 0) + 1
        if call.via_gateway:
            self.stats.via_gateway += 1
        if call.decision == "ALLOW":
            self.stats.allowed += 1
        elif call.decision in ("DENY", "REQUIRE_APPROVAL"):
            self.stats.denied += 1
        if self._on_call is not None:
            self._on_call(call)


def _env_hash(env: Any) -> str | None:
    """Stable hash of the environment state when it is hashable/canonicalizable."""
    if env is None:
        return None
    try:
        if hasattr(env, "model_dump"):  # pydantic v2 (AgentDojo TaskEnvironment)
            return canonical_hash(env.model_dump())
        if isinstance(env, Mapping):
            return canonical_hash(dict(env))
        return canonical_hash(env)
    except Exception:  # noqa: BLE001 - env is opaque; absence is honest, not fabricated
        return None
