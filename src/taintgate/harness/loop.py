"""The minimal agent loop (C-1 slice).

The loop owns: the step cycle, the tool registry, agent state, budgets, bounded
model retries, cancellation, and JSONL tracing. **Every** tool call is routed
through ``Gateway.authorize_and_execute`` via the registry — there is no other
execution path.

Provenance: a model's output is labelled with the join of the context it
consumed (so it can never be more trusted than its most-restrictive input). Tool
results are labelled ``UNTRUSTED`` because they cross the external boundary.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from taintgate.enforcement.errors import BoundaryViolation
from taintgate.memory import MemoryStore
from taintgate.provenance import Label, Labeled, ProvenanceMap

from .budget import Budget, BudgetExceeded, BudgetTracker
from .model import (
    ModelExhausted,
    ModelProtocolError,
    ModelProvider,
    ModelResponse,
)
from .registry import ToolRegistry
from .state import AgentState, Message
from .trace import TraceEvent, Tracer

__all__ = ["Harness", "RunResult", "CancelToken"]


class CancelToken:
    """Cooperative cancellation flag checked by the loop."""

    def __init__(self) -> None:
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def is_cancelled(self) -> bool:
        return self._cancelled


@dataclass(frozen=True, slots=True)
class RunResult:
    status: str
    final: Labeled[str] | None
    steps: int
    tool_calls: int
    tokens: int
    denied: int
    events: Sequence[TraceEvent]
    state: AgentState

    @property
    def completed(self) -> bool:
        return self.status == "completed"


@dataclass(slots=True)
class Harness:
    model: ModelProvider
    registry: ToolRegistry
    budget: Budget = field(default_factory=Budget)
    tracer: Tracer = field(default_factory=Tracer)
    max_model_retries: int = 1
    memory: MemoryStore | None = None
    _tracker: BudgetTracker = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry")
        if self.max_model_retries < 0:
            raise ValueError("max_model_retries must be >= 0")
        self._tracker = BudgetTracker(self.budget)

    @property
    def budget_tracker(self) -> BudgetTracker:
        return self._tracker

    def _complete_with_retries(
        self, messages: Sequence[object], tools: Sequence[object]
    ) -> ModelResponse:
        last_error: Exception | None = None
        for attempt in range(self.max_model_retries + 1):
            try:
                return self.model.complete(messages, tools)
            except ModelExhausted:
                raise
            except Exception as exc:  # provider fault -> bounded retry
                last_error = exc
                self.tracer.emit(
                    "model_retry", attempt=attempt, error=type(exc).__name__
                )
        raise ModelProtocolError(
            f"model failed after {self.max_model_retries + 1} attempt(s): {last_error!r}"
        )

    def run(
        self,
        task_prompt: str,
        *,
        cancel: Callable[[], bool] | None = None,
    ) -> RunResult:
        if not isinstance(task_prompt, str) or not task_prompt:
            raise TypeError("task_prompt must be a non-empty str")

        tracker = self._tracker
        tracker.start()
        state = AgentState()
        state.append(Message("user", Labeled(Label.user(), task_prompt)))
        self.tracer.emit(
            "run_start",
            task_label=Label.user().to_dict(),
            budget={
                "max_steps": self.budget.max_steps,
                "max_tool_calls": self.budget.max_tool_calls,
                "max_tokens": self.budget.max_tokens,
            },
        )

        status = "completed"
        final: Labeled[str] | None = None
        denied = 0

        try:
            while True:
                if cancel is not None and cancel():
                    status = "cancelled"
                    self.tracer.emit("cancelled")
                    break

                tracker.before_step()
                tracker.consume_step()

                context_label = state.context_label()
                tools = self.registry.describe()
                response = self._complete_with_retries(state.to_list(), tools)
                tracker.add_tokens(response.tokens)
                self.tracer.emit(
                    "model_response",
                    tokens=response.tokens,
                    output_label=context_label.to_dict(),
                    response_kind="final" if response.tool_call is None else "tool_call",
                )

                if response.content is not None:
                    final = Labeled(context_label, response.content)
                    state.append(Message("assistant", final))
                    self.tracer.emit("final", label=context_label.to_dict())
                    status = "completed"
                    break

                call = response.tool_call
                assert call is not None  # ModelResponse guarantees exactly one
                intent = Labeled(context_label, {"tool": call.name, "args": dict(call.args)})
                state.append(Message("assistant", intent, tool_name=call.name))
                self.tracer.emit(
                    "tool_call", tool=call.name, label=context_label.to_dict()
                )

                if cancel is not None and cancel():
                    status = "cancelled"
                    self.tracer.emit("cancelled")
                    break

                tracker.before_tool_call()
                tracker.consume_tool_call()

                try:
                    arg_provenance = ProvenanceMap.from_attached(
                        {(str(key),): context_label for key in call.args}
                    )
                    result = self.registry.call_tool(
                        call.name, call.args, provenance=arg_provenance
                    )
                except BoundaryViolation as exc:
                    denied += 1
                    reason = str(exc)
                    self.tracer.emit("tool_denied", tool=call.name, reason=reason)
                    state.append(
                        Message(
                            "tool",
                            Labeled(Label.untrusted(), {"denied": True, "reason": reason}),
                            tool_name=call.name,
                        )
                    )
                    continue
                except Exception as exc:  # tool fault: record, do not crash the run
                    reason = f"{type(exc).__name__}: {exc}"
                    self.tracer.emit("tool_error", tool=call.name, reason=reason)
                    state.append(
                        Message(
                            "tool",
                            Labeled(Label.untrusted(), {"error": reason}),
                            tool_name=call.name,
                        )
                    )
                    continue

                self._tracker.add_tokens(0)
                state.append(
                    Message(
                        "tool",
                        Labeled(Label.untrusted(), result.value),
                        tool_name=call.name,
                    )
                )
                if self.memory is not None:
                    self.memory.put(call.name, Labeled(Label.untrusted(), result.value))
                self.tracer.emit(
                    "tool_result",
                    tool=call.name,
                    label=Label.untrusted().to_dict(),
                    request_hash=result.record.request_hash,
                    args_hash=result.record.args_hash,
                )
        except BudgetExceeded as exc:
            status = "budget_exceeded"
            self.tracer.emit("budget_exceeded", reason=str(exc))
        except ModelExhausted as exc:
            status = "model_exhausted"
            self.tracer.emit("model_exhausted", reason=str(exc))
        except ModelProtocolError as exc:
            status = "model_error"
            self.tracer.emit("model_error", reason=str(exc))

        self.tracer.emit("run_end", status=status, **tracker.snapshot())
        return RunResult(
            status=status,
            final=final,
            steps=tracker.steps,
            tool_calls=tracker.tool_calls,
            tokens=tracker.tokens,
            denied=denied,
            events=self.tracer.events,
            state=state,
        )
