"""Minimal agent harness (C-1 slice): loop, registry, state, budgets, tracing.

Every tool call is routed through the G0 enforcement gateway; there is no other
execution path.
"""

from .budget import Budget, BudgetExceeded, BudgetTracker
from .checkpoint import (
    HarnessCheckpoint,
    checkpoint,
    load_checkpoint,
    replay,
    save_checkpoint,
)
from .loop import CancelToken, Harness, RunResult
from .model import (
    FixtureModelProvider,
    ModelExhausted,
    ModelProtocolError,
    ModelProvider,
    ModelResponse,
    ToolCall,
)
from .registry import ToolRegistry
from .state import AgentState, Message
from .trace import Tracer

__all__ = [
    "Harness",
    "RunResult",
    "CancelToken",
    "Budget",
    "BudgetTracker",
    "BudgetExceeded",
    "ToolRegistry",
    "AgentState",
    "Message",
    "Tracer",
    "ToolCall",
    "ModelResponse",
    "ModelProvider",
    "ModelExhausted",
    "ModelProtocolError",
    "FixtureModelProvider",
    "HarnessCheckpoint",
    "checkpoint",
    "replay",
    "save_checkpoint",
    "load_checkpoint",
]
