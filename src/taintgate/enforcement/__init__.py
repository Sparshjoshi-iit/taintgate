"""Canonical enforcement boundary (C2) and argument binding (C3).

Everything that causes a side effect must flow through
``enforcement.gateway.Gateway.authorize_and_execute``. Adapters are wrapped so
that direct invocation raises :class:`BoundaryViolation`.
"""

from .adapter import Tool
from .boundary import ACTIVE_BOUNDARY, boundary
from .errors import BoundaryViolation, RequestIntegrityError
from .gateway import DecisionRecord, ExecutionResult, Gateway
from .request import ToolRequest, hash_args

__all__ = [
    "Gateway",
    "Tool",
    "ToolRequest",
    "hash_args",
    "ExecutionResult",
    "DecisionRecord",
    "BoundaryViolation",
    "RequestIntegrityError",
    "ACTIVE_BOUNDARY",
    "boundary",
]
