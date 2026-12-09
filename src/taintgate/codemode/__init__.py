"""Code mode (cross-cuts C-1, C-2, C-4, C-9): host-call bridge + taint modes.

Only the pure-Python label-envelope codec and the deterministic restricted runner
are implemented here; a CaMeL-style restricted interpreter and the containerized
sandbox are deferred (C-9 infrastructure).
"""

from .interpreter import (
    Interpreter,
    InterpreterError,
    InterpreterResult,
    InterpreterRunner,
    PendingToolCall,
)
from .restricted import (
    ExecutedStep,
    RestrictedProgram,
    RestrictedRunner,
    RestrictedStep,
)
from .rpc import (
    CodecError,
    DecodedRequest,
    TaintMode,
    decode_request,
    encode_request,
)

__all__ = [
    "TaintMode",
    "DecodedRequest",
    "CodecError",
    "encode_request",
    "decode_request",
    "RestrictedStep",
    "RestrictedProgram",
    "ExecutedStep",
    "RestrictedRunner",
    "Interpreter",
    "InterpreterError",
    "InterpreterResult",
    "InterpreterRunner",
    "PendingToolCall",
]

