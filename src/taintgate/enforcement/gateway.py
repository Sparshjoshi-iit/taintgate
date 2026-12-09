"""The canonical enforcement gateway: the single door to side effects (C2, C3).

Execution protocol for ``authorize_and_execute``:

1. Reject unregistered tools and reject while another boundary is active.
2. Build the immutable, canonical :class:`ToolRequest` (snapshot of caller args).
3. Ask the authorizer (policy) for a decision over that frozen request.
4. Record the authorization (bound to ``request_hash``) and mint a one-time ticket.
5. Immediately before execution: re-verify the request's integrity, confirm the
   ticket, confirm arguments still hash to the authorized value, and confirm the
   registered tool still maps to the authorized name (no tool substitution).
6. Execute exactly the frozen arguments (re-parsed from the snapshot) inside the
   runtime boundary, then burn the ticket.

Any mismatch at step 5 aborts with :class:`BoundaryViolation` before the tool runs.
A ticket can be consumed at most once, which blocks replay/retry bypasses.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from taintgate.enforcement.boundary import ACTIVE_BOUNDARY, boundary
from taintgate.enforcement.errors import BoundaryViolation, RequestIntegrityError
from taintgate.enforcement.request import ToolRequest, hash_args
from taintgate.policy.decision import Authorization, Authorizer, Decision

from .adapter import Tool

__all__ = ["Gateway", "ExecutionResult", "DecisionRecord"]


@dataclass(frozen=True, slots=True)
class DecisionRecord:
    """An immutable audit record of one authorization decision.

    ``request_hash`` binds the logged decision to the exact request content,
    independent of any authorization ticket (which is single-use).
    """

    tool: str
    args_hash: str
    request_hash: str
    decision: str
    reason: str
    provenance_hash: str = ""


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    tool: str
    value: object
    record: DecisionRecord


@dataclass(slots=True)
class Gateway:
    """The one authorized path from an agent to a side effect."""

    authorizer: Authorizer
    _tools: dict[str, Tool] = field(default_factory=dict, init=False)
    _tickets: dict[str, ToolRequest] = field(default_factory=dict, init=False)
    records: list[DecisionRecord] = field(default_factory=list, init=False)
    # Optional audit observer invoked with every recorded decision (C-12).
    observer: Callable[[DecisionRecord], None] | None = None

    # -- registry -----------------------------------------------------------
    def register(self, tool: Tool) -> None:
        if not isinstance(tool, Tool):
            raise TypeError("register expects a Tool")
        if tool.name in self._tools:
            raise ValueError(f"tool {tool.name!r} already registered")
        self._tools[tool.name] = tool

    def registered(self, name: str) -> bool:
        return name in self._tools

    # -- the single door ----------------------------------------------------
    def authorize_and_execute(
        self,
        tool: str,
        args: Mapping[str, object] | None = None,
        *,
        context: Mapping[str, object] | None = None,
        provenance: object = None,
    ) -> ExecutionResult:
        # 1. registry check + no re-entrant boundary
        if not isinstance(tool, str) or tool not in self._tools:
            raise BoundaryViolation(f"tool {tool!r} is not registered (default deny)")
        if ACTIVE_BOUNDARY.get() is not None:
            raise BoundaryViolation("an enforcement boundary is already active (no recursion)")
        if args is None:
            args = {}
        if not isinstance(args, Mapping):
            raise TypeError("args must be a mapping")
        ctx: Mapping[str, object] = {} if context is None else context

        # 2. freeze into an immutable canonical request (with trusted provenance)
        request = ToolRequest.build(tool, args, provenance=provenance)

        # 3. authorize the frozen request (fail closed on any fault)
        try:
            auth = self.authorizer.authorize(request, ctx)
        except Exception as exc:  # noqa: BLE001 - deliberate fail-closed
            auth = Authorization(Decision.DENY, f"authorizer error: {exc!r}")
        if not isinstance(auth, Authorization):
            auth = Authorization(Decision.DENY, "authorizer returned an invalid decision")
        if auth.decision is not Decision.ALLOW:
            raise BoundaryViolation(
                f"tool {tool!r} denied by policy: {auth.decision.value}"
                + (f" ({auth.reason})" if auth.reason else "")
            )

        # 4. record decision bound to content hash; mint single-use ticket
        record = DecisionRecord(
            tool=request.tool,
            args_hash=request.args_hash,
            request_hash=request.request_hash,
            decision=auth.decision.value,
            reason=auth.reason,
            provenance_hash=request.provenance_hash,
        )
        self.records.append(record)
        if self.observer is not None:
            self.observer(record)
        ticket = uuid.uuid4().hex
        self._tickets[ticket] = request

        # 5 + 6. verify equivalence, then execute the frozen args within boundary
        try:
            value = self._verify_and_run(tool, request, ticket)
        finally:
            self._tickets.pop(ticket, None)

        return ExecutionResult(tool=request.tool, value=value, record=record)

    # -- internals ----------------------------------------------------------
    def _verify_and_run(self, tool: str, request: ToolRequest, ticket: str) -> object:
        # ticket must map to the very same request object (no swap)
        if self._tickets.get(ticket) is not request:
            raise BoundaryViolation("authorization ticket mismatch")

        # request content must be internally consistent (no post-build tamper)
        try:
            actual_request_hash = request.fingerprint()
        except RequestIntegrityError as exc:
            raise BoundaryViolation(f"request integrity failed: {exc}") from exc

        # args must still hash identically to what was authorized (C3)
        frozen_args = request.args()
        if hash_args(frozen_args) != request.args_hash:
            raise BoundaryViolation("arguments changed between authorization and execution")

        # the recomputed request hash must equal the authorized hash
        if actual_request_hash != request.request_hash:
            raise BoundaryViolation("request hash mismatch between authorization and execution")

        # the registered adapter must still be the one bound to this name
        adapter = self._tools[tool]
        if adapter.name != request.tool:
            raise BoundaryViolation("tool substitution detected")

        # execute exactly the frozen args, only from inside the active boundary
        with boundary(self):
            return adapter.invoke(frozen_args, boundary_owner=self)
