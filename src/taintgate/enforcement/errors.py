"""Enforcement boundary errors."""

from __future__ import annotations

__all__ = ["BoundaryViolation", "RequestIntegrityError"]


class BoundaryViolation(RuntimeError):
    """Raised when the canonical enforcement boundary is bypassed or violated.

    Examples: invoking a managed tool adapter directly, replaying an
    authorization ticket, or executing a request whose arguments/tool differ from
    what was authorized.
    """


class RequestIntegrityError(BoundaryViolation):
    """Raised when a :class:`~taintgate.enforcement.request.ToolRequest` is internally
    inconsistent (its stored hashes do not match its stored content), i.e. it was
    tampered with after construction."""
