"""MCP gateway (C-8): per-server auth, permissions, description pinning, single door.

A thin proxy in front of the canonical enforcement gateway. Each ``McpServer`` has
an auth token, a permission set, and a tool registry. Descriptions are *pinned* at
registration: a tool whose description later changes is blocked before use (C6,
description-poisoning defense). Every actual tool execution is routed through
``Gateway.authorize_and_execute`` — the proxy never calls a tool directly.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from taintgate.core.canonical import canonical_hash
from taintgate.enforcement import BoundaryViolation, Gateway, Tool

__all__ = ["McpTool", "McpServer", "McpGateway", "McpError"]

ToolImpl = Callable[[Mapping[str, object]], object]


class McpError(RuntimeError):
    """Raised for auth, permission, or description-pinning violations."""


@dataclass(frozen=True, slots=True)
class McpTool:
    name: str
    description: str
    handler: ToolImpl = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise TypeError("tool name must be non-empty str")
        if not isinstance(self.description, str) or not self.description:
            raise TypeError("tool description must be non-empty str")
        if not callable(self.handler):
            raise TypeError("tool handler must be callable")


@dataclass(slots=True)
class McpServer:
    name: str
    token: str
    permissions: frozenset[str]
    tools: dict[str, McpTool] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise TypeError("server name must be non-empty str")
        if not isinstance(self.token, str) or not self.token:
            raise TypeError("server token must be non-empty str")
        if not isinstance(self.permissions, frozenset) and not isinstance(self.permissions, set):
            object.__setattr__(self, "permissions", frozenset(self.permissions))


class McpGateway:
    """Auth + permission + description-pin, then delegate to the enforcement gateway."""

    def __init__(self, enforcement: Gateway) -> None:
        if not isinstance(enforcement, Gateway):
            raise TypeError("McpGateway requires a Gateway")
        self._enforcement = enforcement
        self._servers: dict[str, McpServer] = {}
        self._pinned: dict[tuple[str, str], str] = {}

    def register_server(self, server: McpServer) -> None:
        if not isinstance(server, McpServer):
            raise TypeError("register_server expects an McpServer")
        if server.name in self._servers:
            raise ValueError(f"server {server.name!r} already registered")
        for tool in server.tools.values():
            if not isinstance(tool, McpTool):
                raise TypeError("server.tools values must be McpTool")
            if tool.name in server.permissions:
                # only permission-granted tools are registered on the single door
                self._enforcement.register(Tool(tool.name, tool.handler))
            self._pinned[(server.name, tool.name)] = canonical_hash(tool.description)
        self._servers[server.name] = server

    def call(self, server_name: str, tool_name: str, args: Mapping[str, object], token: str):
        """Authorize and execute one MCP tool call (auth → perm → pin → gateway)."""
        server = self._servers.get(server_name)
        if server is None:
            raise McpError(f"unknown MCP server {server_name!r}")
        if token != server.token:
            raise McpError("MCP authentication failed")
        if tool_name not in server.permissions:
            raise McpError(f"tool {tool_name!r} not permitted for server {server_name!r}")

        tool = server.tools.get(tool_name)
        if tool is None:
            raise McpError(f"tool {tool_name!r} not present on server {server_name!r}")
        pinned = self._pinned.get((server_name, tool_name))
        if pinned != canonical_hash(tool.description):
            raise McpError(f"tool {tool_name!r} description changed (pinning violated)")

        try:
            result = self._enforcement.authorize_and_execute(tool_name, dict(args))
        except BoundaryViolation as exc:
            raise McpError(f"policy denied {tool_name!r}: {exc}") from exc
        return result.value
