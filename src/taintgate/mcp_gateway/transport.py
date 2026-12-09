"""Real MCP stdio transport (C-8): a minimal JSON-RPC 2.0 client over a subprocess.

Speaks the Model Context Protocol over stdin/stdout to an MCP server executable.
Returns tool listings and calls; the caller still routes through ``McpGateway`` for
auth/permission/pinning and the enforcement gateway for policy.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass

__all__ = ["StdioMcpClient"]


@dataclass(frozen=True, slots=True)
class McpToolInfo:
    name: str
    description: str
    input_schema: dict


class StdioMcpClient:
    def __init__(self, command: list[str], *, timeout_s: int = 30) -> None:
        if not command:
            raise ValueError("command must be non-empty")
        self.command = command
        self.timeout_s = timeout_s

    def _request(self, proc, method, params=None) -> dict:
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
        proc.stdin.write(payload + "\n")
        proc.stdin.flush()
        for line in proc.stdout:
            data = json.loads(line)
            if data.get("id") == 1:
                if "error" in data:
                    raise RuntimeError(data["error"])
                return data.get("result", {})
        raise RuntimeError("MCP server closed without response")

    def list_tools(self) -> list[McpToolInfo]:
        with subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            self._request(proc, "initialize", {"protocolVersion": "2024-11-05"})
            result = self._request(proc, "tools/list")
        tools = result.get("tools", [])
        return [
            McpToolInfo(
                name=t["name"],
                description=t.get("description", ""),
                input_schema=t.get("inputSchema", {}),
            )
            for t in tools
        ]

    def call_tool(self, tool_name: str, args: dict) -> object:
        with subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            self._request(proc, "initialize", {"protocolVersion": "2024-11-05"})
            result = self._request(proc, "tools/call", {"name": tool_name, "arguments": args})
        content = result.get("content", [])
        if content:
            return content[0].get("text", result)
        return result
