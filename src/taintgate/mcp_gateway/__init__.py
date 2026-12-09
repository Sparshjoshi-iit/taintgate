"""MCP gateway (C-8): proxy with auth, permissions, description pinning."""

from .gateway import McpError, McpGateway, McpServer, McpTool
from .transport import McpToolInfo, StdioMcpClient

__all__ = [
    "McpGateway",
    "McpServer",
    "McpTool",
    "McpError",
    "McpToolInfo",
    "StdioMcpClient",
]
