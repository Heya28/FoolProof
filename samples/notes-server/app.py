"""Shared MCP app instance, so tools can be registered from more than one file.

Uses the installed `mcp` SDK's current server class. Note for Step 1's discovery code:
the @mcp.tool()/@mcp.resource()/@mcp.prompt() decorator pattern this fixture exercises
is unaffected by the SDK's own FastMCP -> MCPServer rename - foolproof/discovery/source_scan.py
matches on the decorator attribute name, not on what class the instance was built from.
"""
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("notes-server")
