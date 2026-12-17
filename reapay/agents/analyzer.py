"""AI Agent & MCP architecture inspection engine (reapay.agents)."""

from __future__ import annotations

import ast
import json
from typing import Any


class AgentReverseEngine:
    """Analyze authorized AI agent Python workflows and MCP tool specifications."""

    def analyze_mcp_manifest(self, manifest_json: str | dict[str, Any]) -> dict[str, Any]:
        data = json.loads(manifest_json) if isinstance(manifest_json, str) else manifest_json
        tools = data.get("tools", [])
        normalized_tools = [
            {
                "name": t.get("name", "unnamed_tool"),
                "description": t.get("description", ""),
                "input_schema": t.get("inputSchema", t.get("parameters", {})),
            }
            for t in tools
            if isinstance(t, dict)
        ]
        return {
            "spec_version": "reapay-agent-ir/1.0",
            "server_name": data.get("name", "mcp-server"),
            "tool_count": len(normalized_tools),
            "tools": normalized_tools,
        }

    def analyze_python_agent(self, source: str) -> dict[str, Any]:
        tree = ast.parse(source)
        tools: list[str] = []
        state_keys: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                dec_names = [
                    d.id if isinstance(d, ast.Name) else getattr(d, "attr", "")
                    for d in node.decorator_list
                ]
                if any("tool" in str(dn).lower() for dn in dec_names):
                    tools.append(node.name)
            elif isinstance(node, ast.ClassDef):
                if "state" in node.name.lower() or "memory" in node.name.lower():
                    state_keys.append(node.name)

        return {
            "spec_version": "reapay-agent-ir/1.0",
            "discovered_tools": tools,
            "state_models": state_keys,
        }
