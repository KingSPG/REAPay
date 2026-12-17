"""Pure-Python JSON-RPC 2.0 STDIO Model Context Protocol (MCP) server (reapay.server.mcp_stdio)."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from reapay.core.client import REAPay
from reapay.storage import DatabaseDialectManager

from .app import get_mcp_tools_manifest


def dispatch_mcp_tool(name: str, arguments: dict[str, Any] | None = None, client: REAPay | None = None) -> Any:
    """Execute a registered REAPay MCP tool synchronously and return structured JSON-serializable output."""
    args = arguments or {}
    c = client or REAPay()

    if name == "reapay_analyze_binary":
        return c.analyze(str(args["path"])).to_dict()
    if name == "reapay_inspect_dotnet":
        return c.dotnet.inspect(str(args["path"]))
    if name == "reapay_inspect_asar":
        return c.app_analysis.asar.inspect(str(args["path"]))
    if name == "reapay_inspect_apk":
        return c.app_analysis.apk.inspect(str(args["path"]))
    if name == "reapay_scan_signatures":
        return c.signatures.scan_file(str(args["path"]))
    if name in {"reapay_inspect_database", "reapay_inspect_sqlite"}:
        return c.db_inspector.inspect_any(str(args["path"]))
    if name == "reapay_database_status":
        return c.storage.status()
    if name == "reapay_database_ddl":
        dialect = str(args.get("dialect", "postgresql"))
        return {"dialect": dialect, "ddl": DatabaseDialectManager.generate_ddl(dialect)}
    if name == "reapay_inspect_model":
        return c.ai.inspect_model(str(args["path"])).to_dict()
    if name == "reapay_dissect_pcap":
        return c.protocol.analyze(str(args["path"])).to_dict()
    if name == "reapay_audit_crypto":
        return {"findings": [f.to_dict() for f in c.crypto.inspect_file(str(args["path"]))]}
    if name == "reapay_generate_sdk":
        langs = args.get("languages") or ["python"]
        out_dir = str(args.get("output", "./generated"))
        return {"generated": c.codegen.generate(str(args["schema_path"]), languages=langs, output=out_dir)}
    if name == "reapay_decompiler_bridges":
        tool_id = args.get("tool_id")
        if tool_id:
            return c.bridges.plan_command(str(tool_id), str(args.get("target_path", "./sample.bin")))
        return c.bridges.doctor()

    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc_message(
    msg: dict[str, Any],
    client: REAPay | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None

    try:
        if method == "initialize":
            result: Any = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "reapay-mcp-server", "version": "2.0.0"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": get_mcp_tools_manifest()["tools"]}
        elif method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            payload = dispatch_mcp_tool(tool_name, tool_args, client=client)
            result = {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2, default=str)}],
                "isError": False,
            }
        else:
            if msg_id is None:
                return None
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    except Exception as exc:
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32000, "message": str(exc)},
        }


def serve_mcp_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    client: REAPay | None = None,
) -> int:
    """Run line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    shared_client = client or REAPay()

    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue

        resp = handle_jsonrpc_message(msg, client=shared_client)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()

    return 0
