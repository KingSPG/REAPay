"""FastAPI server factory and MCP tool integration descriptor (reapay.server.app)."""

from __future__ import annotations

import importlib.util
from typing import Any


def get_mcp_tools_manifest() -> dict[str, Any]:
    """Return authorized Model Context Protocol (MCP) tools exposed by REAPay."""
    return {
        "name": "reapay-mcp-server",
        "version": "2.0.0",
        "tools": [
            {
                "name": "reapay_analyze_binary",
                "description": "Statically inspect ELF, PE, Mach-O, Wasm, or firmware headers and entropy.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_inspect_dotnet",
                "description": "Inspect .NET PE CLR headers and BSJB metadata streams without execution.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_inspect_asar",
                "description": "Parse and inspect Electron/Chromium .asar archives and embedded package metadata.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_inspect_apk",
                "description": "Inspect Android APK/DEX/JAR/IPA bundles, permissions, native ABIs, and URLs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_scan_signatures",
                "description": "Scan binaries or payloads for UPX, PyInstaller, cipher markers, and obfuscation rules.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_inspect_database",
                "description": "Read-only forensic inspection of SQLite3, SQL dumps (Postgres/MySQL/MSSQL/Oracle), JSON/NDJSON, or CSV.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_database_status",
                "description": "Inspect active database backend and supported SQL/NoSQL drivers (SQLite, PostgreSQL, MySQL, MSSQL, DuckDB, Oracle, MongoDB, Redis).",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "reapay_database_ddl",
                "description": "Generate REAPay schema DDL for any SQL or NoSQL dialect.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"dialect": {"type": "string"}},
                    "required": ["dialect"],
                },
            },
            {
                "name": "reapay_inspect_model",
                "description": "Inspect GGUF, Safetensors, ONNX, or PyTorch checkpoint metadata safely.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_dissect_pcap",
                "description": "Dissect PCAP/PCAPNG captures for HTTP/2, gRPC, WebSocket, MQTT, and TLS.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_audit_crypto",
                "description": "Static AST security audit for Python cryptographic weaknesses and hardcoded keys.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            },
            {
                "name": "reapay_generate_sdk",
                "description": "Generate typed multi-language SDKs from OpenAPI or APISchemaIR.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "schema_path": {"type": "string"},
                        "languages": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["schema_path"],
                },
            },
            {
                "name": "reapay_decompiler_bridges",
                "description": "Check installed local Ghidra/Rizin/JADX/LLDB/Objdump/Frida bridges and build safe plans.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool_id": {"type": "string"},
                        "target_path": {"type": "string"},
                    },
                },
            },
        ],
    }


def create_fastapi_app() -> Any:
    """Create FastAPI application if fastapi is installed; otherwise raise clear RuntimeError."""
    if importlib.util.find_spec("fastapi") is None:
        raise RuntimeError(
            "FastAPI is not installed in this environment. Install optional extra `pip install reapay[server]`."
        )
    from fastapi import FastAPI  # type: ignore

    app = FastAPI(title="REAPay API Server", version="2.0.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "framework": "REAPay", "version": "2.0.0"}

    @app.get("/mcp/tools")
    def mcp_tools() -> dict[str, Any]:
        return get_mcp_tools_manifest()

    return app
