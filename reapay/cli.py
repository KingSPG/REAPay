"""Unified CLI + JSON IPC + DB + MCP entrypoint for the REAPay Python Framework."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from reapay import __version__
from reapay.binary import inspect_hex_and_entropy
from reapay.core.client import REAPay
from reapay.server.mcp_stdio import serve_mcp_stdio
from reapay.storage import DatabaseDialectManager

from .analyzers import (
    analyze_app_bundle,
    analyze_binary_dump,
    analyze_in_sandbox,
    analyze_protocol_stream,
    audit_crypto_ast,
    disassemble_python_bytecode,
    discover_python_api,
    generate_python_sdk,
    inspect_model_metadata,
)


def _handle_stdin_ipc() -> int:
    """Handle JSON stdin requests from Node/Express /api/python-run and /api/db bridges."""
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        print(json.dumps({"error": f"Invalid JSON input: {exc}"}))
        return 1

    action = str(data.get("action", "analyze"))
    db_url = str(data.get("databaseUrl") or os.getenv("REAPAY_DATABASE_URL") or "sqlite:///./data/reapay.db")

    if action == "db_op":
        client = REAPay(database_url=db_url)
        try:
            op = str(data.get("op", "status"))
            if op == "status":
                out: Any = client.storage.status()
            elif op == "ddl":
                dialect = str(data.get("dialect", "postgresql"))
                out = {"dialect": dialect, "ddl": DatabaseDialectManager.generate_ddl(dialect)}
            elif op == "list_projects":
                out = {"projects": client.storage.list_projects()}
            elif op == "upsert_project":
                proj = dict(data.get("project", {}))
                pid = client.storage.upsert_project(proj)
                client.storage.log_audit("workspace", "upsert_project", str(proj.get("title", pid)), "ok")
                out = {"id": pid, "projects": client.storage.list_projects()}
            elif op == "delete_project":
                del_id = str(data.get("id", ""))
                deleted = client.storage.delete_project(del_id)
                client.storage.log_audit("workspace", "delete_project", del_id, "deleted" if deleted else "not_found")
                out = {"deleted": deleted, "projects": client.storage.list_projects()}
            elif op == "list_plugins":
                states = client.storage.get_plugin_states()
                plugins = client.plugins.list_plugins()
                for p in plugins:
                    pid = str(p["plugin_id"])
                    if pid in states:
                        p["enabled"] = states[pid]
                out = {"plugins": plugins}
            elif op == "toggle_plugin":
                pid = str(data.get("plugin_id", ""))
                enabled = bool(data.get("enabled", True))
                client.storage.set_plugin_state(pid, enabled)
                client.storage.log_audit("workspace", "toggle_plugin", pid, "enabled" if enabled else "disabled")
                states = client.storage.get_plugin_states()
                plugins = client.plugins.list_plugins()
                for p in plugins:
                    if str(p["plugin_id"]) in states:
                        p["enabled"] = states[str(p["plugin_id"])]
                out = {"plugin_id": pid, "enabled": enabled, "plugins": plugins}
            elif op == "get_settings":
                out = {"settings": client.storage.get_settings()}
            elif op == "save_settings":
                saved = client.storage.save_settings(dict(data.get("settings", {})))
                client.storage.log_audit("workspace", "save_settings", str(saved.get("databaseUrl", "default")), "ok")
                out = {"settings": saved}
            elif op == "analytics":
                out = client.storage.get_analytics_summary()
            elif op == "list_audit_logs":
                out = {"logs": client.storage.list_audit_logs(limit=int(data.get("limit", 100)))}
            elif op == "list_jobs":
                out = {"jobs": client.storage.list_jobs(limit=int(data.get("limit", 100)))}
            elif op == "plan_bridge":
                tool_id = str(data.get("toolId", "ghidra"))
                target_path = str(data.get("targetPath", "./sample.bin"))
                out = client.bridges.plan_command(tool_id, target_path)
            elif op == "inspect_db_payload":
                out = client.db_inspector.inspect_any(
                    str(data.get("payload", "")),
                    target_name=str(data.get("targetName", "dump.sql")),
                )
            else:
                out = {"error": f"Unknown db_op '{op}'"}
            print(json.dumps(out, default=str))
            return 0
        finally:
            client.storage.close()

    if action == "hex":
        payload_text = str(data.get("payload", ""))
        target_name = str(data.get("targetName", "payload.bin"))
        out_hex = inspect_hex_and_entropy(payload_text.encode("utf-8", errors="ignore"), target_name=target_name)
        print(json.dumps(out_hex))
        return 0

    t0 = time.perf_counter()
    module_id = str(data.get("moduleId", "ai-intelligence"))
    target_name = str(data.get("targetName", "target.py"))
    payload = str(data.get("payload", ""))
    language = str(data.get("language", "Python 3.12 (httpx + Pydantic v2)"))

    if module_id == "binary-analysis":
        result = analyze_binary_dump(payload, target_name)
    elif module_id == "protocol-analysis":
        result = analyze_protocol_stream(payload, target_name)
    elif module_id == "cryptography":
        result = audit_crypto_ast(payload, target_name)
    elif module_id == "api-discovery":
        result = discover_python_api(payload, target_name)
    elif module_id == "sdk-generator":
        result = generate_python_sdk(payload, target_name, language=language)
    elif module_id in {"ml-analysis", "model-analysis"}:
        result = inspect_model_metadata(payload, target_name)
    elif module_id == "app-analysis":
        result = analyze_app_bundle(payload, target_name)
    elif module_id == "sandbox":
        result = analyze_in_sandbox(payload, target_name)
    else:
        result = disassemble_python_bytecode(payload, target_name, module_id=module_id)

    # Record telemetry job + audit log in configured database if persistent DB requested
    if data.get("recordJob"):
        dur = round((time.perf_counter() - t0) * 1000.0, 2)
        c = REAPay(database_url=db_url)
        try:
            c.storage.record_job(None, module_id, "completed", {"target": target_name}, duration_ms=dur)
            c.storage.log_audit("python-engine", f"analyze:{module_id}", target_name, "completed")
        finally:
            c.storage.close()

    print(json.dumps(result))
    return 0


def _inspect_uploaded_file(client: REAPay, file_path: Path, module_id: str) -> dict[str, Any]:
    """Inspect a real uploaded file on disk and normalize output to REAPay Workbench schema."""
    suffix = file_path.suffix.lower()
    name = file_path.name

    # Auto-route by format or module
    if suffix == ".asar":
        info = client.app_analysis.asar.inspect(file_path)
        return {
            "engine": "REAPay Electron ASAR Unpacker",
            "summary": f"Parsed ASAR archive {name}: {info['file_count']} files (package={info.get('package_name') or 'unknown'}).",
            "findings": [
                {"severity": "info", "title": f"Indexed {info['file_count']} ASAR Files", "detail": f"JS files: {', '.join(info['javascript_files'][:6]) or 'none'}"},
                {"severity": "info", "title": f"Payload Offset: {info['payload_offset']} bytes", "detail": f"Main entrypoint: {info.get('package_main') or 'N/A'}"},
            ],
            "artifactLabel": "Recovered ASAR Manifest & Entries",
            "artifact": json.dumps(info, indent=2),
            "pythonScript": f"from reapay import REAPay\n\nclient = REAPay()\nprint(client.app_analysis.asar.inspect({name!r}))\n",
        }

    if suffix in {".apk", ".jar", ".ipa", ".vsix", ".zip"}:
        info = client.app_analysis.apk.inspect(file_path)
        return {
            "engine": "REAPay Android APK / Archive Inspector",
            "summary": f"Inspected {info['format']} container {name}: {info['entry_count']} entries, {len(info['dex_files'])} DEX files, {len(info['discovered_urls'])} URLs.",
            "findings": [
                {"severity": "info", "title": f"Native ABIs: {', '.join(info['native_abis']) or 'none'}", "detail": f"Permissions: {', '.join(info['permissions'][:5]) or 'none'}"},
                {"severity": "info", "title": f"Embedded Python: {info['embedded_python_detected']}", "detail": f"URLs: {', '.join(info['discovered_urls'][:4]) or 'none'}"},
            ],
            "artifactLabel": "Recovered APK/Archive Manifest (JSON)",
            "artifact": json.dumps(info, indent=2),
            "pythonScript": f"from reapay import REAPay\n\nclient = REAPay()\nprint(client.app_analysis.apk.inspect({name!r}))\n",
        }

    if suffix in {".sqlite", ".sqlite3", ".db", ".sql", ".csv", ".jsonl", ".ndjson"} or (
        suffix == ".json" and module_id in {"server-api", "database", "app-analysis"}
    ):
        info = client.db_inspector.inspect_any(file_path, target_name=name)
        return {
            "engine": f"REAPay Universal Database Inspector ({info.get('dialect', info.get('format'))})",
            "summary": f"Inspected {name} ({info.get('format')}): {info.get('table_count', info.get('document_count', 0))} table(s)/record(s).",
            "findings": [
                {"severity": "info", "title": f"Format: {info.get('format')}", "detail": f"Dialect: {info.get('dialect', 'unknown')}"},
            ],
            "artifactLabel": "Recovered Database Schema (JSON)",
            "artifact": json.dumps(info, indent=2),
            "pythonScript": f"from reapay import REAPay\n\nclient = REAPay()\nprint(client.db_inspector.inspect_any({name!r}))\n",
        }

    if suffix in {".gguf", ".safetensors", ".onnx", ".tflite", ".pt", ".pth", ".pkl"}:
        rep = client.ai.inspect_model(file_path).to_dict()
        return {
            "engine": f"REAPay AI Model Inspector ({rep['format']})",
            "summary": f"Inspected {name} ({rep['format']}): arch={rep['architecture']}, quant={rep['quantization']}, params={rep['parameters']}.",
            "findings": rep.get("findings") or [{"severity": "info", "title": f"Model Format: {rep['format']}", "detail": f"SHA-256: {rep['sha256'][:16]}..."}],
            "artifactLabel": "Model Inspection Report (JSON)",
            "artifact": json.dumps(rep, indent=2),
            "pythonScript": f"from reapay import REAPay\n\nclient = REAPay()\nprint(client.ai.inspect_model({name!r}).to_dict())\n",
        }

    if suffix in {".pcap", ".pcapng"}:
        rep = client.protocol.analyze(file_path).to_dict()
        return {
            "engine": f"REAPay Protocol Dissector ({rep['format']})",
            "summary": f"Dissected {name}: {rep['packet_count']} packet(s), protocols={', '.join(rep['detected_protocols']) or 'raw'}.",
            "findings": rep.get("findings") or [{"severity": "info", "title": f"Packets: {rep['packet_count']}", "detail": f"Protocols: {', '.join(rep['detected_protocols']) or 'none'}"}],
            "artifactLabel": "PCAP Capture Report (JSON)",
            "artifact": json.dumps(rep, indent=2),
            "pythonScript": f"from reapay import REAPay\n\nclient = REAPay()\nprint(client.protocol.analyze({name!r}).to_dict())\n",
        }

    if suffix in {".exe", ".dll", ".so", ".dylib", ".wasm", ".bin", ".elf"}:
        rep = client.analyze(file_path).to_dict()
        sig = client.signatures.scan_file(file_path)
        dotnet_info: dict[str, Any] | None = None
        if suffix in {".exe", ".dll"}:
            try:
                dn = client.dotnet.inspect(file_path)
                if dn.get("is_dotnet"):
                    dotnet_info = dn
            except Exception:
                pass
        findings = list(rep.get("findings") or [])
        if dotnet_info:
            findings.append({"severity": "info", "title": f".NET CLR Assembly ({dotnet_info.get('clr_version', 'detected')})", "detail": f"Entry token: {dotnet_info.get('entry_point_token')}"})
        if sig["matches_found"] > 0:
            findings.append({"severity": "info", "title": f"Matched {sig['matches_found']} Signature Rule(s)", "detail": ", ".join(m["rule_id"] for m in sig["matches"])})
        return {
            "engine": f"REAPay Binary & Signature Engine ({rep['format']})",
            "summary": f"Analyzed {name}: format={rep['format']}, arch={rep['architecture']}, bitness={rep['bitness']}, {len(rep['sections'])} section(s).",
            "findings": findings or [{"severity": "info", "title": f"{rep['format']} Verified", "detail": f"SHA-256: {rep['sha256'][:16]}..."}],
            "artifactLabel": "Binary, .NET & Signature Report (JSON)",
            "artifact": json.dumps({"binary": rep, "signatures": sig, "dotnet": dotnet_info}, indent=2),
            "pythonScript": f"from reapay import REAPay\n\nclient = REAPay()\nprint(client.analyze({name!r}).to_dict())\n",
        }

    # Text / Python / OpenAPI fallback
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    if module_id == "cryptography":
        return audit_crypto_ast(text, name)
    if module_id == "api-discovery":
        return discover_python_api(text, name)
    if module_id == "sdk-generator":
        return generate_python_sdk(text, name)
    if module_id == "sandbox":
        return analyze_in_sandbox(text, name)
    return disassemble_python_bytecode(text, name, module_id=module_id)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reapay",
        description="REAPay — Reverse Engineer Anything. Reimagine Everything.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--db", default=None, help="Optional database URL (sqlite, postgresql, mysql, mssql, duckdb, mongodb, redis, json).")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("version", help="Print REAPay version.")
    sub.add_parser("doctor", help="Inspect Python runtime, adapters, databases, bridges, and sandbox status.")
    sub.add_parser("init", help="Initialize a REAPay workspace configuration.")

    p_analyze = sub.add_parser("analyze", help="Analyze a compiled binary or artifact.")
    p_analyze.add_argument("target", help="Path to ELF/PE/Mach-O/Wasm/APK file.")

    p_up = sub.add_parser("inspect-file", help="Inspect any uploaded file by format + module routing.")
    p_up.add_argument("target", help="Path to uploaded artifact.")
    p_up.add_argument("--module", default="binary-analysis", help="Module hint.")

    p_dotnet = sub.add_parser("inspect-dotnet", help="Inspect a .NET PE assembly CLR header and metadata streams.")
    p_dotnet.add_argument("target", help="Path to .NET .exe or .dll file.")

    p_asar = sub.add_parser("inspect-asar", help="Inspect an Electron/Chromium .asar archive.")
    p_asar.add_argument("target", help="Path to app.asar archive.")

    p_apk = sub.add_parser("inspect-apk", help="Inspect an Android APK, JAR, IPA, or VSIX archive.")
    p_apk.add_argument("target", help="Path to APK/ZIP archive.")

    p_sig = sub.add_parser("scan-signatures", help="Scan a binary or payload against REAPay signature rules.")
    p_sig.add_argument("target", help="Path to target file.")

    p_db_inspect = sub.add_parser("inspect-db", help="Inspect SQLite3, SQL dump, JSON/NDJSON, or CSV database artifacts.")
    p_db_inspect.add_argument("target", help="Path to database artifact.")

    p_db = sub.add_parser("db", help="Inspect database backends and generate multi-dialect DDL.")
    p_db.add_argument("action", choices=["status", "ddl", "analytics"], help="Database action.")
    p_db.add_argument("--dialect", default="postgresql", help="Target dialect for DDL generation.")

    p_mcp = sub.add_parser("mcp", help="Run Model Context Protocol (MCP) JSON-RPC 2.0 server.")
    p_mcp.add_argument("action", choices=["serve"], help="MCP action.")

    p_bridges = sub.add_parser("bridges", help="Check external decompiler bridge availability or plan commands.")
    p_bridges.add_argument("action", choices=["status", "plan"], help="Bridge action.")
    p_bridges.add_argument("--tool", default="ghidra", help="Bridge tool ID (ghidra, rizin, jadx, lldb, objdump, frida).")
    p_bridges.add_argument("--target", default="./sample.bin", help="Target path for command planning.")

    p_inspect = sub.add_parser("inspect", help="Inspect an AI model file (GGUF, Safetensors, PyTorch, ONNX).")
    p_inspect.add_argument("model", help="Path to model file.")

    p_api = sub.add_parser("extract-api", help="Extract API endpoints from Python source or OpenAPI JSON.")
    p_api.add_argument("target", help="Path to API source or OpenAPI JSON.")

    p_net = sub.add_parser("analyze-network", help="Inspect an authorized PCAP/PCAPNG capture.")
    p_net.add_argument("capture", help="Path to .pcap or .pcapng file.")

    p_crypto = sub.add_parser("inspect-crypto", help="Audit Python source for cryptographic weaknesses.")
    p_crypto.add_argument("target", help="Path to Python source file.")

    p_sdk = sub.add_parser("generate-sdk", help="Generate typed multi-language SDKs from OpenAPI JSON.")
    p_sdk.add_argument("schema", help="Path to OpenAPI JSON schema.")
    p_sdk.add_argument("--lang", default="python", help="Comma-separated languages (python,typescript,go,rust,java).")
    p_sdk.add_argument("--output", default="./generated", help="Output directory.")

    p_plugins = sub.add_parser("plugins", help="Manage REAPay plugins.")
    p_plugins.add_argument("action", choices=["list"], help="Plugin action.")

    p_sandbox = sub.add_parser("sandbox", help="Inspect sandbox isolation policy.")
    p_sandbox.add_argument("action", choices=["status"], help="Sandbox action.")

    p_sec = sub.add_parser("security-check", help="Run static crypto & pickle safety checks on a file.")
    p_sec.add_argument("target", help="Path to artifact.")

    return parser


def _emit(data: Any, as_json: bool) -> None:
    print(json.dumps(data, indent=2, default=str))


def cli_entrypoint(argv: list[str] | None = None) -> int:
    if argv is None and len(sys.argv) == 1 and not sys.stdin.isatty():
        return _handle_stdin_ipc()

    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    client = REAPay(database_url=args.db)

    try:
        if args.command == "version":
            _emit({"name": "REAPay", "version": __version__}, args.json)
            return 0
        if args.command == "doctor":
            _emit(client.doctor(), args.json)
            return 0
        if args.command == "init":
            cfg = {"framework": "REAPay", "version": __version__, "ai_provider": "deterministic-local"}
            _emit({"initialized": True, "config": cfg}, args.json)
            return 0
        if args.command == "mcp":
            if args.action == "serve":
                return serve_mcp_stdio(client=client)
        if args.command == "db":
            if args.action == "status":
                _emit(client.storage.status(), args.json)
            elif args.action == "ddl":
                _emit({"dialect": args.dialect, "ddl": DatabaseDialectManager.generate_ddl(args.dialect)}, args.json)
            elif args.action == "analytics":
                _emit(client.storage.get_analytics_summary(), args.json)
            return 0
        if args.command == "inspect-file":
            _emit(_inspect_uploaded_file(client, Path(args.target), args.module), args.json)
            return 0
        if args.command == "analyze":
            _emit(client.analyze(args.target).to_dict(), args.json)
            return 0
        if args.command == "inspect-dotnet":
            _emit(client.dotnet.inspect(args.target), args.json)
            return 0
        if args.command == "inspect-asar":
            _emit(client.app_analysis.asar.inspect(args.target), args.json)
            return 0
        if args.command == "inspect-apk":
            _emit(client.app_analysis.apk.inspect(args.target), args.json)
            return 0
        if args.command == "scan-signatures":
            _emit(client.signatures.scan_file(args.target), args.json)
            return 0
        if args.command == "inspect-db":
            _emit(client.db_inspector.inspect_any(args.target), args.json)
            return 0
        if args.command == "bridges":
            if args.action == "status":
                _emit(client.bridges.doctor(), args.json)
            else:
                _emit(client.bridges.plan_command(args.tool, args.target), args.json)
            return 0
        if args.command == "inspect":
            _emit(client.ai.inspect_model(args.model).to_dict(), args.json)
            return 0
        if args.command == "extract-api":
            ir = client.api.analyze(args.target)
            _emit(ir.to_openapi(), args.json)
            return 0
        if args.command == "analyze-network":
            _emit(client.protocol.analyze(args.capture).to_dict(), args.json)
            return 0
        if args.command == "inspect-crypto":
            findings = [f.to_dict() for f in client.crypto.inspect_file(args.target)]
            _emit({"target": args.target, "findings": findings}, args.json)
            return 0
        if args.command == "generate-sdk":
            langs = [l.strip() for l in args.lang.split(",") if l.strip()]
            written = client.codegen.generate(args.schema, languages=langs, output=args.output)
            _emit({"generated": written}, args.json)
            return 0
        if args.command == "plugins":
            _emit({"plugins": client.plugins.list_plugins()}, args.json)
            return 0
        if args.command == "sandbox":
            _emit(client.sandbox.status(), args.json)
            return 0
        if args.command == "security-check":
            p = Path(args.target)
            if p.suffix in {".pkl", ".pt", ".bin"}:
                rep = client.ai.inspect_model(p)
                _emit(rep.to_dict(), args.json)
            else:
                findings = [f.to_dict() for f in client.crypto.inspect_file(p)]
                _emit({"target": str(p), "findings": findings}, args.json)
            return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    finally:
        client.storage.close()

    return 0


def main() -> int:
    return cli_entrypoint()


if __name__ == "__main__":
    raise SystemExit(main())
