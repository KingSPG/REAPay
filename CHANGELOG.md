# Changelog

## [2.0.0] - 2026-12-17
### Added
- **Universal Any-Database Engine (`reapay.storage.universal`)**: Full persistent CRUD (`projects`, `analysis_jobs`, `audit_logs`, `plugin_states`, `app_settings`) via `SQLiteBackend` (WAL) and `JsonFileBackend`, plus driver-probing adapters and DDL generation across **9 dialects** (`sqlite`, `jsonfile`, `postgresql`, `mysql`, `mssql`, `duckdb`, `oracle`, `mongodb`, `redis`).
- **Forensic Database Inspector (`reapay.storage.inspector`)**: Read-only SQLite3 inspection, multi-dialect SQL dump parser (`PostgreSQL`, `MySQL`, `MSSQL`, `Oracle`, `SQLite`) with secret redaction, and `JSON`/`NDJSON`/`CSV` document store analyzer.
- **Clean-Room Binary & App Analyzers**:
  - Electron `.asar` archive parser & traversal-safe unpacker (`AsarInspector`)
  - Android `.apk` / `.dex` / `.jar` / `.ipa` / `.vsix` container inspector (`AndroidPackageInspector`)
  - PE `.NET` CLR header & `BSJB` `#Strings` metadata inspector (`DotNetInspector`)
  - Pure-Python signature scanner (`SignatureEngine`: UPX, PyInstaller, `PyInit_`, AES markers)
  - 16-byte Hex Dump, 4-zone Shannon Entropy profiler & IOC/string extractor (`hex_inspector`)
  - External decompiler bridge registry & command planner (`ghidra`, `rizin`, `jadx`, `lldb`, `objdump`, `frida`)
- **JSON-RPC 2.0 MCP STDIO Server (`reapay mcp serve`)**: 13 registered reverse-engineering, database, and codegen tools.
- **Full-Stack Web Workbench**: Browser file upload (`POST /api/python-upload`), live OS/DB telemetry, Audit & Job History trail, `.md`/`.json`/`.py` report exports, multi-DB matrix & DDL generator, and English/Bengali UI.
- **Open-Source GitHub Package**: Comprehensive `README.md`, `CONTRIBUTING.md`, PR template, and issue templates.
