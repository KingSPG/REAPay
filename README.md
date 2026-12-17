<div align="center">

# REAPay

### **Reverse Engineer Anything. Reimagine Everything.**

**A modular, pure-Python reverse engineering, AI model inspection, binary & protocol analysis, multi-language SDK generation, and universal multi-database intelligence framework — complete with a JSON-RPC 2.0 MCP server and a modern full-stack web workbench.**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-2EA44F?style=for-the-badge)](LICENSE)
[![MCP JSON-RPC 2.0](https://img.shields.io/badge/MCP_Server-13_Tools-0EA5E9?style=for-the-badge)](#model-context-protocol-mcp-server)
[![Universal DB](https://img.shields.io/badge/Databases-9_Backends-6366F1?style=for-the-badge)](#universal-any-database-engine)
[![Zero Required Native Deps](https://img.shields.io/badge/Core-Pure_Python_Stdlib-10B981?style=for-the-badge)](#architecture-overview)

[Quickstart](#-quickstart) • [Facilities & Modules](#-complete-facilities--capabilities) • [Universal Database](#-universal-any-database-engine) • [MCP Server](#-model-context-protocol-mcp-server) • [CLI Reference](#-cli-reference) • [Web Console](#-full-stack-web-workbench) • [Contributing](CONTRIBUTING.md)

</div>

---

## Overview

**REAPay (`v2.0.0`)** unifies deterministic static reverse-engineering parsers, AI-assisted technical reasoning, multi-language SDK code generation, and universal database persistence under a single consistent Python API, CLI, Model Context Protocol (MCP) STDIO server, and interactive Web Console.

All core reverse-engineering parsers run in **pure Python (`>=3.11`) with zero mandatory binary dependencies**, meaning REAPay executes cleanly out of the box in air-gapped, containerized, or minimal environments while optionally integrating with `objdump`, `ghidra`, `rizin`, `jadx`, `lldb`, `frida`, and external SQL/NoSQL database drivers.

> **Authorized Use Only:** REAPay is built strictly for authorized software analysis, security auditing, AI model safety inspection, interoperability engineering, and research. See [SECURITY.md](SECURITY.md) for hardcoded safety guarantees.

---

## Architecture Overview

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                     REAPay Full-Stack Web Console (React + Vite)             │
│   10 Module Workbenches • File Upload • Hex/Entropy • DB Inspector • AI Chat │
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │ HTTP / JSON IPC
┌──────────────────────────────────────▼───────────────────────────────────────┐
│                 Express Bridge & AI Gateway (server.ts / FastAPI)            │
│    Live OS Telemetry • File Temp Staging • Gemini 4 AI Assistant & Analysis  │
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │
┌──────────────────────────────────────▼───────────────────────────────────────┐
│                        REAPay Python Core (`reapay`)                         │
│  ┌───────────────┐  ┌────────────────┐  ┌───────────────┐  ┌──────────────┐  │
│  │ Binary & .NET │  │ ASAR/APK/Model │  │ Crypto/API/   │  │ Codegen IR & │  │
│  │ Hex & Entropy │  │ & Signatures   │  │ PCAP AST      │  │ Decompilers  │  │
│  └───────────────┘  └────────────────┘  └───────────────┘  └──────────────┘  │
├──────────────────────────────────────────────────────────────────────────────┤
│   JSON-RPC 2.0 MCP STDIO Server (`reapay mcp serve` — 13 Registered Tools)   │
├──────────────────────────────────────────────────────────────────────────────┤
│      Universal Any-Database Engine (9 SQL/NoSQL Dialects + Audit Trail)      │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## Complete Facilities & Capabilities

### 1. Binary, Firmware, .NET & Hex Reverse Engineering (`reapay.binary`, `reapay.signatures`)

| Facility | Details |
| :--- | :--- |
| **Native Executable Parsers** | Deterministic pure-Python parsing of **ELF32 / ELF64**, **PE32 / PE32+**, **Mach-O**, and **WebAssembly (Wasm)** headers, architectures, sections, entrypoints, and SHA-256 hashes. |
| **.NET CLR Inspector (`DotNetInspector`)** | Extracts `IMAGE_COR20_HEADER` flags, CLR runtime version, entry-point token, `BSJB` metadata streams, and `#Strings` heap identifiers from `.exe` and `.dll` assemblies without executing them. |
| **Hex Dump & 4-Zone Shannon Entropy (`hex_inspector`)** | Generates 16-byte canonical hex+ASCII previews, splits payloads into 4 regions (`Q1`–`Q4`) to detect packed/encrypted sections (`>= 7.1` bits/byte), and extracts ASCII/UTF-16 strings, URLs, IPv4 addresses, and secret hints. |
| **Signature Scanner (`SignatureEngine`)** | Scans files and byte buffers for **UPX**, **PyInstaller**, **`PyInit_` Python C-extensions**, **AES S-Box / cipher markers**, and obfuscation indicators, plus extensible `SignatureRule` registration. |
| **External Decompiler Bridges (`DecompilerBridgeRegistry`)** | Probes host availability and plans reproducible headless commands for **Ghidra**, **Rizin / Radare2**, **JADX**, **LLDB**, **GNU `objdump`**, and **Frida** (never fabricating output if a tool is absent). |

---

### 2. AI Model Inspection & Safe Intelligence (`reapay.ai_reverse`, `reapay.intelligence`)

| Facility | Details |
| :--- | :--- |
| **Zero-Execution Weight Inspection** | Inspects **GGUF**, **Safetensors**, **ONNX**, **PyTorch (`.pt`/`.pth`/`.pkl`)**, and **TFLite** headers, tensor counts, architectures, and quantization schemes without deserializing or running untrusted weights. |
| **Pickle Opcode Security Guard** | Uses Python's stdlib `pickletools.genops` to flag dangerous opcodes (`GLOBAL`, `REDUCE`, `STACK_GLOBAL`, `BUILD`, `NEWOBJ`) inside model checkpoints instead of calling `pickle.loads`. |
| **Pluggable AI Provider Gateway** | Standardized adapter architecture supporting **OpenAI-compatible**, **Anthropic-compatible**, **Google Gemini**, **Hugging Face**, **Ollama**, **vLLM**, **llama.cpp**, **ONNX Runtime**, and **deterministic-local** engines. |
| **ML & AI Infrastructure Analysis** | Inspects dataset artifacts, agent workflows, prompt/tool schemas, and containerized deployment configurations (`reapay.ml`, `reapay.agents`, `reapay.ai_infrastructure`). |

---

### 3. Application Bundles, API Discovery, Protocol & Cryptography (`reapay.app_analysis`, `reapay.api`, `reapay.protocol`, `reapay.crypto`)

| Facility | Details |
| :--- | :--- |
| **Electron `.asar` Unpacker (`AsarInspector`)** | Pure-Python Chromium Pickle framing parser for Electron `app.asar` archives — extracts file trees, JS entrypoints, `package.json` metadata, and unpacks entries with path-traversal protection. |
| **Mobile & Package Archive Inspector (`AndroidPackageInspector`)** | Inspects **Android `.apk`**, **`.jar`**, **`.ipa`**, **`.vsix`**, and **`.zip`** bundles — reads `classes*.dex` headers, native ABIs, permissions, embedded Python runtimes (e.g., Chaquopy), and discovered URLs. |
| **API AST & OpenAPI Discovery** | Parses Python **FastAPI / Flask** AST route decorators and OpenAPI specifications into normalized `APISchemaIR` while automatically redacting `Authorization`, `Cookie`, and API key headers. |
| **Network Protocol Dissector** | Parses **PCAP / PCAPNG** captures (`Ethernet`, `IPv4`, `TCP`, `UDP`, `HTTP`, `TLS`, `Protobuf` wire hints) and detects cleartext risks or proprietary frame boundaries. |
| **Cryptography AST Auditor** | Detects weak symmetric ciphers (**ECB**, **DES**, **RC4**), legacy hashes (**MD5**, **SHA-1**), hardcoded key literals, and insecure randomness across Python source trees. |

---

### 4. Multi-Language SDK Generator (`reapay.codegen`)

Converts any discovered API route set or OpenAPI schema (`APISchemaIR`) into typed, production-oriented client SDKs across **5 languages**:

- **Python 3.12+** (Async `httpx` + `Pydantic v2`, or sync `requests`)
- **TypeScript** (`fetch` typed client & interfaces)
- **Go** (`net/http` client package)
- **Rust** (`reqwest` + `serde` client)
- **Java** (`java.net.http.HttpClient`)

---

## Universal Any-Database Engine

REAPay supports **9 database backends** through `UniversalStorageRepository` and `DatabaseDialectManager`, plus a read-only forensic `DatabaseInspector`:

| Engine | Dialect Key | Persistence / DDL | Built-in or Driver |
| :--- | :--- | :--- | :--- |
| **SQLite 3 (WAL Mode)** | `sqlite` | Active CRUD + DDL | Built-in (`sqlite3` stdlib) |
| **JSON Document Store** | `jsonfile` | Active CRUD + Schema | Built-in (`json` stdlib) |
| **PostgreSQL** | `postgresql` | Adapter (`JSONB` DDL) | `psycopg`, `psycopg2`, `asyncpg` |
| **MySQL / MariaDB** | `mysql` | Adapter (`InnoDB` DDL) | `pymysql`, `mysql.connector` |
| **Microsoft SQL Server** | `mssql` | Adapter (`NVARCHAR` DDL) | `pyodbc`, `pymssql` |
| **DuckDB Analytical SQL** | `duckdb` | Adapter + DDL | `duckdb` |
| **Oracle Database** | `oracle` | Adapter + DDL | `oracledb` |
| **MongoDB / Document DB** | `mongodb` | Adapter + Index Spec | `pymongo` |
| **Redis Key-Value Store** | `redis` | Adapter + Keyspace Spec | `redis` |

**Database Facilities Included:**
- **Full Persistence Tables/Collections:** `projects`, `analysis_jobs`, `audit_logs`, `plugin_states`, and `app_settings`.
- **Multi-Dialect DDL Generator (`reapay db ddl --dialect <name>`):** Emits engine-accurate schemas for all 9 SQL and NoSQL backends.
- **Forensic Database Inspector (`DatabaseInspector.inspect_any`):** Auto-detects and inspects **SQLite 3** files (read-only URI mode), **PostgreSQL / MySQL / MSSQL / Oracle SQL dumps** (auto-masking secrets), **JSON**, **NDJSON**, and **CSV** files.

---

## Model Context Protocol (MCP) Server

Run REAPay as a pure-Python **JSON-RPC 2.0 STDIO MCP Server** to connect reverse-engineering capabilities directly to AI IDEs and agent orchestrators:

```bash
python3 -m reapay mcp serve
```

<details>
<summary><strong>View All 13 Registered MCP Tools</strong></summary>

| Tool Name | Purpose |
| :--- | :--- |
| `reapay_analyze_binary` | Inspect ELF, PE, Mach-O, and Wasm binary files |
| `reapay_inspect_dotnet` | Inspect .NET PE CLR headers and metadata `#Strings` |
| `reapay_inspect_asar` | Unpack/inspect Electron `.asar` archive indexes |
| `reapay_inspect_apk` | Inspect Android `.apk`, `.jar`, `.ipa`, or `.vsix` archives |
| `reapay_scan_signatures` | Scan binaries against packer/crypto/Python rules |
| `reapay_inspect_database` | Forensic read-only inspection of SQLite, SQL dumps, JSON, CSV |
| `reapay_database_status` | Probe readiness across all 9 supported database backends |
| `reapay_database_ddl` | Generate REAPay schema DDL for any SQL/NoSQL dialect |
| `reapay_inspect_model` | Zero-execution GGUF, Safetensors, ONNX, PyTorch inspection |
| `reapay_dissect_pcap` | Dissect PCAP/PCAPNG captures into protocols & findings |
| `reapay_audit_crypto` | Static AST audit of Python source for weak cryptography |
| `reapay_generate_sdk` | Generate Python, TS, Go, Rust, or Java SDKs from OpenAPI |
| `reapay_decompiler_bridges` | Detect and plan Ghidra, Rizin, JADX, LLDB, Objdump, Frida commands |

</details>

---

## Full-Stack Web Workbench

The included web console (`server.ts` + React 19 + Tailwind CSS + Vite) pairs the Python core with a rich analyst workspace:

- **10 Dedicated Module Workbenches** with sample payloads, live deterministic Python engine execution, and Gemini Deep AI Analysis.
- **Direct Browser File Upload (`POST /api/python-upload`)** supporting `.exe`, `.dll`, `.so`, `.elf`, `.apk`, `.asar`, `.gguf`, `.safetensors`, `.onnx`, `.sqlite`, `.sql`, `.pcap`, `.json`, `.csv`, and `.py`.
- **Hex Dump, 4-Zone Entropy Profiler & String Extractor** right inside the workbench.
- **Database-Backed Project Manager & Forensic Audit/Job Trail** with one-click **Markdown (`.md`)**, **JSON (`.json`)**, and **Python (`.py`)** exports.
- **Server, Multi-DB & Bridge Console** featuring the 9-engine driver matrix, multi-dialect DDL generator, SQL/NoSQL dump inspector, and decompiler command planner.
- **Live OS & DB Telemetry**, Command Palette (`Ctrl+K`), Dark/Light theme, and **English / বাংলা** UI localization.

---

## Quickstart

### 1. Python SDK

```python
from reapay import REAPay, DatabaseDialectManager

# Use :memory:, sqlite:///./data/reapay.db, json:///./store.json, postgresql://..., etc.
client = REAPay(ai_provider="deterministic-local", database_url="sqlite:///./data/reapay.db")

# Binary, .NET, ASAR, APK, AI Model & Database inspection
bin_report = client.analyze("./sample.elf")
model_report = client.ai.inspect_model("./llama.gguf")
asar_info = client.app_analysis.asar.inspect("./app.asar")
apk_info = client.app_analysis.apk.inspect("./mobile.apk")
db_info = client.db_inspector.inspect_any("./backup.sql")

# Generate PostgreSQL or MongoDB DDL
pg_ddl = DatabaseDialectManager.generate_ddl("postgresql")

# Generate typed multi-language SDKs
client.codegen.generate("./openapi.json", languages=["python", "typescript", "go"], output="./generated")
```

### 2. Local Development (Web Console + Python Core)

```bash
# 1. Clone repository
git clone https://github.com/<your-username>/reapay.git
cd reapay

# 2. Configure environment variables (optional)
cp .env.example .env
# Set GEMINI_API_KEY and/or REAPAY_DATABASE_URL as needed

# 3. Install frontend/bridge dependencies and start on port 3000
npm install
npm run dev
```

### 3. Docker Compose

```bash
docker compose up --build
```

---

## CLI Reference

```bash
python3 -m reapay --help
python3 -m reapay doctor                                  # Runtime, DB drivers, bridges & sandbox diagnostics
python3 -m reapay inspect-file ./target.apk               # Format-routed file inspection
python3 -m reapay analyze ./artifact.bin --json           # ELF/PE/Mach-O/Wasm header & section parser
python3 -m reapay inspect-dotnet ./Assembly.dll           # .NET CLR header & #Strings stream inspector
python3 -m reapay inspect-asar ./app.asar                 # Electron ASAR archive inspector
python3 -m reapay inspect-apk ./mobile.apk                # Android APK / DEX / IPA / JAR inspector
python3 -m reapay scan-signatures ./binary.exe            # UPX / PyInstaller / AES signature scan
python3 -m reapay inspect ./model.gguf --json             # Zero-execution AI model inspection
python3 -m reapay inspect-db ./dump.sql                   # SQLite3, SQL dump, JSON, NDJSON, or CSV inspection
python3 -m reapay db status                               # Check all 9 database backends
python3 -m reapay db ddl --dialect postgresql             # Generate multi-engine SQL/NoSQL schema DDL
python3 -m reapay bridges plan --tool ghidra --target ./fw.elf
python3 -m reapay generate-sdk ./openapi.json --lang python,go --output ./out
python3 -m reapay mcp serve                               # Start JSON-RPC 2.0 MCP STDIO server
```

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `REAPAY_DATABASE_URL` | `sqlite:///./data/reapay.db` | Database connection URL (`sqlite:///`, `json:///`, `postgresql://`, `mysql://`, `mssql://`, `duckdb:///`, `oracle://`, `mongodb://`, `redis://`). |
| `GEMINI_API_KEY` | *(optional)* | Enables Gemini-powered AI Assistant & Deep AI Analysis in the web console. Deterministic Python engines run offline without it. |
| `PORT` | `3000` | HTTP server listening port. |

---

## Verification & Tests

Run the Python unit & integration suite plus TypeScript verification:

```bash
# Run all Python unit & integration tests (21 tests)
python3 -m unittest discover -s tests -p "test_*.py" -v

# Verify TypeScript types & production bundle
npm run lint
npm run build

# Verify all live HTTP endpoints (while server is running on port 3000)
python3 tests/e2e/verify_live_server.py
```

---

## Repository Structure

```text
reapay/
├── reapay/                  # Installable Python 3.11+ package
│   ├── ai_reverse/          # GGUF, Safetensors, ONNX, PyTorch pickle guard
│   ├── app_analysis/        # Electron ASAR & Android APK/DEX/IPA/JAR inspectors
│   ├── binary/              # ELF/PE/Mach-O/Wasm, .NET CLR, Hex & Entropy profiler
│   ├── bridges/             # Ghidra, Rizin, JADX, LLDB, Objdump, Frida planners
│   ├── codegen/             # APISchemaIR -> Python/TS/Go/Rust/Java SDK generators
│   ├── crypto/              # AST cryptography & secret scanner
│   ├── protocol/            # PCAP/PCAPNG & protocol frame dissector
│   ├── server/              # FastAPI app & JSON-RPC 2.0 MCP STDIO server
│   ├── signatures/          # Pure-Python packer/crypto/Python signature engine
│   └── storage/             # 9-engine Universal Database & Forensic Inspector
├── src/                     # React 19 + Tailwind CSS v4 Workbench UI
├── server.ts                # Express API & Python IPC/CLI bridge
├── tests/                   # Unit tests & live HTTP E2E verifier
├── docs/                    # Architecture & specification documentation
├── pyproject.toml           # PEP 621 package configuration
├── Dockerfile               # Container build setup
└── LICENSE                  # Apache-2.0 License
```

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and review [SECURITY.md](SECURITY.md) before opening a pull request.

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for details.
