# REAPay Architecture Specification

## 1. Layered Modular Design

REAPay separates **deterministic parsing**, **evidence management**, **AI orchestration**, and **code generation** into independent, dependency-injected modules:

1. **Core Layer (`reapay.core`)**: Canonical dataclasses (`AnalysisReport`, `BinaryReport`, `ModelReport`, `APISpec`, `ProtocolReport`, `EvidenceRecord`), configuration (`REAPayConfig`), structured logging, and the unified facade `reapay.REAPay`.
2. **Deterministic Parsers (`reapay.binary`, `reapay.ai_reverse`, `reapay.protocol`, `reapay.crypto`, `reapay.api`)**: Pure-Python `struct`, `ast`, `dis`, and `pickletools` analyzers that inspect headers, tensors, opcodes, PCAP frames, and route decorators without executing untrusted code. Optional heavy adapters (Capstone, LIEF, Ghidra, angr, Scapy, PyTorch) plug in cleanly when available.
3. **REAPay Intelligence Engine (`reapay.intelligence`)**: Unified model gateway routing synthesis, summarization, and reasoning requests across pluggable provider adapters with caching, token tracking, retries, and fallback policies.
4. **ML & App Analysis (`reapay.ml`, `reapay.agents`, `reapay.app_analysis`, `reapay.ai_infrastructure`)**: Statistical similarity/anomaly scoring, MCP/agent tool-graph extraction, app dependency mapping, and VRAM/quantization sizing.
5. **Normalized IR & SDK Codegen (`reapay.codegen`)**: Converts any discovered API/agent/protocol into `APISchemaIR` and emits compilable Python, TypeScript, Go, Rust, and Java packages.
6. **Security & Runtime (`reapay.sandbox`, `reapay.downloader`, `reapay.plugins`, `reapay.storage`, `reapay.server`)**: SSRF-protected artifact acquisition, container/seccomp sandbox policies, permission-checked plugin registry, SQL/PostgreSQL persistence models, and FastAPI/MCP server endpoints.
