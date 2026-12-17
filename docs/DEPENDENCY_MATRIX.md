# REAPay Dependency & License Matrix

| Component | Purpose | License | Activation Mode | Fallback if Absent |
| :--- | :--- | :--- | :--- | :--- |
| Python 3.11+ Stdlib | `struct`, `ast`, `dis`, `pickletools`, `ipaddress` | PSF-2.0 | Always active | Core baseline |
| `capstone` | Multi-arch disassembly | BSD-3-Clause | Optional (`[binary]`) | Pure-Python header/symbol/entropy parser |
| `lief` | ELF/PE/Mach-O mutation & deep parse | Apache-2.0 | Optional (`[binary]`) | Pure-Python `struct` ELF/PE/Mach-O parser |
| `safetensors` / `onnx` | Tensor & graph inspection | Apache-2.0 | Optional (`[ai]`) | Pure-Python Safetensors/GGUF/wire parser |
| `scapy` | Deep PCAP packet dissection | GPL-2.0 | Optional (`[network]`) | Pure-Python PCAP/PCAPNG `struct` dissector |
| `httpx` / `pydantic` | Generated async Python SDKs & gateway | BSD-3 / MIT | Optional (`[ai]`/`[server]`) | Stdlib `urllib` & `dataclasses` mode |
| `fastapi` / `sqlalchemy` | REST API, MCP & PostgreSQL ORM | MIT | Optional (`[server]`) | Schema/route manifest & SQLite repository |
| `pytest` / `hypothesis` | Automated & property-based testing | MIT / MPL-2.0 | Dev (`[dev]`) | Stdlib `unittest` runner |

All GPL-licensed optional adapters (`scapy`, `radare2`) remain strictly optional runtime adapters and are never bundled into the Apache-2.0 core distribution.
