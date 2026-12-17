"""Comprehensive A-to-Z Python E2E verification across all REAPay modules, CLI commands, and IPC handlers."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from reapay import REAPay
from reapay.ai_infrastructure import ModelRegistryEntry
from reapay.core.models import PluginManifest
from reapay.downloader.manager import SSRFBlockedError


def _make_minimal_elf() -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 1  # little-endian
    header[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", header, 16, 2, 0x3E, 1, 0x401000, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    return bytes(header) + b"PyInit_reapay_test\x00AES-256-GCM\x00"


def _make_minimal_gguf() -> bytes:
    # GGUF v3 header with 0 tensors, 0 kv pairs
    return b"GGUF" + struct.pack("<IQQ", 3, 0, 0)


def _make_minimal_pcap() -> bytes:
    # Standard little-endian PCAP global header + 1 HTTP/1.1 Ethernet/IPv4/TCP-like payload packet
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt = b"GET /v1/health HTTP/1.1\r\nHost: api.reapay.local\r\n\r\n"
    ph = struct.pack("<IIII", 1700000000, 0, len(pkt), len(pkt))
    return gh + ph + pkt


class TestREAPayFullE2E(unittest.TestCase):
    def test_all_core_engines_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "reapay_test.db"

            client = REAPay()
            self.assertEqual(client.doctor()["version"], "2.0.0")

            # 1. Intelligence Gateway + Caching
            r1 = client.intelligence.infer("Inspect sample ELF target")
            r2 = client.intelligence.infer("Inspect sample ELF target")
            self.assertTrue(r2.cached)
            self.assertIn("RIE", r1.text)

            # 2. Binary Engine
            elf_file = root / "sample.so"
            elf_file.write_bytes(_make_minimal_elf())
            bin_rep = client.analyze(elf_file)
            self.assertEqual(bin_rep.format, "ELF64")

            # 3. AI Reverse Engine (GGUF)
            gguf_file = root / "mini.gguf"
            gguf_file.write_bytes(_make_minimal_gguf())
            model_rep = client.ai.inspect_model(gguf_file)
            self.assertEqual(model_rep.format, "GGUF")

            # 4. Agent Reverse Engine
            mcp_rep = client.agents.analyze_mcp_manifest(
                {"name": "demo", "tools": [{"name": "scan_bin", "description": "scan"}]}
            )
            self.assertEqual(mcp_rep["tool_count"], 1)

            # 5. API Discovery + Multi-Language Codegen
            api_src = root / "svc.py"
            api_src.write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/health')\n"
                "def health(): return {'ok': True}\n"
                "@app.post('/scan')\n"
                "def scan(): return {'status': 'done'}\n",
                encoding="utf-8",
            )
            ir = client.api.analyze(api_src)
            self.assertEqual(len(ir.endpoints), 2)
            generated = client.codegen.generate(
                ir,
                languages=["python", "typescript", "go", "rust", "java"],
                output=root / "sdks",
            )
            self.assertEqual(len(generated), 5)

            # 6. Protocol Engine
            pcap_file = root / "trace.pcap"
            pcap_file.write_bytes(_make_minimal_pcap())
            proto_rep = client.protocol.analyze(pcap_file)
            self.assertGreaterEqual(proto_rep.packet_count, 1)

            # 7. Crypto Audit Engine
            crypto_src = root / "weak.py"
            crypto_src.write_text("from Crypto.Cipher import AES\nKEY='hardcoded'\nc = AES.new(KEY, AES.MODE_ECB)\n", encoding="utf-8")
            crypto_issues = client.crypto.inspect_file(crypto_src)
            self.assertGreaterEqual(len(crypto_issues), 2)

            # 8. ML Engine
            sim = client.ml.binary_similarity(b"ABCD1234", b"ABCD1235")
            self.assertGreater(float(sim["similarity_score"]), 0.9)
            anom = client.ml.anomaly_score([10.0, 10.1, 9.9, 10.0, 10.2, 9.8, 10.0, 10.1, 9.9, 10.0, 99.0])
            self.assertEqual(len(anom["anomalies"]), 1)

            # 9. App Analysis Engine
            app_dir = root / "demo_app"
            app_dir.mkdir()
            (app_dir / "package.json").write_text('{"dependencies": {"react": "^19.0.0"}}', encoding="utf-8")
            app_rep = client.app_analysis.analyze_directory(app_dir)
            self.assertIn("React", app_rep["frameworks"])

            # 10. AI Infrastructure Registry & VRAM Sizing
            client.ai_infrastructure.register(
                ModelRegistryEntry("llama-8b", "llama", 8.0, "Q4_K_M", "llama.cpp")
            )
            self.assertEqual(len(client.ai_infrastructure.list_models()), 1)
            self.assertGreater(client.ai_infrastructure.estimate_vram_gb(8.0, "Q4_K_M"), 4.0)

            # 11. Downloader SSRF Guard
            with self.assertRaises(SSRFBlockedError):
                client.downloader.validate_url("http://127.0.0.1/secret")
            with self.assertRaises(SSRFBlockedError):
                client.downloader.validate_url("http://169.254.169.254/latest/meta-data/")

            # 12. Sandbox & Plugins & Storage
            spec = client.sandbox.build_container_spec("sample.py", ["python3", "sample.py"])
            self.assertEqual(spec["network_mode"], "none")
            client.plugins.register(
                PluginManifest("custom.test", "Custom Test", "1.0.0", "E2E test plugin")
            )
            self.assertIsNotNone(client.plugins.get("custom.test"))
            from reapay.storage import StorageRepository

            repo = StorageRepository(db_path)
            repo.log_audit("e2e", "verify", "all", "passed")
            self.assertEqual(len(repo.list_audit_logs()), 1)
            repo.close()

    def test_all_cli_commands_and_10_ipc_modules(self) -> None:
        env = dict(os.environ)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            elf_path = root / "test.so"
            elf_path.write_bytes(_make_minimal_elf())
            gguf_path = root / "test.gguf"
            gguf_path.write_bytes(_make_minimal_gguf())
            pcap_path = root / "test.pcap"
            pcap_path.write_bytes(_make_minimal_pcap())
            crypto_path = root / "crypto.py"
            crypto_path.write_text("import hashlib\nh = hashlib.md5(b'abc')\n", encoding="utf-8")
            openapi_path = root / "openapi.json"
            openapi_path.write_text(
                json.dumps({
                    "openapi": "3.1.0",
                    "info": {"title": "TestAPI", "version": "1.0.0"},
                    "paths": {"/ping": {"get": {"operationId": "ping"}}},
                }),
                encoding="utf-8",
            )

            cli_invocations = [
                ["version"],
                ["doctor"],
                ["init"],
                ["analyze", str(elf_path)],
                ["inspect", str(gguf_path)],
                ["extract-api", str(openapi_path)],
                ["analyze-network", str(pcap_path)],
                ["inspect-crypto", str(crypto_path)],
                ["generate-sdk", str(openapi_path), "--lang", "python,typescript", "--output", str(root / "out_sdk")],
                ["plugins", "list"],
                ["sandbox", "status"],
                ["security-check", str(crypto_path)],
            ]
            for args in cli_invocations:
                proc = subprocess.run(
                    [sys.executable, "-m", "reapay", *args],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=True,
                )
                parsed = json.loads(proc.stdout)
                self.assertIsInstance(parsed, dict)

            ipc_cases = [
                ("ai-intelligence", "router.py", "def route(): return 1", "Python 3.12 (httpx + Pydantic v2)"),
                ("ai-reverse-engineering", "agent.py", "def my_tool(): pass", "Python 3.12 (httpx + Pydantic v2)"),
                ("binary-analysis", "core.so", "ELF64 PyInit_core AES-256 0x401080", "Python 3.12 (httpx + Pydantic v2)"),
                ("api-discovery", "api.py", "GET /v1/models -> list_models\nPOST /v1/run -> run", "Python 3.12 (httpx + Pydantic v2)"),
                ("protocol-analysis", "stream.pcap", "HTTP/2 stream=3 Protobuf field 1 (varint)=42", "Python 3.12 (httpx + Pydantic v2)"),
                ("cryptography", "auth.py", "KEY = '1234'\nc = AES.new(KEY, AES.MODE_ECB)", "Python 3.12 (httpx + Pydantic v2)"),
                ("ml-analysis", "llama.gguf", "Layers: 32 | Quantization: Q4_K_M | 8.0B", "Python 3.12 (httpx + Pydantic v2)"),
                ("app-analysis", "app.apk", 'package="io.reapay.app" Chaquopy https://api.test/v1', "Python 3.12 (httpx + Pydantic v2)"),
                ("sdk-generator", "gw.openapi", "Base URL: https://api.gw.io\n- POST /charges -> create_charge", "TypeScript (fetch)"),
                ("sandbox", "evil.py", "import base64, zlib\nexec(zlib.decompress(base64.b64decode(b'aGVsbG8=')))", "Python 3.12 (httpx + Pydantic v2)"),
            ]
            for mod_id, target, payload, lang in ipc_cases:
                proc = subprocess.run(
                    [sys.executable, "-m", "reapay.cli"],
                    input=json.dumps({
                        "moduleId": mod_id,
                        "targetName": target,
                        "payload": payload,
                        "language": lang,
                    }),
                    capture_output=True,
                    text=True,
                    check=True,
                )
                out = json.loads(proc.stdout)
                self.assertIn("engine", out, msg=f"Missing engine for {mod_id}")
                self.assertIn("summary", out, msg=f"Missing summary for {mod_id}")
                self.assertIn("findings", out, msg=f"Missing findings for {mod_id}")
                self.assertIn("pythonScript", out, msg=f"Missing pythonScript for {mod_id}")
                if mod_id == "sdk-generator":
                    self.assertIn("export class REAPayClient", out["artifact"])


if __name__ == "__main__":
    unittest.main()
