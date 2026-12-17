import struct
import tempfile
import unittest
from pathlib import Path

import reapay
from reapay.core import Severity


def _build_synthetic_pcap_http() -> bytes:
    # Global PCAP header (LE, Ethernet linktype=1)
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth = b"\x00" * 12 + b"\x08\x00"
    # IPv4 (20 bytes, proto=6 TCP)
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = 6
    # TCP (20 bytes, data offset=5 -> 20 bytes)
    tcp = bytearray(20)
    tcp[12] = 0x50
    app = b"GET /v1/models HTTP/1.1\r\nHost: api.example.test\r\n\r\n"
    pkt = eth + bytes(ip) + bytes(tcp) + app
    phdr = struct.pack("<IIII", 1700000000, 123456, len(pkt), len(pkt))
    return ghdr + phdr + pkt


class TestProtocolCryptoAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.client = reapay.REAPay()

    def test_pcap_dissection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "traffic.pcap"
            pcap.write_bytes(_build_synthetic_pcap_http())
            rep = self.client.protocol.analyze(pcap)
            self.assertEqual(rep.format, "PCAP")
            self.assertEqual(rep.packet_count, 1)
            self.assertIn("HTTP/1.1", rep.detected_protocols)

    def test_api_ast_discovery_and_redaction(self) -> None:
        src = (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/v1/health')\n"
            "def health():\n    return {'ok': True}\n"
            "@app.post('/v1/analyze')\n"
            "async def analyze_item():\n    return {'status': 'done'}\n"
        )
        ir = self.client.api.from_python_source(src, title="TestService")
        self.assertEqual(len(ir.endpoints), 2)
        openapi = ir.to_openapi()
        self.assertIn("/v1/health", openapi["paths"])

        sanitized = self.client.api.sanitize_headers(
            {"Authorization": "Bearer supersecret123", "Content-Type": "application/json"}
        )
        self.assertEqual(sanitized["Authorization"], "[REDACTED]")
        self.assertEqual(sanitized["Content-Type"], "application/json")

    def test_crypto_ast_auditor(self) -> None:
        vuln_code = (
            "import hashlib, random\n"
            "API_KEY = 'sk-hardcodedsecretvalue12345'\n"
            "mode = AES.MODE_ECB\n"
            "h = hashlib.md5(b'data')\n"
            "r = random.randint(1, 100)\n"
        )
        findings = self.client.crypto.audit_python_source(vuln_code, "vuln.py")
        titles = " | ".join(f.title for f in findings)
        self.assertIn("CWE-798", titles)
        self.assertIn("CWE-327", titles)
        self.assertIn("CWE-328", titles)
        self.assertIn("CWE-338", titles)
        self.assertTrue(any(f.severity == Severity.CRITICAL for f in findings))

    def test_agents_ml_and_infrastructure(self) -> None:
        mcp = self.client.agents.analyze_mcp_manifest(
            {"name": "demo-mcp", "tools": [{"name": "inspect", "description": "Inspect file"}]}
        )
        self.assertEqual(mcp["tool_count"], 1)

        sim = self.client.ml.binary_similarity(b"ABCD" * 20, b"ABCD" * 20)
        self.assertEqual(sim["similarity_score"], 1.0)
        self.assertEqual(self.client.ai_infrastructure.estimate_vram_gb(8.0, "Q4_K_M"), 5.57)


if __name__ == "__main__":
    unittest.main()
