import ast
import json
import tempfile
import unittest
from pathlib import Path

import reapay
from reapay.cli import cli_entrypoint
from reapay.downloader import SSRFBlockedError


class TestCodegenSecurityAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.client = reapay.REAPay()

    def test_multilang_sdk_generation_and_python_compile(self) -> None:
        openapi_spec = {
            "openapi": "3.1.0",
            "info": {"title": "PaymentsTest", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.test"}],
            "paths": {
                "/v1/charges": {
                    "post": {"operationId": "create_charge", "summary": "Create charge"}
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            schema_file = Path(tmp) / "openapi.json"
            schema_file.write_text(json.dumps(openapi_spec), encoding="utf-8")
            out_dir = Path(tmp) / "generated"

            written = self.client.codegen.generate(
                schema=schema_file,
                languages=["python", "typescript", "go", "rust", "java"],
                output=out_dir,
            )
            self.assertIn("python", written)
            self.assertIn("typescript", written)
            self.assertIn("go", written)
            self.assertIn("rust", written)
            self.assertIn("java", written)

            py_client = (out_dir / "python" / "client.py").read_text(encoding="utf-8")
            ast.parse(py_client)
            compile(py_client, "client.py", "exec")
            self.assertIn("def create_charge", py_client)

    def test_downloader_ssrf_and_local_import(self) -> None:
        for bad_url in [
            "http://127.0.0.1:8080/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "file:///etc/passwd",
        ]:
            with self.assertRaises(SSRFBlockedError):
                self.client.downloader.validate_url(bad_url)

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "artifact.bin"
            src.write_bytes(b"reapay-safe-payload")
            res = self.client.downloader.import_local(src, Path(tmp) / "vault")
            self.assertFalse(res["executed"])
            self.assertEqual(len(res["sha256"]), 64)

    def test_sandbox_policy_and_intelligence_cache(self) -> None:
        spec = self.client.sandbox.build_container_spec("/tmp/in.bin", ["reapay", "analyze"])
        self.assertEqual(spec["network_mode"], "none")
        self.assertTrue(spec["read_only"])

        r1 = self.client.intelligence.infer("Analyze ELF header")
        r2 = self.client.intelligence.infer("Analyze ELF header")
        self.assertFalse(r1.cached)
        self.assertTrue(r2.cached)

    def test_storage_and_cli_commands(self) -> None:
        pid = self.client.storage.create_project("TestProj", "Automated test")
        self.client.storage.record_job(pid, "binary", "completed", {"ok": True})
        self.assertEqual(len(self.client.storage.list_projects()), 1)

        self.assertEqual(cli_entrypoint(["doctor"]), 0)
        self.assertEqual(cli_entrypoint(["version"]), 0)
        self.assertEqual(cli_entrypoint(["plugins", "list"]), 0)
        self.assertEqual(cli_entrypoint(["sandbox", "status"]), 0)


if __name__ == "__main__":
    unittest.main()
