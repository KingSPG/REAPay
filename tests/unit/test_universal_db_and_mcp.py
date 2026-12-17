"""Unit and integration tests for REAPay Universal Multi-Database Engine, Forensic DB Inspector, MCP STDIO Server, and File Upload CLI."""

from __future__ import annotations

import io
import json
import sqlite3
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from reapay import DatabaseDialectManager, DatabaseInspector, REAPay, UniversalStorageRepository
from reapay.binary import inspect_hex_and_entropy
from reapay.cli import cli_entrypoint
from reapay.core.config import redact_database_url
from reapay.server.mcp_stdio import handle_jsonrpc_message, serve_mcp_stdio


class UniversalDatabaseAndMCPTests(unittest.TestCase):
    def test_hex_dump_shannon_entropy_and_ioc_strings(self) -> None:
        payload = (
            b"\x7fELF\x02\x01\x01\x00https://api.reapay.dev/v2/auth\x00"
            b"192.168.10.42\x00api_key=sk_test_12345\x00"
            + bytes(range(256))
        )
        rep = inspect_hex_and_entropy(payload, target_name="probe.bin")
        self.assertGreater(rep["overall_entropy"], 4.0)
        self.assertEqual(len(rep["entropy_regions"]), 4)
        self.assertIn("0x00000000:", rep["hex_preview"])
        self.assertIn("https://api.reapay.dev/v2/auth", rep["strings_summary"]["urls"])
        self.assertIn("192.168.10.42", rep["strings_summary"]["ip_addresses"])
        self.assertTrue(len(rep["strings_summary"]["sensitive_string_hints"]) >= 1)
    def test_all_9_dialects_ddl_and_resolution(self) -> None:
        expected_dialects = [
            "sqlite",
            "postgresql",
            "mysql",
            "mssql",
            "duckdb",
            "oracle",
            "mongodb",
            "redis",
            "jsonfile",
        ]
        for dialect in expected_dialects:
            ddl = DatabaseDialectManager.generate_ddl(dialect)
            self.assertTrue(len(ddl) > 40, f"Empty DDL for {dialect}")

        self.assertEqual(DatabaseDialectManager.resolve_dialect("postgresql://u:p@db:5432/reapay"), "postgresql")
        self.assertEqual(DatabaseDialectManager.resolve_dialect("mysql://u:p@db:3306/reapay"), "mysql")
        self.assertEqual(DatabaseDialectManager.resolve_dialect("mariadb://u:p@db:3306/reapay"), "mysql")
        self.assertEqual(DatabaseDialectManager.resolve_dialect("mssql://u:p@db:1433/reapay"), "mssql")
        self.assertEqual(DatabaseDialectManager.resolve_dialect("mongodb+srv://u:p@cluster/db"), "mongodb")
        self.assertEqual(DatabaseDialectManager.resolve_dialect("rediss://:secret@cache:6379/0"), "redis")
        self.assertEqual(DatabaseDialectManager.resolve_dialect("json:///./store.json"), "jsonfile")
        self.assertIn("***", redact_database_url("postgresql://admin:supersecret@db.internal:5432/reapay"))
        self.assertNotIn("supersecret", redact_database_url("postgresql://admin:supersecret@db.internal:5432/reapay"))

        status = DatabaseDialectManager.detect_driver_availability()
        self.assertEqual(status["supported_count"], 9)
        self.assertEqual(status["active_dialect"], "sqlite")

    def test_crud_on_both_sqlite_file_and_jsonfile_backends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sqlite_url = f"sqlite:///{Path(tmp) / 'test.db'}"
            json_url = f"json:///{Path(tmp) / 'test_store.json'}"

            for url in (sqlite_url, json_url):
                repo = UniversalStorageRepository(url)
                try:
                    pid = repo.upsert_project(
                        {
                            "id": "p-101",
                            "title": "Firmware Audit",
                            "subtitle": "ARM64 bootloader",
                            "moduleId": "binary-analysis",
                            "status": "Completed",
                        }
                    )
                    self.assertEqual(pid, "p-101")
                    projects = repo.list_projects()
                    self.assertEqual(len(projects), 1)
                    self.assertEqual(projects[0]["title"], "Firmware Audit")

                    repo.record_job(pid, "binary-analysis", "completed", {"sections": 4}, duration_ms=18.5)
                    repo.log_audit("analyst", "inspect", "boot.bin", "ok")
                    repo.set_plugin_state("reapay-ghidra-bridge", False)
                    repo.save_settings({"sandboxMemoryMb": 1024, "databaseUrl": url})

                    self.assertEqual(len(repo.list_jobs()), 1)
                    self.assertEqual(len(repo.list_audit_logs()), 1)
                    self.assertFalse(repo.get_plugin_states()["reapay-ghidra-bridge"])
                    self.assertEqual(repo.get_settings()["sandboxMemoryMb"], 1024)

                    summary = repo.get_analytics_summary()
                    self.assertEqual(summary["project_count"], 1)
                    self.assertEqual(summary["job_count"], 1)
                    self.assertEqual(summary["success_rate"], 100.0)

                    self.assertTrue(repo.delete_project("p-101"))
                    self.assertEqual(len(repo.list_projects()), 0)
                finally:
                    repo.close()

    def test_forensic_inspector_sql_dumps_and_document_stores(self) -> None:
        inspector = DatabaseInspector()

        pg_dump = """
        -- PostgreSQL database dump
        CREATE TABLE accounts (
            id SERIAL PRIMARY KEY,
            email TEXT NOT NULL,
            api_token TEXT NOT NULL
        );
        INSERT INTO accounts (email, api_token) VALUES ('ops@reapay.io', 'secret_tok_999');
        """
        pg_report = inspector.inspect_sql_dump(pg_dump, target_name="pg_backup.sql")
        self.assertEqual(pg_report["dialect"], "postgresql")
        self.assertEqual(pg_report["table_count"], 1)
        self.assertEqual(pg_report["tables"][0]["name"], "accounts")
        self.assertEqual(pg_report["insert_statements"], 1)
        col_names = [c["name"] for c in pg_report["tables"][0]["columns"]]
        self.assertIn("api_token", col_names)

        csv_data = "id,username,password\n1,alice,hunter2\n2,bob,pass123\n"
        csv_report = inspector.inspect_document_store(csv_data, target_name="users.csv")
        self.assertEqual(csv_report["format"], "CSV")
        self.assertEqual(csv_report["document_count"], 2)
        self.assertIn("password", csv_report["inferred_fields"])

        json_data = json.dumps([{"id": 1, "secret_key": "sk_live_abc", "role": "admin"}])
        json_report = inspector.inspect_document_store(json_data, target_name="export.json")
        self.assertEqual(json_report["format"], "JSON")
        self.assertEqual(json_report["document_count"], 1)
        self.assertIn("secret_key", json_report["inferred_fields"])

    def test_mcp_jsonrpc_stdio_server_loop(self) -> None:
        client = REAPay(database_url=":memory:")
        try:
            init_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, client=client)
            self.assertIsNotNone(init_resp)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "reapay-mcp-server")

            list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, client=client)
            tool_names = {t["name"] for t in list_resp["result"]["tools"]}
            self.assertGreaterEqual(len(tool_names), 13)
            self.assertIn("reapay_database_status", tool_names)
            self.assertIn("reapay_database_ddl", tool_names)

            req_lines = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "reapay_database_ddl", "arguments": {"dialect": "postgresql"}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "reapay_database_status", "arguments": {}}}),
                ]
            ) + "\n"
            out_buf = io.StringIO()
            rc = serve_mcp_stdio(stdin=io.StringIO(req_lines), stdout=out_buf, client=client)
            self.assertEqual(rc, 0)
            lines = [json.loads(ln) for ln in out_buf.getvalue().strip().splitlines()]
            self.assertEqual(len(lines), 2)
            ddl_payload = json.loads(lines[0]["result"]["content"][0]["text"])
            self.assertIn("JSONB", ddl_payload["ddl"])
            status_payload = json.loads(lines[1]["result"]["content"][0]["text"])
            self.assertEqual(status_payload["supported_count"], 9)
        finally:
            client.storage.close()

    def test_cli_inspect_file_on_apk_asar_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # 1. Synthetic SQLite DB
            db_path = tdir / "sample.sqlite"
            con = sqlite3.connect(db_path)
            con.execute("CREATE TABLE tokens (id INTEGER PRIMARY KEY, api_key TEXT)")
            con.execute("INSERT INTO tokens VALUES (1, 'tok_12345')")
            con.commit()
            con.close()

            buf = io.StringIO()
            old_stdout = __import__("sys").stdout
            try:
                __import__("sys").stdout = buf
                rc = cli_entrypoint(["inspect-file", str(db_path), "--module", "server-api"])
            finally:
                __import__("sys").stdout = old_stdout
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertIn("Universal Database Inspector", parsed["engine"])

            # 2. Synthetic APK
            apk_path = tdir / "demo.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"android.permission.INTERNET")
                zf.writestr("classes.dex", b"dex\n035\x00https://api.reapay.dev/v2")

            buf2 = io.StringIO()
            try:
                __import__("sys").stdout = buf2
                rc2 = cli_entrypoint(["inspect-file", str(apk_path), "--module", "app-analysis"])
            finally:
                __import__("sys").stdout = old_stdout
            self.assertEqual(rc2, 0)
            parsed2 = json.loads(buf2.getvalue())
            self.assertIn("APK", parsed2["engine"])

            # 3. Synthetic ASAR
            asar_path = tdir / "app.asar"
            pkg_bytes = b'{"name":"reapay-desk","main":"main.js"}'
            header_json = json.dumps({"files": {"package.json": {"size": len(pkg_bytes), "offset": "0"}}}).encode("utf-8")
            padded_len = (len(header_json) + 3) & ~3
            header_padded = header_json.ljust(padded_len, b"\x00")
            asar_bytes = (
                struct.pack("<I", 4)
                + struct.pack("<I", 8 + padded_len)
                + struct.pack("<I", 4 + padded_len)
                + struct.pack("<I", len(header_json))
                + header_padded
                + pkg_bytes
            )
            asar_path.write_bytes(asar_bytes)

            buf3 = io.StringIO()
            try:
                __import__("sys").stdout = buf3
                rc3 = cli_entrypoint(["inspect-file", str(asar_path), "--module", "app-analysis"])
            finally:
                __import__("sys").stdout = old_stdout
            self.assertEqual(rc3, 0)
            parsed3 = json.loads(buf3.getvalue())
            self.assertIn("ASAR", parsed3["engine"])


if __name__ == "__main__":
    unittest.main()
