"""Unit and CLI tests for REAPay pure-Python ASAR, APK/DEX, .NET, Signature, SQLite, and Bridge engines."""

from __future__ import annotations

import json
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from reapay import REAPay
from reapay.server import get_mcp_tools_manifest
from reapay.signatures import SignatureRule


def _build_synthetic_asar(files: dict[str, bytes]) -> bytes:
    payload = bytearray()
    tree: dict[str, dict[str, object]] = {}
    offset = 0
    for name, content in files.items():
        tree[name] = {"size": len(content), "offset": str(offset)}
        payload.extend(content)
        offset += len(content)
    json_bytes = json.dumps({"files": tree}).encode("utf-8")
    pad = (4 - (len(json_bytes) % 4)) % 4
    padded_json = json_bytes + b"\x00" * pad
    # Pickle framing: [4B=4][4B=pickle_size=8+len(padded_json)][4B=4+len(padded_json)][4B=len(json_bytes)]
    pickle_size = 8 + len(padded_json)
    header_obj_size = 4 + len(padded_json)
    hdr = struct.pack("<IIII", 4, pickle_size, header_obj_size, len(json_bytes))
    return hdr + padded_json + bytes(payload)


def _build_synthetic_apk(dest: Path) -> None:
    # Minimal valid DEX 035 header (112 bytes)
    dex = bytearray(112)
    dex[0:8] = b"dex\n035\x00"
    struct.pack_into(
        "<17I",
        dex,
        32,
        112,  # file_size
        112,  # header_size
        0x12345678,  # endian_tag
        0, 0, 0,
        42, 0,  # string_ids_size
        12, 0,  # type_ids_size
        0, 0, 0, 0,
        18, 0,  # method_ids_size
        5,      # class_defs_size
    )
    dex.extend(b"https://api.reapay.local/v2/sync\x00")
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"android.permission.INTERNET\x00io.reapay.app\x00")
        zf.writestr("classes.dex", bytes(dex))
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF")


def _build_synthetic_dotnet_pe() -> bytes:
    # Build minimal PE32+ mapped 1:1 (rva == file_offset for simplicity with 1 section at 0)
    buf = bytearray(1024)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)  # PE header at 0x80
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x80 + 6, 1)  # 1 section
    struct.pack_into("<H", buf, 0x80 + 20, 240)  # SizeOfOptionalHeader
    opt = 0x80 + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+ magic
    # CLR DataDirectory #14 at opt + 112 + 14*8
    clr_rva = 0x280
    struct.pack_into("<II", buf, opt + 112 + 14 * 8, clr_rva, 72)
    # Section header right after OptionalHeader
    sec = opt + 240
    buf[sec : sec + 6] = b".text\x00"
    struct.pack_into("<IIII", buf, sec + 8, 1024, 0, 1024, 0)
    # IMAGE_COR20_HEADER at 0x280
    meta_rva = 0x300
    struct.pack_into("<IHHIIII", buf, clr_rva, 72, 2, 5, meta_rva, 128, 0x1, 0x06000001)
    # BSJB metadata root at 0x300
    buf[meta_rva : meta_rva + 4] = b"BSJB"
    ver = b"v4.0.30319\x00\x00"  # 12 bytes aligned
    struct.pack_into("<I", buf, meta_rva + 12, len(ver))
    buf[meta_rva + 16 : meta_rva + 16 + len(ver)] = ver
    streams_hdr = meta_rva + 16 + len(ver) + 2
    struct.pack_into("<H", buf, streams_hdr, 1)  # 1 stream (#Strings)
    cur = streams_hdr + 2
    # Stream offset relative to meta_root = 0x60 -> absolute 0x360
    struct.pack_into("<II", buf, cur, 0x60, 48)
    cur += 8
    sname = b"#Strings\x00\x00\x00\x00"  # padded to 4-byte boundary (12 bytes)
    buf[cur : cur + len(sname)] = sname
    buf[meta_rva + 0x60 : meta_rva + 0x60 + 28] = b"\x00REAPay.Core\x00TokenSigner\x00\x00\x00"
    return bytes(buf)


class TestOriginalPurePythonEngines(unittest.TestCase):
    def test_asar_apk_dotnet_signatures_sqlite_and_bridges(self) -> None:
        client = REAPay()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. ASAR archive inspect + read + unpack
            asar_path = root / "app.asar"
            asar_path.write_bytes(
                _build_synthetic_asar(
                    {
                        "package.json": b'{"name":"demo-electron","main":"main.js"}',
                        "main.js": b"console.log('reapay-asar');",
                    }
                )
            )
            asar_info = client.app_analysis.inspect_bundle(asar_path)
            self.assertEqual(asar_info["format"], "ASAR")
            self.assertEqual(asar_info["package_name"], "demo-electron")
            self.assertEqual(asar_info["file_count"], 2)
            self.assertIn(b"reapay-asar", client.app_analysis.asar.read_member(asar_path, "main.js"))
            unpacked = client.app_analysis.asar.unpack(asar_path, root / "asar_out")
            self.assertIn("main.js", unpacked)

            # 2. APK + DEX inspect
            apk_path = root / "mobile.apk"
            _build_synthetic_apk(apk_path)
            apk_info = client.app_analysis.inspect_bundle(apk_path)
            self.assertEqual(apk_info["format"], "APK")
            self.assertIn("arm64-v8a", apk_info["native_abis"])
            self.assertIn("android.permission.INTERNET", apk_info["permissions"])
            self.assertEqual(apk_info["dex_files"][0]["method_count"], 18)

            # 3. .NET PE CLR metadata inspect
            dll_path = root / "SampleAssembly.dll"
            dll_path.write_bytes(_build_synthetic_dotnet_pe())
            dn = client.dotnet.inspect(dll_path)
            self.assertTrue(dn["is_dotnet"])
            self.assertTrue(dn["metadata_found"])
            self.assertEqual(dn["clr_version"], "v4.0.30319")
            self.assertIn("REAPay.Core", dn["strings_sample"])

            # 4. SignatureEngine
            client.signatures.add_rule(
                SignatureRule(
                    rule_id="custom.license_check",
                    category="custom",
                    description="Custom license check marker",
                    pattern_bytes=b"REAPAY_MAGIC_TAG",
                )
            )
            sig = client.signatures.scan_bytes(b"UPX!__PyInit_mod__AES-256-GCM__REAPAY_MAGIC_TAG")
            matched_ids = {m["rule_id"] for m in sig["matches"]}
            self.assertIn("packer.upx", matched_ids)
            self.assertIn("runtime.cpython_ext", matched_ids)
            self.assertIn("crypto.aes_sbox_marker", matched_ids)
            self.assertIn("custom.license_check", matched_ids)

            # 5. DatabaseInspector (SQLite3 read-only)
            db_path = root / "forensic.sqlite"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE sessions (id INTEGER PRIMARY KEY, user TEXT)")
            conn.execute("INSERT INTO sessions (user) VALUES ('analyst')")
            conn.commit()
            conn.close()
            db_info = client.db_inspector.inspect_sqlite(db_path)
            self.assertEqual(db_info["table_count"], 1)
            self.assertEqual(db_info["tables"][0]["row_count"], 1)

            # 6. Bridges + MCP manifest + CLI commands
            bridge_doc = client.bridges.doctor()
            self.assertGreaterEqual(bridge_doc["bridge_count"], 6)
            plan = client.bridges.plan_command("ghidra", str(dll_path))
            self.assertIn("analyzeHeadless", plan["command_template"])
            mcp = get_mcp_tools_manifest()
            self.assertGreaterEqual(len(mcp["tools"]), 11)

            for args in (
                ["inspect-asar", str(asar_path)],
                ["inspect-apk", str(apk_path)],
                ["inspect-dotnet", str(dll_path)],
                ["inspect-db", str(db_path)],
                ["bridges", "status"],
            ):
                proc = subprocess.run(
                    [sys.executable, "-m", "reapay", *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIsInstance(json.loads(proc.stdout), dict)


if __name__ == "__main__":
    unittest.main()
