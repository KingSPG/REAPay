"""Pure-Python Android APK, DEX, and bundle archive inspector (reapay.app_analysis.apk)."""

from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path
from typing import Any


class AndroidPackageInspector:
    """Statically inspect APK, JAR, IPA, or VSIX ZIP-based archives and DEX headers."""

    def inspect(self, path: str | Path) -> dict[str, Any]:
        target = Path(path)
        if not zipfile.is_zipfile(target):
            raise ValueError(f"'{target}' is not a valid ZIP/APK container.")

        with zipfile.ZipFile(target, "r") as zf:
            names = zf.namelist()
            dex_files = [n for n in names if n.endswith(".dex")]
            native_libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
            has_manifest = "AndroidManifest.xml" in names
            has_python = any("python" in n.lower() or "chaquopy" in n.lower() or n.endswith(".pyc") for n in names)

            dex_reports = [self._parse_dex_header(n, zf.read(n)) for n in dex_files[:8]]
            manifest_strings: list[str] = []
            discovered_urls: list[str] = []

            if has_manifest:
                raw_manifest = zf.read("AndroidManifest.xml")
                manifest_strings = self._extract_strings(raw_manifest)[:60]
                for s in manifest_strings:
                    discovered_urls.extend(re.findall(r"https?://[^\s\"'<>]+", s))

            for dex_name in dex_files[:2]:
                dex_raw = zf.read(dex_name)
                for s in self._extract_strings(dex_raw):
                    discovered_urls.extend(re.findall(r"https?://[^\s\"'<>]+", s))

        permissions = sorted({s for s in manifest_strings if "android.permission." in s})
        abis = sorted({p.split("/")[1] for p in native_libs if len(p.split("/")) >= 3})

        return {
            "target": str(target),
            "format": "APK" if has_manifest or dex_files else "ZIP-Bundle",
            "entry_count": len(names),
            "has_android_manifest": has_manifest,
            "embedded_python_detected": has_python,
            "dex_files": dex_reports,
            "native_abis": abis,
            "native_libraries": native_libs[:60],
            "permissions": permissions,
            "discovered_urls": sorted(set(discovered_urls))[:50],
            "limitations": [
                "Binary AXML attributes decoded via UTF-8/UTF-16LE string extraction; full resource ID resolution requires aapt2/androguard."
            ] if has_manifest else [],
        }

    def _parse_dex_header(self, name: str, data: bytes) -> dict[str, Any]:
        if len(data) < 112 or not data.startswith(b"dex\n"):
            return {"name": name, "valid": False}
        magic = data[:8].decode("ascii", errors="replace").strip("\x00\n")
        (
            file_size,
            header_size,
            endian_tag,
            _link_size,
            _link_off,
            _map_off,
            string_ids_size,
            _string_ids_off,
            type_ids_size,
            _type_ids_off,
            _proto_ids_size,
            _proto_ids_off,
            _field_ids_size,
            _field_ids_off,
            method_ids_size,
            _method_ids_off,
            class_defs_size,
        ) = struct.unpack_from("<17I", data, 32)
        return {
            "name": name,
            "valid": True,
            "magic": magic.replace("\n", " "),
            "file_size": file_size,
            "header_size": header_size,
            "endian_tag": hex(endian_tag),
            "string_count": string_ids_size,
            "type_count": type_ids_size,
            "method_count": method_ids_size,
            "class_count": class_defs_size,
        }

    def _extract_strings(self, data: bytes) -> list[str]:
        ascii_hits = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{5,120}", data)]
        utf16_hits = [
            m.decode("utf-16le", errors="ignore")
            for m in re.findall(rb"(?:[ -~]\x00){5,100}", data)
        ]
        return list(dict.fromkeys(ascii_hits + utf16_hits))
