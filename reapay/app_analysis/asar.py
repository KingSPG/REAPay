"""Pure-Python Electron ASAR archive parser and safe unpacker (reapay.app_analysis.asar)."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any


class AsarInspector:
    """Inspect and safely extract Chromium/Electron .asar archives without execution."""

    def inspect(self, path: str | Path) -> dict[str, Any]:
        target = Path(path)
        data = target.read_bytes()
        header, payload_offset = self._parse_header(data)
        entries: list[dict[str, Any]] = []
        self._walk_tree(header.get("files", {}), "", entries)

        js_files = [e["path"] for e in entries if e["path"].endswith((".js", ".mjs", ".cjs", ".ts"))]
        pkg_json: dict[str, Any] | None = None
        for entry in entries:
            if entry["path"] == "package.json" and not entry.get("unpacked") and entry["offset"] is not None:
                start = payload_offset + entry["offset"]
                end = start + entry["size"]
                if end <= len(data):
                    try:
                        pkg_json = json.loads(data[start:end].decode("utf-8", errors="ignore"))
                    except json.JSONDecodeError:
                        pkg_json = None

        return {
            "target": str(target),
            "format": "ASAR",
            "payload_offset": payload_offset,
            "file_count": len(entries),
            "javascript_files": js_files[:50],
            "package_name": pkg_json.get("name") if isinstance(pkg_json, dict) else None,
            "package_main": pkg_json.get("main") if isinstance(pkg_json, dict) else None,
            "entries": entries[:200],
            "limitations": [] if entries else ["No file entries recovered from ASAR header."],
        }

    def read_member(self, path: str | Path, member_path: str) -> bytes:
        target = Path(path)
        data = target.read_bytes()
        header, payload_offset = self._parse_header(data)
        entries: list[dict[str, Any]] = []
        self._walk_tree(header.get("files", {}), "", entries)
        normalized = member_path.lstrip("/")
        for entry in entries:
            if entry["path"] == normalized:
                if entry.get("unpacked") or entry["offset"] is None:
                    raise FileNotFoundError(f"Member '{normalized}' is marked unpacked outside the archive.")
                start = payload_offset + entry["offset"]
                end = start + entry["size"]
                if end > len(data):
                    raise ValueError(f"Member '{normalized}' exceeds archive bounds.")
                return data[start:end]
        raise FileNotFoundError(f"Member '{normalized}' not found in ASAR archive.")

    def unpack(self, path: str | Path, output_dir: str | Path, max_files: int = 500) -> list[str]:
        target = Path(path)
        out_root = Path(output_dir).resolve()
        out_root.mkdir(parents=True, exist_ok=True)
        data = target.read_bytes()
        header, payload_offset = self._parse_header(data)
        entries: list[dict[str, Any]] = []
        self._walk_tree(header.get("files", {}), "", entries)

        written: list[str] = []
        for entry in entries[:max_files]:
            if entry.get("unpacked") or entry["offset"] is None:
                continue
            dest = (out_root / entry["path"]).resolve()
            if not dest.is_relative_to(out_root):
                raise PermissionError(f"Blocked ASAR path traversal entry: {entry['path']}")
            start = payload_offset + entry["offset"]
            end = start + entry["size"]
            if end > len(data):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data[start:end])
            written.append(entry["path"])
        return written

    def _parse_header(self, data: bytes) -> tuple[dict[str, Any], int]:
        if len(data) < 16:
            raise ValueError("Truncated ASAR archive header (< 16 bytes).")
        # Chromium Pickle framing: [4B ui32=4][4B header_size][4B header_obj_size][4B json_str_len][JSON bytes...]
        _, pickle_size, _, json_len = struct.unpack_from("<IIII", data, 0)
        json_start = 16
        json_end = json_start + json_len
        if json_end > len(data):
            raise ValueError("Corrupt ASAR JSON length exceeds file size.")
        header = json.loads(data[json_start:json_end].decode("utf-8"))
        payload_offset = 8 + pickle_size
        return header, payload_offset

    def _walk_tree(
        self,
        node: dict[str, Any],
        prefix: str,
        out: list[dict[str, Any]],
    ) -> None:
        for name, meta in node.items():
            if not isinstance(meta, dict):
                continue
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in meta and isinstance(meta["files"], dict):
                self._walk_tree(meta["files"], rel, out)
            else:
                raw_offset = meta.get("offset")
                out.append(
                    {
                        "path": rel,
                        "size": int(meta.get("size", 0)),
                        "offset": int(raw_offset) if raw_offset is not None else None,
                        "unpacked": bool(meta.get("unpacked", False)),
                    }
                )
