"""Pure-Python .NET CLR / PE metadata assembly inspector (reapay.binary.dotnet)."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any


class DotNetInspector:
    """Inspect PE32/PE32+ .NET CLR headers and ECMA-335 BSJB metadata streams."""

    def inspect(self, path: str | Path) -> dict[str, Any]:
        target = Path(path)
        data = target.read_bytes()
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("Not a valid MZ/PE executable.")

        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Invalid PE signature.")

        num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0]
        is_pe64 = magic == 0x20B

        # DataDirectory index 14 = CLR Runtime Header
        dd_start = opt_off + (112 if is_pe64 else 96)
        clr_dd_off = dd_start + 14 * 8
        if clr_dd_off + 8 > len(data):
            return {"target": str(target), "is_dotnet": False, "reason": "No CLR data directory."}

        clr_rva, clr_size = struct.unpack_from("<II", data, clr_dd_off)
        if clr_rva == 0 or clr_size == 0:
            return {"target": str(target), "is_dotnet": False, "reason": "Native PE without CLR header."}

        sections = self._parse_sections(data, opt_off + opt_size, num_sections)
        clr_file_off = self._rva_to_offset(clr_rva, sections)
        if clr_file_off is None or clr_file_off + 72 > len(data):
            return {"target": str(target), "is_dotnet": True, "metadata_found": False}

        # IMAGE_COR20_HEADER
        cb, major_rt, minor_rt, meta_rva, meta_size, flags, entry_token = struct.unpack_from(
            "<IHHIIII", data, clr_file_off
        )
        meta_off = self._rva_to_offset(meta_rva, sections)
        meta_info: dict[str, Any] = {"metadata_found": False}

        if meta_off is not None and meta_off + 16 <= len(data) and data[meta_off : meta_off + 4] == b"BSJB":
            ver_len = struct.unpack_from("<I", data, meta_off + 12)[0]
            ver_start = meta_off + 16
            ver_str = data[ver_start : ver_start + ver_len].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
            streams_hdr_off = ver_start + ver_len + 2
            stream_count = struct.unpack_from("<H", data, streams_hdr_off)[0] if streams_hdr_off + 2 <= len(data) else 0
            streams, strings_sample = self._parse_streams(data, meta_off, streams_hdr_off + 2, stream_count)
            meta_info = {
                "metadata_found": True,
                "clr_version": ver_str,
                "streams": streams,
                "strings_sample": strings_sample,
            }

        return {
            "target": str(target),
            "is_dotnet": True,
            "pe_format": "PE32+" if is_pe64 else "PE32",
            "cor20_size": cb,
            "runtime_version": f"{major_rt}.{minor_rt}",
            "clr_flags": hex(flags),
            "entry_point_token": hex(entry_token),
            "metadata_rva": hex(meta_rva),
            "metadata_size": meta_size,
            **meta_info,
        }

    def _parse_sections(
        self, data: bytes, table_off: int, count: int
    ) -> list[tuple[int, int, int]]:
        sections: list[tuple[int, int, int]] = []
        for idx in range(min(count, 64)):
            off = table_off + idx * 40
            if off + 40 > len(data):
                break
            virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sections.append((virt_addr, max(virt_size, raw_size), raw_ptr))
        return sections

    def _rva_to_offset(self, rva: int, sections: list[tuple[int, int, int]]) -> int | None:
        for virt_addr, span, raw_ptr in sections:
            if virt_addr <= rva < virt_addr + span:
                return raw_ptr + (rva - virt_addr)
        return rva

    def _parse_streams(
        self,
        data: bytes,
        meta_root: int,
        cursor: int,
        count: int,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        streams: list[dict[str, Any]] = []
        strings_sample: list[str] = []
        for _ in range(min(count, 16)):
            if cursor + 8 > len(data):
                break
            offset, size = struct.unpack_from("<II", data, cursor)
            cursor += 8
            name_bytes = bytearray()
            while cursor < len(data):
                b = data[cursor]
                cursor += 1
                if b == 0:
                    break
                name_bytes.append(b)
            # Align cursor to 4-byte boundary
            while cursor % 4 != 0:
                cursor += 1
            sname = name_bytes.decode("ascii", errors="ignore")
            streams.append({"name": sname, "offset": offset, "size": size})
            if sname == "#Strings":
                abs_off = meta_root + offset
                blob = data[abs_off : abs_off + min(size, 16384)]
                strings_sample = [
                    s.decode("utf-8", errors="ignore")
                    for s in re.findall(rb"[A-Za-z_][A-Za-z0-9_.<>]{2,80}", blob)
                ][:40]
        return streams, strings_sample
