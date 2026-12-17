"""Pure-Python Hex Dump, Shannon Entropy Profiler & Forensic String/IOC Extractor (reapay.binary.hex_inspector)."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    ent = 0.0
    for count in freq.values():
        p = count / total
        ent -= p * math.log2(p)
    return round(ent, 3)


def format_hex_dump(data: bytes, max_bytes: int = 256, bytes_per_line: int = 16) -> str:
    slice_bytes = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(slice_bytes), bytes_per_line):
        chunk = slice_bytes[offset : offset + bytes_per_line]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(bytes_per_line * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"0x{offset:08x}:  {hex_part}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes omitted)")
    return "\n".join(lines)


def extract_forensic_strings(data: bytes, min_len: int = 4, limit: int = 80) -> dict[str, Any]:
    text_latin = data.decode("latin-1", errors="ignore")
    ascii_strings = re.findall(rf"[\x20-\x7e]{{{min_len},120}}", text_latin)
    utf16_matches = re.findall(rf"(?:[\x20-\x7e]\x00){{{min_len},80}}", text_latin)
    utf16_strings = [m.replace("\x00", "") for m in utf16_matches]

    seen: set[str] = set()
    ordered: list[str] = []
    for s in ascii_strings + utf16_strings:
        cleaned = s.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            ordered.append(cleaned)
            if len(ordered) >= limit:
                break

    joined = "\n".join(ordered)
    urls = sorted(set(re.findall(r"https?://[^\s'\"<>\\]+", joined)))[:25]
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)))[:25]
    secret_hints = [
        s for s in ordered
        if any(k in s.lower() for k in ("api_key", "secret", "token", "password", "bearer", "private_key"))
    ][:15]

    return {
        "total_unique_strings": len(ordered),
        "strings": ordered,
        "urls": urls,
        "ip_addresses": ips,
        "sensitive_string_hints": secret_hints,
    }


def inspect_hex_and_entropy(raw_bytes: bytes, target_name: str = "sample.bin") -> dict[str, Any]:
    size = len(raw_bytes)
    overall_entropy = shannon_entropy(raw_bytes)

    # Profile entropy across 4 chunks to spot packed/encrypted regions
    chunk_size = max(1, math.ceil(size / 4)) if size else 1
    regions: list[dict[str, Any]] = []
    for i in range(4):
        start = i * chunk_size
        end = min(size, (i + 1) * chunk_size)
        if start >= size:
            break
        chunk = raw_bytes[start:end]
        regions.append(
            {
                "region": f"Q{i + 1}",
                "offset_start": f"0x{start:x}",
                "offset_end": f"0x{end:x}",
                "entropy": shannon_entropy(chunk),
            }
        )

    strings_info = extract_forensic_strings(raw_bytes)
    return {
        "target": target_name,
        "size_bytes": size,
        "overall_entropy": overall_entropy,
        "packed_or_encrypted_likely": overall_entropy >= 7.1,
        "entropy_regions": regions,
        "hex_preview": format_hex_dump(raw_bytes),
        "strings_summary": strings_info,
    }


def inspect_file_hex(path: str | Path) -> dict[str, Any]:
    p = Path(path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"File not found: {p}")
    return inspect_hex_and_entropy(p.read_bytes(), target_name=p.name)
