"""Pure-Python deterministic binary reverse engineering engine with optional Capstone/LIEF adapters."""

from __future__ import annotations

import importlib.util
import io
import math
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from reapay.core.config import sha256_bytes
from reapay.core.models import AnalysisFinding, BinaryReport, EvidenceRecord, SectionInfo, Severity

_ELF_MACHINES = {
    0x03: "x86",
    0x28: "ARM32",
    0x3E: "x86-64",
    0xB7: "ARM64/AArch64",
    0xF3: "RISC-V",
    0x08: "MIPS",
    0x14: "PowerPC",
}

_PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM32",
    0xAA64: "ARM64/AArch64",
}


def compute_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 3)


def extract_ascii_strings(data: bytes, min_len: int = 4, limit: int = 200) -> list[str]:
    matches = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    out: list[str] = []
    seen: set[str] = set()
    for m in matches:
        s = m.decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


def _detect_compiler(strings: list[str]) -> str:
    joined = "\n".join(strings[:120])
    if "GCC:" in joined:
        return "GCC"
    if "clang version" in joined:
        return "Clang/LLVM"
    if "rustc" in joined or ".rustc" in joined:
        return "Rust (rustc)"
    if "Go build" in joined or "runtime.main" in joined:
        return "Go (gc)"
    if "PyInit_" in joined or "CPython" in joined:
        return "CPython C-Extension"
    if "Microsoft" in joined or "MSVC" in joined:
        return "MSVC"
    return "unknown"


def _parse_elf(data: bytes, target: str, digest: str) -> BinaryReport:
    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]   # 1 = LE, 2 = BE
    endian = "<" if ei_data == 1 else ">"
    bitness = 64 if ei_class == 2 else 32

    sections: list[SectionInfo] = []
    if bitness == 64 and len(data) >= 64:
        e_machine, _e_ver, e_entry, _e_phoff, e_shoff = struct.unpack(
            f"{endian}HIQQQ", data[18:48]
        )
        e_shentsize, e_shnum, e_shstrndx = struct.unpack(f"{endian}HHH", data[58:64])
        arch = _ELF_MACHINES.get(e_machine, f"elf-machine-0x{e_machine:x}")
        entry_hex = hex(e_entry)

        # Read section header string table if valid
        strtab = b""
        if e_shoff and e_shentsize >= 64 and e_shstrndx < e_shnum:
            shstr_off = e_shoff + e_shstrndx * e_shentsize
            if shstr_off + 64 <= len(data):
                str_offset, str_size = struct.unpack(
                    f"{endian}QQ", data[shstr_off + 24 : shstr_off + 40]
                )
                strtab = data[str_offset : str_offset + str_size]

        for idx in range(min(e_shnum, 64)):
            off = e_shoff + idx * e_shentsize
            if off + 64 > len(data):
                break
            sh_name_idx, _sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(
                f"{endian}IIQQQQ", data[off : off + 40]
            )
            name = ""
            if strtab and sh_name_idx < len(strtab):
                end = strtab.find(b"\x00", sh_name_idx)
                name = strtab[sh_name_idx : end if end != -1 else sh_name_idx + 32].decode(
                    "ascii", errors="replace"
                )
            sec_bytes = data[sh_offset : sh_offset + sh_size] if sh_offset + sh_size <= len(data) else b""
            sections.append(
                SectionInfo(
                    name=name or f"section_{idx}",
                    virtual_address=hex(sh_addr),
                    size=sh_size,
                    entropy=compute_entropy(sec_bytes),
                    flags=hex(sh_flags),
                )
            )
    else:
        e_machine, _e_ver, e_entry = struct.unpack(f"{endian}HII", data[18:28])
        arch = _ELF_MACHINES.get(e_machine, f"elf-machine-0x{e_machine:x}")
        entry_hex = hex(e_entry)

    strings = extract_ascii_strings(data)
    funcs = [s for s in strings if s.startswith(("PyInit_", "sub_", "main", "init_"))][:40]
    findings = [
        AnalysisFinding(
            severity=Severity.INFO,
            category="binary-header",
            title=f"ELF{bitness} ({arch}) Parsed",
            detail=f"Entry point {entry_hex}, {len(sections)} section(s) indexed.",
            evidence=EvidenceRecord(source=target, sha256=digest, offset="0x0", excerpt="7f454c46"),
        )
    ]
    return BinaryReport(
        target=target,
        sha256=digest,
        format=f"ELF{bitness}",
        architecture=arch,
        bitness=bitness,
        endianness="little" if ei_data == 1 else "big",
        entry_point=entry_hex,
        sections=sections,
        functions=funcs,
        strings=strings[:60],
        compiler_hint=_detect_compiler(strings),
        findings=findings,
    )


def _parse_pe(data: bytes, target: str, digest: str) -> BinaryReport:
    if len(data) < 64:
        raise ValueError("Truncated MZ header.")
    (pe_off,) = struct.unpack("<I", data[60:64])
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature.")

    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack(
        "<HHIIIHH", data[pe_off + 4 : pe_off + 24]
    )
    arch = _PE_MACHINES.get(machine, f"pe-machine-0x{machine:x}")
    opt_off = pe_off + 24
    bitness = 64 if opt_off + 2 <= len(data) and struct.unpack("<H", data[opt_off : opt_off + 2])[0] == 0x20B else 32
    entry_rva = 0
    if opt_off + 20 <= len(data):
        (entry_rva,) = struct.unpack("<I", data[opt_off + 16 : opt_off + 20])

    sec_table_off = opt_off + opt_size
    sections: list[SectionInfo] = []
    for idx in range(min(num_sections, 64)):
        off = sec_table_off + idx * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, roff = struct.unpack("<IIII", data[off + 8 : off + 24])
        sec_bytes = data[roff : roff + rsize] if roff + rsize <= len(data) else b""
        sections.append(
            SectionInfo(
                name=raw_name or f"sec_{idx}",
                virtual_address=hex(vaddr),
                size=vsize or rsize,
                entropy=compute_entropy(sec_bytes),
            )
        )

    strings = extract_ascii_strings(data)
    imports = [s for s in strings if s.lower().endswith(".dll")][:30]
    findings = [
        AnalysisFinding(
            severity=Severity.INFO,
            category="binary-header",
            title=f"PE{bitness} ({arch}) Parsed",
            detail=f"Entry RVA {hex(entry_rva)}, {len(sections)} section(s), {len(imports)} DLL import hint(s).",
            evidence=EvidenceRecord(source=target, sha256=digest, offset=hex(pe_off), excerpt="PE\\x00\\x00"),
        )
    ]
    return BinaryReport(
        target=target,
        sha256=digest,
        format=f"PE{bitness}",
        architecture=arch,
        bitness=bitness,
        endianness="little",
        entry_point=hex(entry_rva),
        sections=sections,
        imports=imports,
        strings=strings[:60],
        compiler_hint=_detect_compiler(strings),
        findings=findings,
    )


def _parse_wasm(data: bytes, target: str, digest: str) -> BinaryReport:
    version = struct.unpack("<I", data[4:8])[0] if len(data) >= 8 else 1
    strings = extract_ascii_strings(data)
    return BinaryReport(
        target=target,
        sha256=digest,
        format="WebAssembly",
        architecture="wasm32",
        bitness=32,
        endianness="little",
        entry_point="0x0",
        strings=strings[:50],
        findings=[
            AnalysisFinding(
                severity=Severity.INFO,
                category="binary-header",
                title=f"WebAssembly Binary v{version} Detected",
                detail=f"Size {len(data):,} bytes, entropy {compute_entropy(data)}.",
            )
        ],
    )


class BinaryEngine:
    """Unified binary reverse engineering interface (reapay.binary)."""

    def available_adapters(self) -> dict[str, bool]:
        return {
            "python_struct_core": True,
            "capstone": importlib.util.find_spec("capstone") is not None,
            "lief": importlib.util.find_spec("lief") is not None,
            "angr": importlib.util.find_spec("angr") is not None,
        }

    def analyze(self, path: str | Path) -> BinaryReport:
        p = Path(path)
        data = p.read_bytes()
        return self.analyze_bytes(data, target=p.name)

    def analyze_bytes(self, data: bytes, target: str = "artifact.bin") -> BinaryReport:
        digest = sha256_bytes(data)

        if data[:4] == b"\x7fELF":
            return _parse_elf(data, target, digest)
        if data[:2] == b"MZ":
            try:
                return _parse_pe(data, target, digest)
            except Exception:
                pass
        if data[:4] == b"\x00asm":
            return _parse_wasm(data, target, digest)
        if data[:4] in {b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}:
            return BinaryReport(
                target=target,
                sha256=digest,
                format="Mach-O",
                architecture="ARM64/x86-64",
                bitness=64,
                endianness="little" if data[:4] == b"\xcf\xfa\xed\xfe" else "big",
                entry_point="0x0",
                strings=extract_ascii_strings(data)[:50],
                findings=[
                    AnalysisFinding(
                        severity=Severity.INFO,
                        category="binary-header",
                        title="Mach-O / Universal Binary Detected",
                        detail=f"Magic {data[:4].hex()}, entropy {compute_entropy(data)}.",
                    )
                ],
            )
        if data[:4] == b"dex\n":
            return BinaryReport(
                target=target,
                sha256=digest,
                format="DEX",
                architecture="Dalvik",
                bitness=32,
                endianness="little",
                entry_point="0x0",
                strings=extract_ascii_strings(data)[:50],
                findings=[
                    AnalysisFinding(
                        severity=Severity.INFO,
                        category="binary-header",
                        title="Android DEX Bytecode Detected",
                        detail=f"Size {len(data):,} bytes.",
                    )
                ],
            )
        if data[:2] == b"PK" and zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = zf.namelist()
            fmt = "APK" if "AndroidManifest.xml" in names else "JAR/ZIP"
            return BinaryReport(
                target=target,
                sha256=digest,
                format=fmt,
                architecture="JVM/Android" if fmt == "APK" else "JVM",
                bitness=32,
                endianness="little",
                entry_point="0x0",
                imports=names[:40],
                findings=[
                    AnalysisFinding(
                        severity=Severity.INFO,
                        category="binary-header",
                        title=f"{fmt} Archive Inspected ({len(names)} entries)",
                        detail=f"Top entries: {', '.join(names[:6])}",
                    )
                ],
            )

        strings = extract_ascii_strings(data)
        return BinaryReport(
            target=target,
            sha256=digest,
            format="Raw/Firmware",
            architecture="unknown",
            bitness=64,
            endianness="little",
            entry_point="0x0",
            strings=strings[:60],
            compiler_hint=_detect_compiler(strings),
            findings=[
                AnalysisFinding(
                    severity=Severity.INFO,
                    category="binary-header",
                    title="Raw Binary / Text Artifact Analyzed",
                    detail=f"Entropy {compute_entropy(data)} bits/byte across {len(data):,} bytes.",
                )
            ],
        )
