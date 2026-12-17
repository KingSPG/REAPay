import json
import pickle
import struct
import tempfile
import unittest
from pathlib import Path

import reapay
from reapay.ai_reverse import scan_pickle_opcodes
from reapay.core import Severity


def _build_synthetic_elf64() -> bytes:
    # Minimal valid ELF64 LE x86-64 binary with .shstrtab and .text section headers
    shstrtab = b"\x00.shstrtab\x00.text\x00"
    text_code = b"\x55\x48\x89\xe5\xc3"
    ehdr_size = 64
    shstr_off = ehdr_size
    text_off = shstr_off + len(shstrtab)
    shoff = text_off + len(text_code)

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,          # ET_EXEC
        0x3E,       # EM_X86_64
        1,          # EV_CURRENT
        0x401000,   # e_entry
        0,          # e_phoff
        shoff,      # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        3,          # e_shnum (null, .shstrtab, .text)
        1,          # e_shstrndx
    )

    sh_null = b"\x00" * 64
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_text = struct.pack("<IIQQQQIIQQ", 11, 1, 6, 0x401000, text_off, len(text_code), 0, 0, 16, 0)
    return ehdr + shstrtab + text_code + sh_null + sh_str + sh_text


def _build_synthetic_pe64() -> bytes:
    mz = bytearray(64)
    mz[0:2] = b"MZ"
    pe_off = 64
    mz[60:64] = struct.pack("<I", pe_off)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = bytearray(240)
    opt[0:2] = struct.pack("<H", 0x20B)  # PE32+
    opt[16:20] = struct.pack("<I", 0x1000)
    sec_hdr = b".text\x00\x00\x00" + struct.pack("<IIII", 16, 0x1000, 16, pe_off + 24 + 240 + 40) + b"\x00" * 16
    return bytes(mz) + pe_sig + coff + bytes(opt) + sec_hdr + b"\x90" * 16


def _build_synthetic_gguf() -> bytes:
    def gguf_str(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack("<Q", len(b)) + b

    # 3 KV entries: general.architecture, llama.block_count, llama.context_length
    hdr = b"GGUF" + struct.pack("<IQQ", 3, 128, 3)
    kv1 = gguf_str("general.architecture") + struct.pack("<I", 8) + gguf_str("llama")
    kv2 = gguf_str("llama.block_count") + struct.pack("<II", 4, 32)
    kv3 = gguf_str("llama.context_length") + struct.pack("<II", 4, 8192)
    return hdr + kv1 + kv2 + kv3


def _build_synthetic_safetensors() -> bytes:
    header = {
        "__metadata__": {"architecture": "llama-3"},
        "layer0.weight": {"dtype": "F16", "shape": [4, 8], "data_offsets": [0, 64]},
        "layer0.bias": {"dtype": "F16", "shape": [8], "data_offsets": [64, 80]},
    }
    hb = json.dumps(header).encode("utf-8")
    return struct.pack("<Q", len(hb)) + hb + b"\x00" * 80


class TestBinaryAndModelEngines(unittest.TestCase):
    def setUp(self) -> None:
        self.client = reapay.REAPay()

    def test_elf64_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.elf"
            p.write_bytes(_build_synthetic_elf64())
            report = self.client.analyze(p)
            self.assertEqual(report.format, "ELF64")
            self.assertEqual(report.architecture, "x86-64")
            self.assertEqual(report.bitness, 64)
            self.assertEqual(report.entry_point, "0x401000")
            self.assertTrue(any(s.name == ".text" for s in report.sections))

    def test_pe64_and_wasm_parsing(self) -> None:
        pe_rep = self.client.binary.analyze_bytes(_build_synthetic_pe64(), "app.exe")
        self.assertEqual(pe_rep.format, "PE64")
        self.assertEqual(pe_rep.architecture, "x86-64")
        self.assertEqual(pe_rep.entry_point, "0x1000")

        wasm_rep = self.client.binary.analyze_bytes(b"\x00asm\x01\x00\x00\x00", "mod.wasm")
        self.assertEqual(wasm_rep.format, "WebAssembly")
        self.assertEqual(wasm_rep.architecture, "wasm32")

    def test_gguf_and_safetensors_inspection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gguf_path = Path(tmp) / "llama.gguf"
            gguf_path.write_bytes(_build_synthetic_gguf())
            rep = self.client.ai.inspect_model(gguf_path)
            self.assertEqual(rep.format, "GGUF")
            self.assertEqual(rep.architecture, "llama")
            self.assertEqual(rep.layers, 32)
            self.assertEqual(rep.context_length, 8192)

            st_path = Path(tmp) / "weights.safetensors"
            st_path.write_bytes(_build_synthetic_safetensors())
            st_rep = self.client.ai.inspect_model(st_path)
            self.assertEqual(st_rep.format, "Safetensors")
            self.assertEqual(st_rep.parameters, 40)

    def test_pickle_static_safety_scan_without_execution(self) -> None:
        # Build a pickle payload referencing os.system via __reduce__ (never unpickled)
        class UnsafeObj:
            def __reduce__(self):
                import os
                return (os.system, ("echo safe_test",))

        raw_pkl = pickle.dumps(UnsafeObj())
        findings = scan_pickle_opcodes(raw_pkl, "untrusted.pkl")
        self.assertTrue(any(f.severity == Severity.CRITICAL for f in findings))


if __name__ == "__main__":
    unittest.main()
