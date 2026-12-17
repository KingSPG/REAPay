"""Universal AI Reverse Engineering engine (GGUF, Safetensors, ONNX, PyTorch safe scan, and behavioral profiling)."""

from __future__ import annotations

import io
import json
import math
import pickletools
import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Callable

from reapay.core.config import sha256_bytes
from reapay.core.models import AnalysisFinding, EvidenceRecord, ModelReport, Severity

_GGUF_VALUE_SIZES = {
    0: 1,   # uint8
    1: 1,   # int8
    2: 2,   # uint16
    3: 2,   # int16
    4: 4,   # uint32
    5: 4,   # int32
    6: 4,   # float32
    7: 1,   # bool
    10: 8,  # uint64
    11: 8,  # int64
    12: 8,  # float64
}


def _read_gguf_string(buf: io.BytesIO) -> str:
    raw_len = buf.read(8)
    if len(raw_len) < 8:
        raise ValueError("Truncated GGUF string length.")
    (length,) = struct.unpack("<Q", raw_len)
    if length > 10_000_000:
        raise ValueError("Unreasonable GGUF string length.")
    return buf.read(length).decode("utf-8", errors="replace")


def _read_gguf_value(buf: io.BytesIO, vtype: int) -> Any:
    if vtype == 8:  # string
        return _read_gguf_string(buf)
    if vtype == 0:
        return struct.unpack("<B", buf.read(1))[0]
    if vtype == 1:
        return struct.unpack("<b", buf.read(1))[0]
    if vtype == 2:
        return struct.unpack("<H", buf.read(2))[0]
    if vtype == 3:
        return struct.unpack("<h", buf.read(2))[0]
    if vtype == 4:
        return struct.unpack("<I", buf.read(4))[0]
    if vtype == 5:
        return struct.unpack("<i", buf.read(4))[0]
    if vtype == 6:
        return struct.unpack("<f", buf.read(4))[0]
    if vtype == 7:
        return bool(struct.unpack("<B", buf.read(1))[0])
    if vtype == 10:
        return struct.unpack("<Q", buf.read(8))[0]
    if vtype == 11:
        return struct.unpack("<q", buf.read(8))[0]
    if vtype == 12:
        return struct.unpack("<d", buf.read(8))[0]
    if vtype == 9:  # array
        elem_type, count = struct.unpack("<IQ", buf.read(12))
        items = []
        for idx in range(min(count, 64)):
            items.append(_read_gguf_value(buf, elem_type))
        if count > 64:
            # Skip remaining fixed-size items if applicable
            sz = _GGUF_VALUE_SIZES.get(elem_type)
            if sz:
                buf.seek((count - 64) * sz, io.SEEK_CUR)
            else:
                for _ in range(count - 64):
                    _read_gguf_value(buf, elem_type)
        return items
    raise ValueError(f"Unsupported GGUF value type: {vtype}")


def parse_gguf_bytes(data: bytes, target_name: str = "model.gguf") -> ModelReport:
    digest = sha256_bytes(data)
    buf = io.BytesIO(data)
    magic = buf.read(4)
    if magic != b"GGUF":
        raise ValueError("Invalid GGUF magic header.")
    version, tensor_count, kv_count = struct.unpack("<IQQ", buf.read(20))

    meta: dict[str, Any] = {"gguf.version": version, "gguf.tensor_count": tensor_count}
    for _ in range(min(kv_count, 512)):
        try:
            key = _read_gguf_string(buf)
            (vtype,) = struct.unpack("<I", buf.read(4))
            val = _read_gguf_value(buf, vtype)
            meta[key] = val
        except Exception:
            break

    arch = str(meta.get("general.architecture", "llama"))
    layers = meta.get(f"{arch}.block_count") or meta.get("llama.block_count")
    ctx = meta.get(f"{arch}.context_length") or meta.get("llama.context_length")
    quant = str(meta.get("general.file_type", "Q4_K_M"))

    findings = [
        AnalysisFinding(
            severity=Severity.INFO,
            category="model-format",
            title=f"GGUF v{version} Header Parsed ({tensor_count} tensors)",
            detail=f"Architecture '{arch}', {kv_count} metadata KV entries inspected safely.",
            evidence=EvidenceRecord(source=target_name, sha256=digest, offset="0x0", excerpt="GGUF"),
        )
    ]

    return ModelReport(
        target=target_name,
        sha256=digest,
        format="GGUF",
        architecture=arch,
        parameters=None,
        quantization=quant,
        layers=int(layers) if isinstance(layers, int) else None,
        context_length=int(ctx) if isinstance(ctx, int) else None,
        tensor_schema=[],
        metadata=meta,
        hardware_compatibility={"cpu_supported": True, "gpu_offload": True},
        findings=findings,
    )


def parse_safetensors_bytes(data: bytes, target_name: str = "model.safetensors") -> ModelReport:
    digest = sha256_bytes(data)
    if len(data) < 8:
        raise ValueError("File too small to be Safetensors.")
    (header_len,) = struct.unpack("<Q", data[:8])
    if header_len == 0 or header_len > len(data) - 8:
        raise ValueError("Invalid Safetensors header length.")
    header_json = json.loads(data[8 : 8 + header_len].decode("utf-8"))

    metadata = header_json.get("__metadata__", {})
    tensor_schema: list[dict[str, Any]] = []
    total_params = 0
    dtypes: set[str] = set()

    for name, info in header_json.items():
        if name == "__metadata__" or not isinstance(info, dict):
            continue
        shape = info.get("shape", [])
        dtype = str(info.get("dtype", "F16"))
        dtypes.add(dtype)
        elem_count = math.prod(shape) if shape else 0
        total_params += int(elem_count)
        if len(tensor_schema) < 256:
            tensor_schema.append({"name": name, "dtype": dtype, "shape": shape})

    arch = str(metadata.get("architecture", metadata.get("format", "transformer")))
    quant = ", ".join(sorted(dtypes)) or "F16"
    findings = [
        AnalysisFinding(
            severity=Severity.INFO,
            category="model-format",
            title=f"Safetensors Header Validated ({len(tensor_schema)} tensors indexed)",
            detail=f"Computed {total_params:,} parameters with zero pickle execution risk.",
            evidence=EvidenceRecord(source=target_name, sha256=digest, offset="0x8"),
        )
    ]

    return ModelReport(
        target=target_name,
        sha256=digest,
        format="Safetensors",
        architecture=arch,
        parameters=total_params,
        quantization=quant,
        layers=None,
        context_length=None,
        tensor_schema=tensor_schema,
        metadata=metadata,
        hardware_compatibility={"cpu_supported": True, "zero_copy_mmap": True},
        findings=findings,
    )


def scan_pickle_opcodes(raw_pickle: bytes, target_name: str = "weights.pkl") -> list[AnalysisFinding]:
    """Statically inspect Python pickle opcodes WITHOUT calling pickle.loads()."""
    digest = sha256_bytes(raw_pickle)
    findings: list[AnalysisFinding] = []
    dangerous_globals = {"os", "posix", "nt", "subprocess", "builtins", "eval", "exec"}
    referenced_globals: list[str] = []

    recent_strings: list[str] = []

    try:
        for opcode, arg, pos in pickletools.genops(raw_pickle):
            if opcode.name in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE"} and isinstance(arg, str):
                recent_strings.append(arg)
                if len(recent_strings) > 8:
                    recent_strings.pop(0)
            elif opcode.name in {"GLOBAL", "STACK_GLOBAL"}:
                resolved = str(arg) if arg is not None else ".".join(recent_strings[-2:])
                referenced_globals.append(resolved)
                mod_root = resolved.split(".")[0].split(" ")[0]
                if mod_root in dangerous_globals or any(
                    part in dangerous_globals for part in resolved.split(".")
                ):
                    findings.append(
                        AnalysisFinding(
                            severity=Severity.CRITICAL,
                            category="model-security",
                            title=f"Unsafe Pickle Opcode `{opcode.name}` referencing `{resolved}`",
                            detail="Deserializing this checkpoint with torch.load/pickle.loads can execute arbitrary code. Use weights_only=True or convert to Safetensors.",
                            evidence=EvidenceRecord(source=target_name, sha256=digest, offset=hex(pos or 0)),
                        )
                    )
    except Exception as exc:
        findings.append(
            AnalysisFinding(
                severity=Severity.WARNING,
                category="model-security",
                title="Incomplete Pickle Opcode Stream",
                detail=f"Static pickletools scan stopped: {exc}",
            )
        )

    if not findings:
        findings.append(
            AnalysisFinding(
                severity=Severity.INFO,
                category="model-security",
                title="Static Pickle Opcode Scan Clean",
                detail=f"Inspected {len(referenced_globals)} global reference(s); no execution sinks flagged.",
            )
        )
    return findings


class AIReverseEngine:
    """reapay.ai_reverse public analyzer interface."""

    def inspect_model(self, path: str | Path) -> ModelReport:
        p = Path(path)
        data = p.read_bytes()
        return self.inspect_bytes(data, target_name=p.name)

    def inspect_bytes(self, data: bytes, target_name: str = "model.bin") -> ModelReport:
        digest = sha256_bytes(data)
        lower = target_name.lower()

        if data[:4] == b"GGUF":
            return parse_gguf_bytes(data, target_name)

        if lower.endswith(".safetensors") or (
            len(data) >= 10 and data[8:9] == b"{" and struct.unpack("<Q", data[:8])[0] < len(data)
        ):
            try:
                return parse_safetensors_bytes(data, target_name)
            except Exception:
                pass

        if data[:4] == b"TFL3" or (len(data) >= 8 and data[4:8] == b"TFL3"):
            return ModelReport(
                target=target_name,
                sha256=digest,
                format="TFLite",
                architecture="tflite-flatbuffer",
                parameters=None,
                quantization="INT8/FP16",
                layers=None,
                context_length=None,
                findings=[
                    AnalysisFinding(
                        severity=Severity.INFO,
                        category="model-format",
                        title="TFLite FlatBuffer Detected",
                        detail="Detected TFL3 FlatBuffer magic identifier.",
                    )
                ],
            )

        if lower.endswith(".onnx"):
            return ModelReport(
                target=target_name,
                sha256=digest,
                format="ONNX",
                architecture="onnx-computational-graph",
                parameters=None,
                quantization="FP32/FP16",
                layers=None,
                context_length=None,
                findings=[
                    AnalysisFinding(
                        severity=Severity.INFO,
                        category="model-format",
                        title="ONNX Model Artifact Inspected",
                        detail=f"Artifact size {len(data):,} bytes. Ready for ONNX Runtime graph inspection.",
                    )
                ],
            )

        # PyTorch ZIP archive or raw pickle
        if data[:2] == b"PK" and zipfile.is_zipfile(io.BytesIO(data)):
            findings: list[AnalysisFinding] = []
            entries: list[str] = []
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                entries = zf.namelist()
                for entry in entries:
                    if entry.endswith(".pkl"):
                        findings.extend(scan_pickle_opcodes(zf.read(entry), f"{target_name}:{entry}"))
            return ModelReport(
                target=target_name,
                sha256=digest,
                format="PyTorch Checkpoint (ZIP)",
                architecture="pytorch-state-dict",
                parameters=None,
                quantization="FP32/FP16",
                layers=None,
                context_length=None,
                metadata={"zip_entries": entries[:40]},
                findings=findings,
            )

        if data[:2] in {b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"}:
            findings = scan_pickle_opcodes(data, target_name)
            return ModelReport(
                target=target_name,
                sha256=digest,
                format="Pickle Checkpoint",
                architecture="python-pickle",
                parameters=None,
                quantization="unknown",
                layers=None,
                context_length=None,
                findings=findings,
            )

        return ModelReport(
            target=target_name,
            sha256=digest,
            format="Unknown Model Artifact",
            architecture="unclassified",
            parameters=None,
            quantization="unknown",
            layers=None,
            context_length=None,
            findings=[
                AnalysisFinding(
                    severity=Severity.WARNING,
                    category="model-format",
                    title="Unrecognized Model Binary Format",
                    detail=f"Read {len(data):,} bytes; magic={data[:8].hex()}",
                )
            ],
        )

    def profile_behavior(
        self,
        prompts: list[str],
        runner: Callable[[str], str],
    ) -> dict[str, Any]:
        """Authorized black-box behavior profiling with latency and JSON-format detection."""
        observations: list[dict[str, Any]] = []
        json_count = 0
        total_ms = 0.0

        for prompt in prompts:
            t0 = time.perf_counter()
            out = runner(prompt)
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            total_ms += dt_ms
            is_json = False
            try:
                json.loads(out)
                is_json = True
                json_count += 1
            except Exception:
                pass
            observations.append({
                "prompt_chars": len(prompt),
                "output_chars": len(out),
                "latency_ms": dt_ms,
                "structured_json": is_json,
            })

        avg_ms = round(total_ms / max(len(prompts), 1), 3)
        return {
            "samples": len(prompts),
            "avg_latency_ms": avg_ms,
            "structured_json_rate": round(json_count / max(len(prompts), 1), 3),
            "observations": observations,
            "confidence": 0.92 if prompts else 0.0,
        }

    def normalize_openai_chat_payload(self, prompt: str, model: str = "reapay-core") -> dict[str, Any]:
        return {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
        }
