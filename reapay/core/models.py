"""Core domain models, findings, evidence records, and normalized IR types for REAPay."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(slots=True)
class EvidenceRecord:
    source: str
    sha256: str
    offset: str = "0x0"
    excerpt: str = ""
    deterministic: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalysisFinding:
    severity: Severity
    category: str
    title: str
    detail: str
    evidence: EvidenceRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class SectionInfo:
    name: str
    virtual_address: str
    size: int
    entropy: float
    flags: str = ""


@dataclass(slots=True)
class BinaryReport:
    target: str
    sha256: str
    format: str
    architecture: str
    bitness: int
    endianness: str
    entry_point: str
    sections: list[SectionInfo] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    compiler_hint: str = "unknown"
    api_schema: dict[str, Any] = field(default_factory=dict)
    findings: list[AnalysisFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "sha256": self.sha256,
            "format": self.format,
            "architecture": self.architecture,
            "bitness": self.bitness,
            "endianness": self.endianness,
            "entry_point": self.entry_point,
            "sections": [asdict(s) for s in self.sections],
            "functions": self.functions,
            "imports": self.imports,
            "strings": self.strings,
            "compiler_hint": self.compiler_hint,
            "api_schema": self.api_schema,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class ModelReport:
    target: str
    sha256: str
    format: str
    architecture: str
    parameters: int | None
    quantization: str
    layers: int | None
    context_length: int | None
    tensor_schema: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    hardware_compatibility: dict[str, Any] = field(default_factory=dict)
    findings: list[AnalysisFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "sha256": self.sha256,
            "format": self.format,
            "architecture": self.architecture,
            "parameters": self.parameters,
            "quantization": self.quantization,
            "layers": self.layers,
            "context_length": self.context_length,
            "tensor_schema": self.tensor_schema,
            "metadata": self.metadata,
            "hardware_compatibility": self.hardware_compatibility,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class EndpointDef:
    method: str
    path: str
    operation_id: str
    summary: str = ""
    parameters: list[dict[str, Any]] = field(default_factory=list)
    request_schema: dict[str, Any] = field(default_factory=dict)
    response_schema: dict[str, Any] = field(default_factory=dict)
    auth_required: bool = False


@dataclass(slots=True)
class APISchemaIR:
    title: str
    version: str
    base_url: str
    auth_type: str
    endpoints: list[EndpointDef] = field(default_factory=list)
    models: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_openapi(self) -> dict[str, Any]:
        paths: dict[str, dict[str, Any]] = {}
        for ep in self.endpoints:
            paths.setdefault(ep.path, {})[ep.method.lower()] = {
                "operationId": ep.operation_id,
                "summary": ep.summary or ep.operation_id,
                "parameters": ep.parameters,
                "responses": {
                    "200": {
                        "description": "Success",
                        "content": {
                            "application/json": {
                                "schema": ep.response_schema or {"type": "object"}
                            }
                        },
                    }
                },
            }
        return {
            "openapi": "3.1.0",
            "info": {"title": self.title, "version": self.version},
            "servers": [{"url": self.base_url}],
            "paths": paths,
            "components": {"schemas": self.models},
        }


@dataclass(slots=True)
class ProtocolReport:
    target: str
    format: str
    packet_count: int
    total_bytes: int
    detected_protocols: list[str] = field(default_factory=list)
    streams: list[dict[str, Any]] = field(default_factory=list)
    findings: list[AnalysisFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "format": self.format,
            "packet_count": self.packet_count,
            "total_bytes": self.total_bytes,
            "detected_protocols": self.detected_protocols,
            "streams": self.streams,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class PluginManifest:
    plugin_id: str
    name: str
    version: str
    description: str
    author: str = "REAPay Community"
    license: str = "Apache-2.0"
    capabilities: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
