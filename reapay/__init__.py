"""REAPay — Reverse Engineer Anything. Reimagine Everything."""

__version__ = "2.0.0"

from reapay.app_analysis import AndroidPackageInspector, AppAnalysisEngine, AsarInspector
from reapay.binary import BinaryEngine, DotNetInspector
from reapay.bridges import DecompilerBridgeRegistry
from reapay.core.client import REAPay
from reapay.core.config import REAPayConfig
from reapay.core.models import (
    APISchemaIR,
    AnalysisFinding,
    BinaryReport,
    EndpointDef,
    EvidenceRecord,
    ModelReport,
    PluginManifest,
    ProtocolReport,
    Severity,
)
from reapay.signatures import SignatureEngine, SignatureRule
from reapay.storage import (
    DatabaseDialectManager,
    DatabaseInspector,
    StorageRepository,
    UniversalStorageRepository,
)

from .analyzers import (
    analyze_app_bundle,
    analyze_binary_dump,
    analyze_in_sandbox,
    analyze_protocol_stream,
    audit_crypto_ast,
    disassemble_python_bytecode,
    discover_python_api,
    generate_python_sdk,
    inspect_model_metadata,
)

__all__ = [
    "APISchemaIR",
    "AnalysisFinding",
    "AndroidPackageInspector",
    "AppAnalysisEngine",
    "AsarInspector",
    "BinaryEngine",
    "BinaryReport",
    "DatabaseDialectManager",
    "DatabaseInspector",
    "DecompilerBridgeRegistry",
    "DotNetInspector",
    "EndpointDef",
    "EvidenceRecord",
    "ModelReport",
    "PluginManifest",
    "ProtocolReport",
    "REAPay",
    "REAPayConfig",
    "Severity",
    "SignatureEngine",
    "SignatureRule",
    "StorageRepository",
    "UniversalStorageRepository",
    "__version__",
    "analyze_app_bundle",
    "analyze_binary_dump",
    "analyze_in_sandbox",
    "analyze_protocol_stream",
    "audit_crypto_ast",
    "disassemble_python_bytecode",
    "discover_python_api",
    "generate_python_sdk",
    "inspect_model_metadata",
]
