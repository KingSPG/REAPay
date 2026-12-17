"""Unified public client API for REAPay (reapay.REAPay)."""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path
from typing import Any

from reapay.agents import AgentReverseEngine
from reapay.ai_infrastructure import AIInfrastructureEngine
from reapay.ai_reverse import AIReverseEngine
from reapay.api import APIDiscoveryEngine
from reapay.app_analysis import AppAnalysisEngine
from reapay.binary import BinaryEngine, DotNetInspector
from reapay.bridges import DecompilerBridgeRegistry
from reapay.codegen import SDKCodeGenerator
from reapay.core.config import REAPayConfig, get_logger
from reapay.core.models import BinaryReport
from reapay.crypto import CryptoAuditEngine
from reapay.downloader import ArtifactDownloader
from reapay.intelligence import REAPayIntelligenceEngine
from reapay.ml import MLEngine
from reapay.plugins import PluginRegistry
from reapay.protocol import ProtocolEngine
from reapay.sandbox import SandboxEngine
from reapay.signatures import SignatureEngine
from reapay.storage import DatabaseInspector, UniversalStorageRepository


class REAPay:
    """Unified developer entrypoint orchestrating all REAPay engines."""

    def __init__(
        self,
        ai_provider: str = "deterministic-local",
        model: str = "reapay-core",
        config: REAPayConfig | None = None,
        database_url: str | None = None,
    ) -> None:
        self.config = config or REAPayConfig(
            ai_provider=ai_provider,
            model=model,
            database_url=database_url or os.getenv("REAPAY_DATABASE_URL", ":memory:"),
        )
        self.logger = get_logger("reapay", self.config.log_level)
        self.intelligence = REAPayIntelligenceEngine(
            default_provider=self.config.ai_provider,
            default_model=self.config.model,
            base_url=self.config.api_base_url,
        )
        self.ai = AIReverseEngine()
        self.binary = BinaryEngine()
        self.dotnet = DotNetInspector()
        self.agents = AgentReverseEngine()
        self.api = APIDiscoveryEngine()
        self.protocol = ProtocolEngine()
        self.crypto = CryptoAuditEngine()
        self.ml = MLEngine()
        self.app_analysis = AppAnalysisEngine()
        self.ai_infrastructure = AIInfrastructureEngine()
        self.codegen = SDKCodeGenerator()
        self.downloader = ArtifactDownloader(
            allowed_domains=self.config.allowed_download_domains,
            max_bytes=self.config.max_artifact_bytes,
        )
        self.sandbox = SandboxEngine()
        self.signatures = SignatureEngine()
        self.bridges = DecompilerBridgeRegistry()
        self.db_inspector = DatabaseInspector()
        self.plugins = PluginRegistry()
        self.storage = UniversalStorageRepository(self.config.database_url)

    def analyze(self, target_path: str | Path) -> BinaryReport:
        """Analyze a binary executable, shared library, Wasm, APK, or firmware artifact."""
        report = self.binary.analyze(target_path)
        self.storage.log_audit("reapay-client", "analyze", str(target_path), f"ok:{report.format}")
        return report

    def doctor(self) -> dict[str, Any]:
        """Inspect Python environment, adapters, database backends, bridges, and sandbox readiness."""
        return {
            "framework": "REAPay",
            "version": "2.0.0",
            "python_version": sys.version.split()[0],
            "platform": platform.platform(),
            "binary_adapters": self.binary.available_adapters(),
            "database": self.storage.status(),
            "bridges": self.bridges.doctor(),
            "ai_providers": self.intelligence.list_providers(),
            "sandbox": self.sandbox.status(),
            "plugins_loaded": len(self.plugins.list_plugins()),
        }
