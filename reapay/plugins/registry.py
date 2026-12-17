"""Modular plugin registry & permission verification (reapay.plugins)."""

from __future__ import annotations

from typing import Callable

from reapay.core.models import PluginManifest


class PluginRegistry:
    """Discover, validate, and manage REAPay analysis plugins."""

    def __init__(self) -> None:
        self._manifests: dict[str, PluginManifest] = {}
        self._handlers: dict[str, Callable[..., object]] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        defaults = [
            PluginManifest(
                plugin_id="reapay.builtin.elf_pe",
                name="REAPay ELF/PE Core Parser",
                version="2.0.0",
                description="Pure-Python ELF32/ELF64, PE32+, Mach-O & Wasm binary inspector",
                capabilities=["binary.parse", "binary.entropy"],
                permissions=["fs:read_only"],
            ),
            PluginManifest(
                plugin_id="reapay.builtin.gguf_safetensors",
                name="REAPay GGUF & Safetensors Inspector",
                version="2.0.0",
                description="Zero-execution LLM weight header & pickle opcode scanner",
                capabilities=["ai.inspect_model", "ai.pickle_scan"],
                permissions=["fs:read_only"],
            ),
            PluginManifest(
                plugin_id="reapay.builtin.sdk_codegen",
                name="REAPay Multi-Language SDK Generator",
                version="2.0.0",
                description="Normalized IR to Python, TypeScript, Go, Rust & Java SDKs",
                capabilities=["codegen.generate"],
                permissions=["fs:write_output"],
            ),
        ]
        for m in defaults:
            self._manifests[m.plugin_id] = m

    def register(
        self,
        manifest: PluginManifest,
        handler: Callable[..., object] | None = None,
    ) -> None:
        if not manifest.plugin_id or not manifest.version:
            raise ValueError("PluginManifest requires plugin_id and version.")
        self._manifests[manifest.plugin_id] = manifest
        if handler is not None:
            self._handlers[manifest.plugin_id] = handler

    def list_plugins(self) -> list[dict[str, object]]:
        return [m.to_dict() for m in self._manifests.values()]

    def get(self, plugin_id: str) -> PluginManifest | None:
        return self._manifests.get(plugin_id)

    def set_enabled(self, plugin_id: str, enabled: bool) -> bool:
        m = self._manifests.get(plugin_id)
        if not m:
            return False
        m.enabled = enabled
        return True
