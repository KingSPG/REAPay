"""Original Python adapters for external reverse-engineering toolchains (reapay.bridges)."""

from __future__ import annotations

import shutil
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(slots=True)
class BridgeToolSpec:
    tool_id: str
    binary_names: tuple[str, ...]
    category: str
    description: str
    headless_template: str


SUPPORTED_BRIDGES: tuple[BridgeToolSpec, ...] = (
    BridgeToolSpec(
        tool_id="ghidra",
        binary_names=("analyzeHeadless", "ghidraRun"),
        category="decompiler",
        description="Ghidra Headless Analyzer bridge for native ELF/PE/Mach-O/firmware C pseudocode recovery",
        headless_template="analyzeHeadless <project_dir> reapay_proj -import <target> -scriptPath <scripts> -postScript export_ir.py",
    ),
    BridgeToolSpec(
        tool_id="rizin",
        binary_names=("rizin", "rz-bin", "radare2", "r2"),
        category="disassembler",
        description="Rizin / Radare2 batch disassembly and control-flow JSON bridge",
        headless_template="rizin -q -c 'aaa;aflj' <target>",
    ),
    BridgeToolSpec(
        tool_id="jadx",
        binary_names=("jadx",),
        category="android",
        description="JADX DEX-to-Java static decompiler bridge for Android APKs",
        headless_template="jadx -d <output_dir> --no-debug-info <target.apk>",
    ),
    BridgeToolSpec(
        tool_id="lldb",
        binary_names=("lldb",),
        category="debugger",
        description="LLDB symbolic & crash-inspection bridge",
        headless_template="lldb --batch -o 'image list' -o 'quit' <target>",
    ),
    BridgeToolSpec(
        tool_id="objdump",
        binary_names=("objdump", "readelf"),
        category="binutils",
        description="GNU Binutils ELF/PE header and section disassembler",
        headless_template="objdump -d -M intel <target>",
    ),
    BridgeToolSpec(
        tool_id="frida",
        binary_names=("frida", "frida-ps"),
        category="instrumentation",
        description="Dynamic instrumentation bridge (authorized targets only)",
        headless_template="frida -l hook.js -f <target>",
    ),
)


class DecompilerBridgeRegistry:
    """Detect available external decompilers and generate safe non-fabricating integration specs."""

    def doctor(self) -> dict[str, Any]:
        statuses: list[dict[str, Any]] = []
        for spec in SUPPORTED_BRIDGES:
            resolved_path = None
            resolved_bin = None
            for b in spec.binary_names:
                found = shutil.which(b)
                if found:
                    resolved_path = found
                    resolved_bin = b
                    break
            statuses.append(
                {
                    **asdict(spec),
                    "available": resolved_path is not None,
                    "resolved_binary": resolved_bin,
                    "resolved_path": resolved_path,
                    "limitations": (
                        []
                        if resolved_path
                        else [f"Binary ({'/'.join(spec.binary_names)}) not installed on PATH; pure-Python REAPay fallback active."]
                    ),
                }
            )
        return {
            "bridge_count": len(statuses),
            "available_count": sum(1 for s in statuses if s["available"]),
            "bridges": statuses,
        }

    def plan_command(self, tool_id: str, target_path: str) -> dict[str, Any]:
        for spec in SUPPORTED_BRIDGES:
            if spec.tool_id == tool_id:
                found = next((shutil.which(b) for b in spec.binary_names if shutil.which(b)), None)
                return {
                    "tool_id": spec.tool_id,
                    "available": found is not None,
                    "resolved_path": found,
                    "command_template": spec.headless_template.replace("<target>", target_path),
                    "unknowns": [] if found else ["External tool not present; execution deferred."],
                }
        raise ValueError(f"Unknown bridge '{tool_id}'.")
