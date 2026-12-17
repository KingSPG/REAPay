"""Application architecture reconstruction engine (reapay.app_analysis)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .apk import AndroidPackageInspector
from .asar import AsarInspector


class AppAnalysisEngine:
    """Analyze authorized web, desktop, Electron ASAR, Python, or mobile APK directories/bundles."""

    def __init__(self) -> None:
        self.asar = AsarInspector()
        self.apk = AndroidPackageInspector()

    def analyze_directory(self, root_dir: str | Path) -> dict[str, Any]:
        root = Path(root_dir)
        dependencies: list[str] = []
        frameworks: list[str] = []
        urls: list[str] = []

        pkg = root / "package.json"
        if pkg.exists():
            data = json.loads(pkg.read_text(encoding="utf-8", errors="ignore"))
            deps = list(data.get("dependencies", {}).keys())
            dependencies.extend(deps)
            if "electron" in deps:
                frameworks.append("Electron")
            if "react" in deps:
                frameworks.append("React")

        pyproj = root / "pyproject.toml"
        if pyproj.exists():
            txt = pyproj.read_text(encoding="utf-8", errors="ignore")
            frameworks.append("Python")
            for m in re.findall(r'"([a-zA-Z0-9_\-]+)[><=]=', txt):
                dependencies.append(m)

        return {
            "root": str(root),
            "frameworks": sorted(set(frameworks)),
            "dependencies": sorted(set(dependencies))[:50],
            "external_urls": urls,
        }

    def inspect_bundle(self, target_path: str | Path) -> dict[str, Any]:
        target = Path(target_path)
        if target.is_dir():
            return self.analyze_directory(target)
        suffix = target.suffix.lower()
        if suffix == ".asar":
            return self.asar.inspect(target)
        if suffix in {".apk", ".jar", ".ipa", ".vsix", ".zip"}:
            return self.apk.inspect(target)
        raise ValueError(f"Unsupported application bundle format: {target.name}")
