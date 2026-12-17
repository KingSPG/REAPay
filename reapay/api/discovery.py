"""API discovery and OpenAPI IR extraction engine (reapay.api)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from reapay.core.config import redact_headers
from reapay.core.models import APISchemaIR, EndpointDef


class APIDiscoveryEngine:
    """Discover endpoints from Python FastAPI/Flask source or OpenAPI specs without exporting credentials."""

    def from_python_source(self, source: str, title: str = "Discovered Python API") -> APISchemaIR:
        tree = ast.parse(source)
        endpoints: list[EndpointDef] = []

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        method = dec.func.attr.upper()
                        if method in {"GET", "POST", "PUT", "DELETE", "PATCH"} and dec.args:
                            arg0 = dec.args[0]
                            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                                endpoints.append(
                                    EndpointDef(
                                        method=method,
                                        path=arg0.value,
                                        operation_id=node.name,
                                        summary=ast.get_docstring(node) or node.name,
                                    )
                                )

        return APISchemaIR(
            title=title,
            version="1.0.0",
            base_url="https://api.example.test",
            auth_type="bearer",
            endpoints=endpoints,
        )

    def from_openapi(self, spec_data: str | dict[str, Any] | Path) -> APISchemaIR:
        if isinstance(spec_data, Path):
            raw = json.loads(spec_data.read_text(encoding="utf-8"))
        elif isinstance(spec_data, str):
            raw = json.loads(spec_data)
        else:
            raw = spec_data

        info = raw.get("info", {})
        servers = raw.get("servers", [{}])
        base_url = servers[0].get("url", "https://api.example.test") if servers else "https://api.example.test"
        endpoints: list[EndpointDef] = []

        for path, methods in raw.get("paths", {}).items():
            if not isinstance(methods, dict):
                continue
            for m, detail in methods.items():
                if m.lower() not in {"get", "post", "put", "delete", "patch"} or not isinstance(detail, dict):
                    continue
                op_id = detail.get("operationId") or re.sub(
                    r"[^a-zA-Z0-9_]", "_", f"{m}_{path}".strip("/")
                )
                endpoints.append(
                    EndpointDef(
                        method=m.upper(),
                        path=path,
                        operation_id=op_id,
                        summary=detail.get("summary", ""),
                        parameters=detail.get("parameters", []),
                    )
                )

        return APISchemaIR(
            title=info.get("title", "REAPay API"),
            version=info.get("version", "1.0.0"),
            base_url=base_url,
            auth_type="bearer",
            endpoints=endpoints,
            models=raw.get("components", {}).get("schemas", {}),
        )

    def analyze(self, target: str, authorization_profile: str = "authorized-test") -> APISchemaIR:
        p = Path(target)
        if p.exists() and p.is_file():
            content = p.read_text(encoding="utf-8", errors="ignore")
            if p.suffix.lower() == ".json":
                return self.from_openapi(content)
            return self.from_python_source(content, title=p.stem)
        return APISchemaIR(
            title=f"Authorized Profile ({authorization_profile})",
            version="1.0.0",
            base_url=target,
            auth_type="bearer",
            endpoints=[],
        )

    @staticmethod
    def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
        return redact_headers(headers)
