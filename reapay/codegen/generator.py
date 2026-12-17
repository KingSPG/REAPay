"""Universal SDK & Code Generation Engine (reapay.codegen) from normalized APISchemaIR."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from reapay.api.discovery import APIDiscoveryEngine
from reapay.core.models import APISchemaIR, EndpointDef


def _safe_ident(name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", name).strip("_").lower()
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"op_{cleaned}"
    return cleaned


class SDKCodeGenerator:
    """Generate typed, testable multi-language SDKs from APISchemaIR."""

    SUPPORTED_LANGUAGES = ("python", "typescript", "javascript", "go", "rust", "java")

    def generate(
        self,
        schema: str | Path | dict[str, Any] | APISchemaIR,
        languages: list[str] | None = None,
        output: str | Path = "./generated",
    ) -> dict[str, list[str]]:
        ir = self._load_ir(schema)
        langs = [l.lower() for l in (languages or ["python"])]
        out_root = Path(output)
        out_root.mkdir(parents=True, exist_ok=True)
        written: dict[str, list[str]] = {}

        for lang in langs:
            if lang not in self.SUPPORTED_LANGUAGES:
                raise ValueError(f"Unsupported target language '{lang}'. Supported: {self.SUPPORTED_LANGUAGES}")
            lang_dir = out_root / lang
            lang_dir.mkdir(parents=True, exist_ok=True)
            files = self._emit_language(ir, lang, lang_dir)
            written[lang] = [str(p) for p in files]
        return written

    def _load_ir(self, schema: str | Path | dict[str, Any] | APISchemaIR) -> APISchemaIR:
        if isinstance(schema, APISchemaIR):
            return schema
        api = APIDiscoveryEngine()
        if isinstance(schema, (str, Path)):
            p = Path(schema)
            if p.exists():
                return api.from_openapi(p)
            return api.from_openapi(str(schema))
        return api.from_openapi(schema)

    def _emit_language(self, ir: APISchemaIR, lang: str, dest: Path) -> list[Path]:
        if lang == "python":
            return self._emit_python(ir, dest)
        if lang in {"typescript", "javascript"}:
            return self._emit_typescript(ir, dest, js_only=(lang == "javascript"))
        if lang == "go":
            return self._emit_go(ir, dest)
        if lang == "rust":
            return self._emit_rust(ir, dest)
        if lang == "java":
            return self._emit_java(ir, dest)
        return []

    def _emit_python(self, ir: APISchemaIR, dest: Path) -> list[Path]:
        pkg = _safe_ident(ir.title) or "reapay_client"
        endpoints = ir.endpoints or [
            EndpointDef(method="GET", path="/health", operation_id="health_check", summary="Health check")
        ]
        methods_src: list[str] = []
        for ep in endpoints:
            fn = _safe_ident(ep.operation_id)
            methods_src.append(
                f'    def {fn}(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:\n'
                f'        """{ep.method} {ep.path} — {ep.summary or fn}"""\n'
                f'        return self._request("{ep.method}", "{ep.path}", payload)\n'
            )

        client_code = (
            '"""Auto-generated REAPay Python SDK."""\n\n'
            "from __future__ import annotations\n\n"
            "import json\n"
            "import time\n"
            "import urllib.request\n"
            "from typing import Any\n\n\n"
            "class REAPayGeneratedClient:\n"
            f'    """Client for {ir.title} ({ir.version})."""\n\n'
            "    def __init__(\n"
            "        self,\n"
            f'        base_url: str = "{ir.base_url}",\n'
            "        api_key: str | None = None,\n"
            "        timeout: float = 15.0,\n"
            "        retries: int = 2,\n"
            "    ) -> None:\n"
            '        self.base_url = base_url.rstrip("/")\n'
            "        self.api_key = api_key\n"
            "        self.timeout = timeout\n"
            "        self.retries = retries\n\n"
            "    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:\n"
            '        url = f"{self.base_url}{path}"\n'
            '        headers = {"Content-Type": "application/json"}\n'
            "        if self.api_key:\n"
            '            headers["Authorization"] = f"Bearer {self.api_key}"\n'
            '        data = json.dumps(payload).encode("utf-8") if payload is not None else None\n'
            "        last_err: Exception | None = None\n"
            "        for attempt in range(self.retries + 1):\n"
            "            try:\n"
            "                req = urllib.request.Request(url, data=data, headers=headers, method=method)\n"
            "                with urllib.request.urlopen(req, timeout=self.timeout) as resp:\n"
            '                    return json.loads(resp.read().decode("utf-8"))\n'
            "            except Exception as exc:\n"
            "                last_err = exc\n"
            "                if attempt < self.retries:\n"
            "                    time.sleep(0.1 * (attempt + 1))\n"
            "        raise RuntimeError(f\"Request failed: {last_err}\")\n\n"
            + "\n".join(methods_src)
        )

        # Verify generated Python compiles cleanly before writing
        ast.parse(client_code)

        test_code = (
            "import unittest\n"
            "from client import REAPayGeneratedClient\n\n\n"
            "class TestGeneratedClient(unittest.TestCase):\n"
            "    def test_instantiation(self) -> None:\n"
            '        c = REAPayGeneratedClient(base_url="https://api.example.test")\n'
            '        self.assertEqual(c.base_url, "https://api.example.test")\n\n\n'
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
        )
        ast.parse(test_code)

        client_file = dest / "client.py"
        init_file = dest / "__init__.py"
        test_file = dest / "test_client.py"
        readme_file = dest / "README.md"
        pyproject_file = dest / "pyproject.toml"

        client_file.write_text(client_code, encoding="utf-8")
        init_file.write_text("from .client import REAPayGeneratedClient\n\n__all__ = ['REAPayGeneratedClient']\n", encoding="utf-8")
        test_file.write_text(test_code, encoding="utf-8")
        readme_file.write_text(f"# {ir.title} Python SDK\n\nGenerated by REAPay v2.0.0.\n", encoding="utf-8")
        pyproject_file.write_text(
            f'[project]\nname = "{pkg}"\nversion = "{ir.version}"\nrequires-python = ">=3.11"\n',
            encoding="utf-8",
        )
        return [client_file, init_file, test_file, readme_file, pyproject_file]

    def _emit_typescript(self, ir: APISchemaIR, dest: Path, js_only: bool = False) -> list[Path]:
        ext = "js" if js_only else "ts"
        endpoints = ir.endpoints or [EndpointDef(method="GET", path="/health", operation_id="healthCheck")]
        methods = []
        for ep in endpoints:
            fn = _safe_ident(ep.operation_id)
            sig = f"async {fn}(payload?: Record<string, unknown>): Promise<unknown>" if not js_only else f"async {fn}(payload)"
            methods.append(
                f"  {sig} {{\n"
                f'    return this.request("{ep.method}", "{ep.path}", payload);\n'
                f"  }}"
            )

        body = (
            f"export class REAPayClient {{\n"
            f"  constructor(private baseUrl = {json.dumps(ir.base_url)}, private apiKey?: string) {{}}\n\n"
            f"  private async request(method: string, path: string, payload?: unknown) {{\n"
            f"    const headers: Record<string, string> = {{ 'Content-Type': 'application/json' }};\n"
            f"    if (this.apiKey) headers['Authorization'] = `Bearer ${{this.apiKey}}`;\n"
            f"    const res = await fetch(`${{this.baseUrl}}${{path}}`, {{\n"
            f"      method,\n      headers,\n      body: payload ? JSON.stringify(payload) : undefined,\n"
            f"    }});\n"
            f"    if (!res.ok) throw new Error(`HTTP ${{res.status}}`);\n"
            f"    return res.json();\n"
            f"  }}\n\n"
            + "\n".join(methods)
            + "\n}\n"
        )
        if js_only:
            body = body.replace("private ", "").replace(": string", "").replace(": Record<string, string>", "").replace(": unknown", "").replace("?: string", "")
        out_file = dest / f"client.{ext}"
        out_file.write_text(body, encoding="utf-8")
        return [out_file]

    def _emit_go(self, ir: APISchemaIR, dest: Path) -> list[Path]:
        endpoints = ir.endpoints or [EndpointDef(method="GET", path="/health", operation_id="HealthCheck")]
        funcs = []
        for ep in endpoints:
            fn = "".join(part.capitalize() for part in _safe_ident(ep.operation_id).split("_"))
            funcs.append(
                f'func (c *Client) {fn}() (*http.Response, error) {{\n'
                f'\treq, err := http.NewRequest("{ep.method}", c.BaseURL+"{ep.path}", nil)\n'
                f'\tif err != nil {{ return nil, err }}\n'
                f'\treturn c.HTTP.Do(req)\n'
                f'}}\n'
            )
        go_src = (
            "package reapaysdk\n\nimport \"net/http\"\n\n"
            "type Client struct {\n\tBaseURL string\n\tHTTP *http.Client\n}\n\n"
            + "\n".join(funcs)
        )
        out_file = dest / "client.go"
        out_file.write_text(go_src, encoding="utf-8")
        return [out_file]

    def _emit_rust(self, ir: APISchemaIR, dest: Path) -> list[Path]:
        endpoints = ir.endpoints or [EndpointDef(method="GET", path="/health", operation_id="health_check")]
        methods = []
        for ep in endpoints:
            fn = _safe_ident(ep.operation_id)
            methods.append(
                f"    pub fn {fn}(&self) -> String {{\n"
                f'        format!("{{}}{ep.path}", self.base_url)\n'
                f"    }}"
            )
        rust_src = (
            "pub struct REAPayClient {\n    pub base_url: String,\n}\n\n"
            "impl REAPayClient {\n"
            "    pub fn new(base_url: &str) -> Self {\n"
            "        Self { base_url: base_url.to_string() }\n"
            "    }\n"
            + "\n".join(methods)
            + "\n}\n"
        )
        out_file = dest / "lib.rs"
        out_file.write_text(rust_src, encoding="utf-8")
        return [out_file]

    def _emit_java(self, ir: APISchemaIR, dest: Path) -> list[Path]:
        java_src = (
            "package io.reapay.sdk;\n\n"
            "import java.net.URI;\nimport java.net.http.HttpClient;\nimport java.net.http.HttpRequest;\n\n"
            "public class REAPayClient {\n"
            "    private final String baseUrl;\n"
            "    private final HttpClient http = HttpClient.newHttpClient();\n\n"
            "    public REAPayClient(String baseUrl) { this.baseUrl = baseUrl; }\n"
            "    public HttpRequest buildGet(String path) {\n"
            "        return HttpRequest.newBuilder(URI.create(baseUrl + path)).GET().build();\n"
            "    }\n"
            "}\n"
        )
        out_file = dest / "REAPayClient.java"
        out_file.write_text(java_src, encoding="utf-8")
        return [out_file]
