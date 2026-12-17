"""Live HTTP E2E verifier for the running REAPay Node/Express + Python bridge server on port 3000."""

from __future__ import annotations

import base64
import json
import urllib.request


BASE_URL = "http://127.0.0.1:3000"


def _get(path: str) -> dict:
    with urllib.request.urlopen(f"{BASE_URL}{path}", timeout=10) as resp:
        assert resp.status == 200, f"GET {path} returned {resp.status}"
        return json.loads(resp.read().decode("utf-8"))


def _post(path: str, body: dict) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        assert resp.status == 200, f"POST {path} returned {resp.status}"
        return json.loads(resp.read().decode("utf-8"))


def _delete(path: str) -> dict:
    req = urllib.request.Request(f"{BASE_URL}{path}", method="DELETE")
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200, f"DELETE {path} returned {resp.status}"
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    with urllib.request.urlopen(f"{BASE_URL}/", timeout=10) as root_resp:
        assert root_resp.status == 200, f"GET / returned {root_resp.status}"
        html = root_resp.read().decode("utf-8", errors="ignore")
        assert "REAPay" in html, "Root HTML missing REAPay title/shell"

    health = _get("/api/health")
    assert health.get("status") == "ok", f"Unexpected health: {health}"

    telemetry = _get("/api/telemetry")
    assert telemetry.get("status") == "live" and telemetry.get("memoryTotalGb", 0) > 0, f"Bad telemetry: {telemetry}"

    hex_res = _post("/api/python-hex", {"targetName": "probe.bin", "payload": "https://api.reapay.dev/v2 api_key=abc 10.0.0.5"})
    assert "hex_preview" in hex_res and hex_res.get("overall_entropy", 0) > 0, f"Bad hex inspect: {hex_res}"

    bridge_res = _post("/api/bridges/plan", {"toolId": "objdump", "targetPath": "./core.so"})
    assert bridge_res.get("tool_id") == "objdump" and "command_template" in bridge_res, f"Bad bridge plan: {bridge_res}"

    audit_res = _get("/api/audit-logs")
    assert "logs" in audit_res, f"Bad audit logs response: {audit_res}"

    jobs_res = _get("/api/jobs")
    assert "jobs" in jobs_res, f"Bad jobs response: {jobs_res}"

    doctor = _get("/api/python-doctor")
    assert doctor.get("framework") == "REAPay", f"Unexpected doctor: {doctor}"
    assert "database" in doctor and doctor["database"].get("supported_count") == 9, f"Missing database status in doctor: {doctor}"

    db_status = _get("/api/database/status")
    assert db_status.get("supported_count") == 9, f"Expected 9 database backends: {db_status}"

    for dialect in ("postgresql", "mysql", "mongodb"):
        ddl_res = _post("/api/database/ddl", {"dialect": dialect})
        assert ddl_res.get("dialect") == dialect and len(ddl_res.get("ddl", "")) > 40, f"Bad DDL for {dialect}: {ddl_res}"

    db_inspect = _post(
        "/api/database/inspect",
        {
            "targetName": "pg_dump.sql",
            "payload": "CREATE TABLE invoices (id SERIAL PRIMARY KEY, api_token TEXT);\nINSERT INTO invoices VALUES (1, 'tok_live_123');",
        },
    )
    assert db_inspect.get("dialect") == "postgresql" and db_inspect.get("table_count") == 1, f"Bad DB inspect: {db_inspect}"

    plugins = _get("/api/python-plugins")
    plugin_list = plugins.get("plugins", [])
    assert len(plugin_list) >= 3, f"Unexpected plugins: {plugins}"
    first_pid = plugin_list[0]["plugin_id"]
    orig_enabled = bool(plugin_list[0]["enabled"])
    toggled = _post("/api/python-plugins/toggle", {"plugin_id": first_pid, "enabled": not orig_enabled})
    assert toggled.get("enabled") == (not orig_enabled)
    _post("/api/python-plugins/toggle", {"plugin_id": first_pid, "enabled": orig_enabled})

    saved_settings = _post("/api/settings", {"pythonRuntimePath": "/usr/bin/python3", "sandboxMemoryMb": 512, "databaseUrl": "sqlite:///./data/reapay.db"})
    assert saved_settings.get("settings", {}).get("sandboxMemoryMb") == 512
    loaded_settings = _get("/api/settings")
    assert loaded_settings.get("settings", {}).get("databaseUrl") == "sqlite:///./data/reapay.db"

    created = _post(
        "/api/projects",
        {
            "id": "e2e-proj-check",
            "title": "E2E Verification Project",
            "subtitle": "Live DB CRUD test",
            "moduleId": "binary-analysis",
            "status": "Completed",
        },
    )
    assert created.get("id") == "e2e-proj-check"
    deleted = _delete("/api/projects/e2e-proj-check")
    assert deleted.get("deleted") is True

    # Real file upload verification
    elf_stub = b"\x7fELF\x02\x01\x01" + b"\x00" * 57
    up_res = _post(
        "/api/python-upload",
        {
            "filename": "e2e_probe.elf",
            "moduleId": "binary-analysis",
            "contentBase64": base64.b64encode(elf_stub).decode("ascii"),
        },
    )
    assert "REAPay" in up_res.get("engine", ""), f"Bad upload output: {up_res}"
    if up_res.get("project", {}).get("id"):
        _delete(f"/api/projects/{up_res['project']['id']}")

    mcp = _get("/api/mcp-tools")
    assert len(mcp.get("tools", [])) >= 13, f"Expected >= 13 MCP tools: {mcp}"

    test_run = _post("/api/python-tests", {})
    assert test_run.get("passed") is True, f"Python tests failed via HTTP: {test_run}"

    modules = [
        ("ai-intelligence", "router.py", "def infer(): return 1", "Python 3.12 (httpx + Pydantic v2)"),
        ("ai-reverse-engineering", "agent.pyc", "LOAD_GLOBAL 0 (agent)\nCALL_FUNCTION 1", "Python 3.12 (httpx + Pydantic v2)"),
        ("binary-analysis", "core.so", "ELF64 PyInit_core AES-256 0x401080", "Python 3.12 (httpx + Pydantic v2)"),
        ("api-discovery", "api.py", "GET /v1/models -> list_models", "Python 3.12 (httpx + Pydantic v2)"),
        ("protocol-analysis", "trace.pcap", "TLSv1.3 HTTP/2 stream=7 Protobuf field 1 (varint)=99", "Python 3.12 (httpx + Pydantic v2)"),
        ("cryptography", "signer.py", "KEY='abc'\nc=AES.new(KEY, AES.MODE_ECB)", "Python 3.12 (httpx + Pydantic v2)"),
        ("ml-analysis", "llama.gguf", "Layers: 32 | Q4_K_M | 8.0B", "Python 3.12 (httpx + Pydantic v2)"),
        ("app-analysis", "mobile.apk", 'package="io.reapay.mobile" Chaquopy https://api.fintech.internal/v2', "Python 3.12 (httpx + Pydantic v2)"),
        ("sdk-generator", "gw.openapi", "Base URL: https://api.gateway.io/v2\n- POST /charges -> create_charge", "Go (net/http)"),
        ("sandbox", "obf.py", "import base64, zlib\nexec(zlib.decompress(base64.b64decode(b'aGVsbG8=')))", "Python 3.12 (httpx + Pydantic v2)"),
    ]

    for mod_id, target, payload, lang in modules:
        res = _post(
            "/api/python-run",
            {
                "moduleId": mod_id,
                "targetName": target,
                "payload": payload,
                "language": lang,
            },
        )
        assert res.get("engine") and res.get("summary"), f"Bad /api/python-run output for {mod_id}: {res}"
        if mod_id == "sdk-generator":
            assert "package reapaysdk" in res.get("artifact", ""), f"Expected Go codegen, got: {res}"

    print(
        json.dumps(
            {
                "live_http_e2e": "passed",
                "endpoints_verified": [
                    "GET / (Frontend SPA HTML)",
                    "/api/health",
                    "/api/telemetry",
                    "/api/python-hex",
                    "/api/bridges/plan",
                    "/api/audit-logs",
                    "/api/jobs",
                    "/api/python-doctor",
                    "/api/database/status (9 engines)",
                    "/api/database/ddl",
                    "/api/database/inspect",
                    "/api/python-plugins",
                    "/api/python-plugins/toggle",
                    "/api/settings",
                    "/api/projects (GET/POST/DELETE)",
                    "/api/python-upload",
                    "/api/mcp-tools (13 tools)",
                    "/api/python-tests",
                    "/api/python-run (all 10 modules)",
                ],
                "unit_and_e2e_tests_via_http": test_run.get("exitCode"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
