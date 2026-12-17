"""Universal multi-database adapter, dialect DDL generator, and repository (reapay.storage.universal)."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from reapay.core.config import redact_database_url
from reapay.core.models import utc_now_iso

SUPPORTED_DATABASE_BACKENDS: tuple[dict[str, Any], ...] = (
    {
        "dialect": "sqlite",
        "name": "SQLite 3",
        "schemes": ["sqlite"],
        "drivers": ["sqlite3 (stdlib)"],
        "builtin": True,
        "example_url": "sqlite:///./data/reapay.db",
    },
    {
        "dialect": "jsonfile",
        "name": "JSON Document Store",
        "schemes": ["json", "file"],
        "drivers": ["json (stdlib)"],
        "builtin": True,
        "example_url": "json:///./data/reapay_store.json",
    },
    {
        "dialect": "postgresql",
        "name": "PostgreSQL",
        "schemes": ["postgresql", "postgres"],
        "drivers": ["psycopg", "psycopg2", "asyncpg"],
        "builtin": False,
        "example_url": "postgresql://user:pass@localhost:5432/reapay",
    },
    {
        "dialect": "mysql",
        "name": "MySQL / MariaDB",
        "schemes": ["mysql", "mariadb"],
        "drivers": ["pymysql", "mysql.connector", "MySQLdb"],
        "builtin": False,
        "example_url": "mysql://user:pass@localhost:3306/reapay",
    },
    {
        "dialect": "mssql",
        "name": "Microsoft SQL Server",
        "schemes": ["mssql", "sqlserver"],
        "drivers": ["pyodbc", "pymssql"],
        "builtin": False,
        "example_url": "mssql://user:pass@localhost:1433/reapay",
    },
    {
        "dialect": "duckdb",
        "name": "DuckDB Analytical SQL",
        "schemes": ["duckdb"],
        "drivers": ["duckdb"],
        "builtin": False,
        "example_url": "duckdb:///./data/reapay.duckdb",
    },
    {
        "dialect": "oracle",
        "name": "Oracle Database",
        "schemes": ["oracle"],
        "drivers": ["oracledb"],
        "builtin": False,
        "example_url": "oracle://user:pass@localhost:1521/ORCLPDB1",
    },
    {
        "dialect": "mongodb",
        "name": "MongoDB / Document DB",
        "schemes": ["mongodb", "mongodb+srv"],
        "drivers": ["pymongo"],
        "builtin": False,
        "example_url": "mongodb://localhost:27017/reapay",
    },
    {
        "dialect": "redis",
        "name": "Redis Key-Value Store",
        "schemes": ["redis", "rediss"],
        "drivers": ["redis"],
        "builtin": False,
        "example_url": "redis://localhost:6379/0",
    },
)


class DatabaseDialectManager:
    """Generate multi-engine schemas and inspect runtime driver availability."""

    SUPPORTED_DIALECTS = (
        "sqlite",
        "postgresql",
        "mysql",
        "mssql",
        "duckdb",
        "oracle",
        "mongodb",
        "redis",
        "jsonfile",
    )

    @classmethod
    def generate_ddl(cls, dialect: str) -> str:
        d = dialect.lower().strip()
        if d in {"postgres", "postgresql"}:
            return """CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    subtitle TEXT DEFAULT '',
    module_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Completed',
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
    module TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms DOUBLE PRECISION DEFAULT 0,
    result_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS plugin_states (
    plugin_id TEXT PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);"""

        if d in {"mysql", "mariadb"}:
            return """CREATE TABLE IF NOT EXISTS projects (
    id VARCHAR(128) PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    subtitle VARCHAR(512) DEFAULT '',
    module_id VARCHAR(128) NOT NULL,
    status VARCHAR(64) NOT NULL DEFAULT 'Completed',
    payload_json JSON NOT NULL,
    created_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id VARCHAR(128) PRIMARY KEY,
    project_id VARCHAR(128) NULL,
    module VARCHAR(128) NOT NULL,
    status VARCHAR(64) NOT NULL,
    duration_ms DOUBLE DEFAULT 0,
    result_json JSON NOT NULL,
    created_at DATETIME(6) NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS audit_logs (
    id VARCHAR(128) PRIMARY KEY,
    actor VARCHAR(128) NOT NULL,
    action VARCHAR(128) NOT NULL,
    target VARCHAR(512) NOT NULL,
    outcome VARCHAR(255) NOT NULL,
    created_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS plugin_states (
    plugin_id VARCHAR(191) PRIMARY KEY,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    updated_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS app_settings (
    setting_key VARCHAR(191) PRIMARY KEY,
    value_json JSON NOT NULL,
    updated_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;"""

        if d in {"mssql", "sqlserver"}:
            return """IF OBJECT_ID('dbo.projects', 'U') IS NULL
CREATE TABLE dbo.projects (
    id NVARCHAR(128) PRIMARY KEY,
    title NVARCHAR(255) NOT NULL,
    subtitle NVARCHAR(512) NULL,
    module_id NVARCHAR(128) NOT NULL,
    status NVARCHAR(64) NOT NULL DEFAULT 'Completed',
    payload_json NVARCHAR(MAX) NOT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.analysis_jobs', 'U') IS NULL
CREATE TABLE dbo.analysis_jobs (
    id NVARCHAR(128) PRIMARY KEY,
    project_id NVARCHAR(128) NULL,
    module NVARCHAR(128) NOT NULL,
    status NVARCHAR(64) NOT NULL,
    duration_ms FLOAT DEFAULT 0,
    result_json NVARCHAR(MAX) NOT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.audit_logs', 'U') IS NULL
CREATE TABLE dbo.audit_logs (
    id NVARCHAR(128) PRIMARY KEY,
    actor NVARCHAR(128) NOT NULL,
    action NVARCHAR(128) NOT NULL,
    target NVARCHAR(512) NOT NULL,
    outcome NVARCHAR(255) NOT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.plugin_states', 'U') IS NULL
CREATE TABLE dbo.plugin_states (
    plugin_id NVARCHAR(191) PRIMARY KEY,
    enabled BIT NOT NULL DEFAULT 1,
    updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.app_settings', 'U') IS NULL
CREATE TABLE dbo.app_settings (
    setting_key NVARCHAR(191) PRIMARY KEY,
    value_json NVARCHAR(MAX) NOT NULL,
    updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);"""

        if d == "duckdb":
            return """CREATE TABLE IF NOT EXISTS projects (
    id VARCHAR PRIMARY KEY,
    title VARCHAR NOT NULL,
    subtitle VARCHAR DEFAULT '',
    module_id VARCHAR NOT NULL,
    status VARCHAR DEFAULT 'Completed',
    payload_json JSON NOT NULL,
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id VARCHAR PRIMARY KEY,
    project_id VARCHAR,
    module VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    duration_ms DOUBLE DEFAULT 0,
    result_json JSON NOT NULL,
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id VARCHAR PRIMARY KEY,
    actor VARCHAR NOT NULL,
    action VARCHAR NOT NULL,
    target VARCHAR NOT NULL,
    outcome VARCHAR NOT NULL,
    created_at TIMESTAMP NOT NULL
);"""

        if d == "oracle":
            return """CREATE TABLE projects (
    id VARCHAR2(128) PRIMARY KEY,
    title VARCHAR2(255) NOT NULL,
    subtitle VARCHAR2(512),
    module_id VARCHAR2(128) NOT NULL,
    status VARCHAR2(64) DEFAULT 'Completed',
    payload_json CLOB NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE TABLE analysis_jobs (
    id VARCHAR2(128) PRIMARY KEY,
    project_id VARCHAR2(128),
    module VARCHAR2(128) NOT NULL,
    status VARCHAR2(64) NOT NULL,
    duration_ms NUMBER DEFAULT 0,
    result_json CLOB NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);"""

        if d == "mongodb":
            return json.dumps(
                {
                    "database": "reapay",
                    "collections": {
                        "projects": {"indexes": [{"key": {"id": 1}, "unique": True}, {"key": {"created_at": -1}}]},
                        "analysis_jobs": {"indexes": [{"key": {"project_id": 1}}, {"key": {"module": 1}}]},
                        "audit_logs": {"indexes": [{"key": {"created_at": -1}}]},
                        "plugin_states": {"indexes": [{"key": {"plugin_id": 1}, "unique": True}]},
                        "app_settings": {"indexes": [{"key": {"key": 1}, "unique": True}]},
                    },
                },
                indent=2,
            )

        if d == "redis":
            return (
                "# Redis Keyspace Specification for REAPay\n"
                "reapay:projects:<id>         -> JSON project document\n"
                "reapay:projects:index        -> ZSET sorted by created_at epoch\n"
                "reapay:jobs:<id>             -> JSON analysis job record\n"
                "reapay:plugins:states        -> HASH { plugin_id: 'true'|'false' }\n"
                "reapay:settings              -> HASH { key: json_value }\n"
                "reapay:audit:stream          -> STREAM of audit events\n"
            )

        if d == "jsonfile":
            return json.dumps(
                {
                    "format": "reapay-json-store/1.0",
                    "collections": ["projects", "analysis_jobs", "audit_logs", "plugin_states", "app_settings"],
                },
                indent=2,
            )

        if d == "sqlite":
            return """CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    subtitle TEXT DEFAULT '',
    module_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Completed',
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT,
    module TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms REAL DEFAULT 0,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS plugin_states (
    plugin_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);"""

        raise ValueError(f"Unsupported database dialect '{dialect}'. Supported: {cls.SUPPORTED_DIALECTS}")

    @classmethod
    def detect_driver_availability(cls, active_url: str = "sqlite:///./data/reapay.db") -> dict[str, Any]:
        backends: list[dict[str, Any]] = []
        for spec in SUPPORTED_DATABASE_BACKENDS:
            if spec["builtin"]:
                installed = list(spec["drivers"])
                ready = True
            else:
                installed = [
                    drv for drv in spec["drivers"]
                    if importlib.util.find_spec(drv.split(".")[0]) is not None
                ]
                ready = len(installed) > 0
            backends.append(
                {
                    "dialect": spec["dialect"],
                    "name": spec["name"],
                    "schemes": spec["schemes"],
                    "ready": ready,
                    "installed_drivers": installed,
                    "supported_drivers": spec["drivers"],
                    "example_url": spec["example_url"],
                }
            )
        return {
            "active_database_url": redact_database_url(active_url),
            "active_dialect": cls.resolve_dialect(active_url),
            "supported_count": len(backends),
            "backends": backends,
        }

    @classmethod
    def resolve_dialect(cls, db_url_or_path: str) -> str:
        if db_url_or_path == ":memory:" or "://" not in db_url_or_path:
            if db_url_or_path.endswith(".json"):
                return "jsonfile"
            return "sqlite"
        scheme = urlparse(db_url_or_path).scheme.lower().split("+")[0]
        if scheme in {"postgres", "postgresql"}:
            return "postgresql"
        if scheme in {"mysql", "mariadb"}:
            return "mysql"
        if scheme in {"mssql", "sqlserver"}:
            return "mssql"
        if scheme in {"mongodb", "mongodb+srv"}:
            return "mongodb"
        if scheme in {"redis", "rediss"}:
            return "redis"
        if scheme in {"json", "file"}:
            return "jsonfile"
        if scheme in {"duckdb", "oracle", "sqlite"}:
            return scheme
        raise ValueError(f"Unsupported database URL scheme '{scheme}'.")


class DatabaseBackend(ABC):
    dialect: str

    @abstractmethod
    def upsert_project(self, project: dict[str, Any]) -> str:
        raise NotImplementedError

    @abstractmethod
    def list_projects(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def delete_project(self, project_id: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def record_job(self, project_id: str | None, module: str, status: str, result: dict[str, Any], duration_ms: float = 0.0) -> str:
        raise NotImplementedError

    @abstractmethod
    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def log_audit(self, actor: str, action: str, target: str, outcome: str) -> str:
        raise NotImplementedError

    @abstractmethod
    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def get_plugin_states(self) -> dict[str, bool]:
        raise NotImplementedError

    @abstractmethod
    def set_plugin_state(self, plugin_id: str, enabled: bool) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_settings(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def save_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        raise NotImplementedError


class SQLiteBackend(DatabaseBackend):
    dialect = "sqlite"

    def __init__(self, target: str = ":memory:") -> None:
        self.target = target
        if target != ":memory:":
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(target, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if target != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.executescript(DatabaseDialectManager.generate_ddl("sqlite"))
        self.conn.commit()

    def upsert_project(self, project: dict[str, Any]) -> str:
        pid = str(project.get("id") or uuid.uuid4())
        payload = {**project, "id": pid}
        created_at = str(project.get("created_at") or utc_now_iso())
        self.conn.execute(
            """
            INSERT INTO projects (id, title, subtitle, module_id, status, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                subtitle = excluded.subtitle,
                module_id = excluded.module_id,
                status = excluded.status,
                payload_json = excluded.payload_json
            """,
            (
                pid,
                str(project.get("title", "Untitled Project")),
                str(project.get("subtitle", "")),
                str(project.get("moduleId", project.get("module_id", "ai-intelligence"))),
                str(project.get("status", "Completed")),
                json.dumps(payload),
                created_at,
            ),
        )
        self.conn.commit()
        return pid

    def list_projects(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT payload_json FROM projects ORDER BY created_at DESC").fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                out.append(json.loads(row["payload_json"]))
            except json.JSONDecodeError:
                pass
        return out

    def delete_project(self, project_id: str) -> bool:
        cur = self.conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def record_job(
        self,
        project_id: str | None,
        module: str,
        status: str,
        result: dict[str, Any],
        duration_ms: float = 0.0,
    ) -> str:
        jid = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO analysis_jobs (id, project_id, module, status, duration_ms, result_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (jid, project_id, module, status, duration_ms, json.dumps(result), utc_now_iso()),
        )
        self.conn.commit()
        return jid

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, project_id, module, status, duration_ms, result_json, created_at FROM analysis_jobs ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["result"] = json.loads(d.pop("result_json"))
            except json.JSONDecodeError:
                d["result"] = {}
            out.append(d)
        return out

    def log_audit(self, actor: str, action: str, target: str, outcome: str) -> str:
        aid = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO audit_logs (id, actor, action, target, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (aid, actor, action, target, outcome, utc_now_iso()),
        )
        self.conn.commit()
        return aid

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_plugin_states(self) -> dict[str, bool]:
        rows = self.conn.execute("SELECT plugin_id, enabled FROM plugin_states").fetchall()
        return {str(r["plugin_id"]): bool(r["enabled"]) for r in rows}

    def set_plugin_state(self, plugin_id: str, enabled: bool) -> None:
        self.conn.execute(
            """
            INSERT INTO plugin_states (plugin_id, enabled, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(plugin_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at
            """,
            (plugin_id, 1 if enabled else 0, utc_now_iso()),
        )
        self.conn.commit()

    def get_settings(self) -> dict[str, Any]:
        rows = self.conn.execute("SELECT key, value_json FROM app_settings").fetchall()
        out: dict[str, Any] = {}
        for r in rows:
            try:
                out[str(r["key"])] = json.loads(r["value_json"])
            except json.JSONDecodeError:
                pass
        return out

    def save_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        for k, v in settings.items():
            self.conn.execute(
                """
                INSERT INTO app_settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                """,
                (str(k), json.dumps(v), now),
            )
        self.conn.commit()
        return self.get_settings()

    def close(self) -> None:
        self.conn.close()


class JsonFileBackend(DatabaseBackend):
    """Zero-dependency JSON/NoSQL-style persistent document backend."""

    dialect = "jsonfile"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._write(
                {
                    "projects": [],
                    "analysis_jobs": [],
                    "audit_logs": [],
                    "plugin_states": {},
                    "app_settings": {},
                }
            )

    def _read(self) -> dict[str, Any]:
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _write(self, data: dict[str, Any]) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def upsert_project(self, project: dict[str, Any]) -> str:
        data = self._read()
        pid = str(project.get("id") or uuid.uuid4())
        entry = {**project, "id": pid, "created_at": project.get("created_at") or utc_now_iso()}
        data["projects"] = [entry] + [p for p in data["projects"] if p.get("id") != pid]
        self._write(data)
        return pid

    def list_projects(self) -> list[dict[str, Any]]:
        return list(self._read().get("projects", []))

    def delete_project(self, project_id: str) -> bool:
        data = self._read()
        before = len(data["projects"])
        data["projects"] = [p for p in data["projects"] if p.get("id") != project_id]
        self._write(data)
        return len(data["projects"]) < before

    def record_job(
        self,
        project_id: str | None,
        module: str,
        status: str,
        result: dict[str, Any],
        duration_ms: float = 0.0,
    ) -> str:
        data = self._read()
        jid = str(uuid.uuid4())
        data["analysis_jobs"].insert(
            0,
            {
                "id": jid,
                "project_id": project_id,
                "module": module,
                "status": status,
                "duration_ms": duration_ms,
                "result": result,
                "created_at": utc_now_iso(),
            },
        )
        self._write(data)
        return jid

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(self._read().get("analysis_jobs", []))[:limit]

    def log_audit(self, actor: str, action: str, target: str, outcome: str) -> str:
        data = self._read()
        aid = str(uuid.uuid4())
        data["audit_logs"].insert(
            0,
            {
                "id": aid,
                "actor": actor,
                "action": action,
                "target": target,
                "outcome": outcome,
                "created_at": utc_now_iso(),
            },
        )
        self._write(data)
        return aid

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(self._read().get("audit_logs", []))[:limit]

    def get_plugin_states(self) -> dict[str, bool]:
        return dict(self._read().get("plugin_states", {}))

    def set_plugin_state(self, plugin_id: str, enabled: bool) -> None:
        data = self._read()
        data.setdefault("plugin_states", {})[plugin_id] = bool(enabled)
        self._write(data)

    def get_settings(self) -> dict[str, Any]:
        return dict(self._read().get("app_settings", {}))

    def save_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        data = self._read()
        data.setdefault("app_settings", {}).update(settings)
        self._write(data)
        return dict(data["app_settings"])

    def close(self) -> None:
        pass


class ExternalDBAdapter(DatabaseBackend):
    """Unified adapter for PostgreSQL, MySQL/MariaDB, SQL Server, DuckDB, Oracle, MongoDB, and Redis."""

    def __init__(self, dialect: str, url: str) -> None:
        self.dialect = dialect
        self.url = url
        self._conn = self._connect(dialect, url)
        self._init_schema()

    def _connect(self, dialect: str, url: str) -> Any:
        if dialect == "postgresql":
            for mod in ("psycopg", "psycopg2"):
                if importlib.util.find_spec(mod):
                    pkg = __import__(mod)
                    return pkg.connect(url)
            raise RuntimeError("PostgreSQL URL configured, but neither 'psycopg' nor 'psycopg2' is installed.")
        if dialect == "mysql":
            parsed = urlparse(url)
            if importlib.util.find_spec("pymysql"):
                import pymysql  # type: ignore
                return pymysql.connect(
                    host=parsed.hostname or "localhost",
                    port=parsed.port or 3306,
                    user=parsed.username or "root",
                    password=parsed.password or "",
                    database=parsed.path.lstrip("/"),
                    autocommit=True,
                )
            if importlib.util.find_spec("mysql.connector"):
                import mysql.connector  # type: ignore
                return mysql.connector.connect(
                    host=parsed.hostname or "localhost",
                    port=parsed.port or 3306,
                    user=parsed.username or "root",
                    password=parsed.password or "",
                    database=parsed.path.lstrip("/"),
                    autocommit=True,
                )
            raise RuntimeError("MySQL/MariaDB URL configured, but neither 'pymysql' nor 'mysql-connector-python' is installed.")
        if dialect == "duckdb":
            if importlib.util.find_spec("duckdb"):
                import duckdb  # type: ignore
                db_path = url.replace("duckdb:///", "").replace("duckdb://", "") or ":memory:"
                return duckdb.connect(db_path)
            raise RuntimeError("DuckDB URL configured, but 'duckdb' package is not installed.")
        if dialect == "mssql":
            if importlib.util.find_spec("pyodbc"):
                import pyodbc  # type: ignore
                return pyodbc.connect(url)
            raise RuntimeError("SQL Server URL configured, but 'pyodbc' is not installed.")
        if dialect == "oracle":
            if importlib.util.find_spec("oracledb"):
                import oracledb  # type: ignore
                return oracledb.connect(url)
            raise RuntimeError("Oracle URL configured, but 'oracledb' is not installed.")
        if dialect == "mongodb":
            if importlib.util.find_spec("pymongo"):
                import pymongo  # type: ignore
                client = pymongo.MongoClient(url)
                db_name = urlparse(url).path.lstrip("/") or "reapay"
                return client[db_name]
            raise RuntimeError("MongoDB URL configured, but 'pymongo' is not installed.")
        if dialect == "redis":
            if importlib.util.find_spec("redis"):
                import redis  # type: ignore
                return redis.from_url(url, decode_responses=True)
            raise RuntimeError("Redis URL configured, but 'redis' is not installed.")
        raise ValueError(f"Unsupported external database dialect: {dialect}")

    def _placeholder(self) -> str:
        return "?" if self.dialect in {"duckdb", "mssql"} else "%s"

    def _init_schema(self) -> None:
        if self.dialect in {"mongodb", "redis"}:
            return
        ddl = DatabaseDialectManager.generate_ddl(self.dialect)
        cur = self._conn.cursor()
        for stmt in [s.strip() for s in ddl.split(";") if s.strip()]:
            cur.execute(stmt)
        if hasattr(self._conn, "commit"):
            self._conn.commit()

    def upsert_project(self, project: dict[str, Any]) -> str:
        pid = str(project.get("id") or uuid.uuid4())
        entry = {**project, "id": pid, "created_at": project.get("created_at") or utc_now_iso()}
        if self.dialect == "mongodb":
            self._conn["projects"].replace_one({"id": pid}, entry, upsert=True)
            return pid
        if self.dialect == "redis":
            self._conn.set(f"reapay:projects:{pid}", json.dumps(entry))
            return pid
        ph = self._placeholder()
        cur = self._conn.cursor()
        cur.execute(f"DELETE FROM projects WHERE id = {ph}", (pid,))
        cur.execute(
            f"INSERT INTO projects (id, title, subtitle, module_id, status, payload_json, created_at) VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})",
            (
                pid,
                str(project.get("title", "Untitled Project")),
                str(project.get("subtitle", "")),
                str(project.get("moduleId", project.get("module_id", "ai-intelligence"))),
                str(project.get("status", "Completed")),
                json.dumps(entry),
                entry["created_at"],
            ),
        )
        if hasattr(self._conn, "commit"):
            self._conn.commit()
        return pid

    def list_projects(self) -> list[dict[str, Any]]:
        if self.dialect == "mongodb":
            return list(self._conn["projects"].find({}, {"_id": 0}).sort("created_at", -1))
        if self.dialect == "redis":
            keys = sorted(self._conn.keys("reapay:projects:*"))
            return [json.loads(self._conn.get(k)) for k in keys if self._conn.get(k)]
        cur = self._conn.cursor()
        cur.execute("SELECT payload_json FROM projects ORDER BY created_at DESC")
        return [json.loads(r[0]) if isinstance(r[0], str) else r[0] for r in cur.fetchall()]

    def delete_project(self, project_id: str) -> bool:
        if self.dialect == "mongodb":
            return self._conn["projects"].delete_one({"id": project_id}).deleted_count > 0
        if self.dialect == "redis":
            return bool(self._conn.delete(f"reapay:projects:{project_id}"))
        ph = self._placeholder()
        cur = self._conn.cursor()
        cur.execute(f"DELETE FROM projects WHERE id = {ph}", (project_id,))
        if hasattr(self._conn, "commit"):
            self._conn.commit()
        return cur.rowcount > 0

    def record_job(self, project_id: str | None, module: str, status: str, result: dict[str, Any], duration_ms: float = 0.0) -> str:
        jid = str(uuid.uuid4())
        now = utc_now_iso()
        if self.dialect == "mongodb":
            self._conn["analysis_jobs"].insert_one(
                {"id": jid, "project_id": project_id, "module": module, "status": status, "duration_ms": duration_ms, "result": result, "created_at": now}
            )
            return jid
        if self.dialect == "redis":
            self._conn.set(f"reapay:jobs:{jid}", json.dumps({"id": jid, "project_id": project_id, "module": module, "status": status, "duration_ms": duration_ms, "result": result, "created_at": now}))
            return jid
        ph = self._placeholder()
        cur = self._conn.cursor()
        cur.execute(
            f"INSERT INTO analysis_jobs (id, project_id, module, status, duration_ms, result_json, created_at) VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})",
            (jid, project_id, module, status, duration_ms, json.dumps(result), now),
        )
        if hasattr(self._conn, "commit"):
            self._conn.commit()
        return jid

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        if self.dialect == "mongodb":
            return list(self._conn["analysis_jobs"].find({}, {"_id": 0}).sort("created_at", -1).limit(limit))
        if self.dialect == "redis":
            keys = sorted(self._conn.keys("reapay:jobs:*"))[:limit]
            return [json.loads(self._conn.get(k)) for k in keys if self._conn.get(k)]
        cur = self._conn.cursor()
        cur.execute(f"SELECT id, project_id, module, status, duration_ms, result_json, created_at FROM analysis_jobs ORDER BY created_at DESC LIMIT {int(limit)}")
        return [
            {
                "id": r[0],
                "project_id": r[1],
                "module": r[2],
                "status": r[3],
                "duration_ms": r[4],
                "result": json.loads(r[5]) if isinstance(r[5], str) else r[5],
                "created_at": str(r[6]),
            }
            for r in cur.fetchall()
        ]

    def log_audit(self, actor: str, action: str, target: str, outcome: str) -> str:
        aid = str(uuid.uuid4())
        now = utc_now_iso()
        if self.dialect == "mongodb":
            self._conn["audit_logs"].insert_one({"id": aid, "actor": actor, "action": action, "target": target, "outcome": outcome, "created_at": now})
            return aid
        if self.dialect == "redis":
            self._conn.lpush("reapay:audit_logs", json.dumps({"id": aid, "actor": actor, "action": action, "target": target, "outcome": outcome, "created_at": now}))
            return aid
        ph = self._placeholder()
        cur = self._conn.cursor()
        cur.execute(
            f"INSERT INTO audit_logs (id, actor, action, target, outcome, created_at) VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph})",
            (aid, actor, action, target, outcome, now),
        )
        if hasattr(self._conn, "commit"):
            self._conn.commit()
        return aid

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        if self.dialect == "mongodb":
            return list(self._conn["audit_logs"].find({}, {"_id": 0}).sort("created_at", -1).limit(limit))
        if self.dialect == "redis":
            return [json.loads(x) for x in self._conn.lrange("reapay:audit_logs", 0, limit - 1)]
        cur = self._conn.cursor()
        cur.execute(f"SELECT id, actor, action, target, outcome, created_at FROM audit_logs ORDER BY created_at DESC LIMIT {int(limit)}")
        return [
            {"id": r[0], "actor": r[1], "action": r[2], "target": r[3], "outcome": r[4], "created_at": str(r[5])}
            for r in cur.fetchall()
        ]

    def get_plugin_states(self) -> dict[str, bool]:
        if self.dialect == "mongodb":
            return {d["plugin_id"]: bool(d["enabled"]) for d in self._conn["plugin_states"].find({}, {"_id": 0})}
        if self.dialect == "redis":
            return {k: v == "true" for k, v in self._conn.hgetall("reapay:plugins:states").items()}
        cur = self._conn.cursor()
        cur.execute("SELECT plugin_id, enabled FROM plugin_states")
        return {str(r[0]): bool(r[1]) for r in cur.fetchall()}

    def set_plugin_state(self, plugin_id: str, enabled: bool) -> None:
        if self.dialect == "mongodb":
            self._conn["plugin_states"].replace_one({"plugin_id": plugin_id}, {"plugin_id": plugin_id, "enabled": enabled, "updated_at": utc_now_iso()}, upsert=True)
            return
        if self.dialect == "redis":
            self._conn.hset("reapay:plugins:states", plugin_id, "true" if enabled else "false")
            return
        ph = self._placeholder()
        cur = self._conn.cursor()
        cur.execute(f"DELETE FROM plugin_states WHERE plugin_id = {ph}", (plugin_id,))
        cur.execute(
            f"INSERT INTO plugin_states (plugin_id, enabled, updated_at) VALUES ({ph}, {ph}, {ph})",
            (plugin_id, 1 if enabled else 0, utc_now_iso()),
        )
        if hasattr(self._conn, "commit"):
            self._conn.commit()

    def get_settings(self) -> dict[str, Any]:
        if self.dialect == "mongodb":
            return {d["key"]: d["value"] for d in self._conn["app_settings"].find({}, {"_id": 0})}
        if self.dialect == "redis":
            return {k: json.loads(v) for k, v in self._conn.hgetall("reapay:settings").items()}
        col = "key" if self.dialect == "postgresql" else "setting_key"
        cur = self._conn.cursor()
        cur.execute(f"SELECT {col}, value_json FROM app_settings")
        return {str(r[0]): (json.loads(r[1]) if isinstance(r[1], str) else r[1]) for r in cur.fetchall()}

    def save_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        if self.dialect == "mongodb":
            for k, v in settings.items():
                self._conn["app_settings"].replace_one({"key": str(k)}, {"key": str(k), "value": v, "updated_at": utc_now_iso()}, upsert=True)
            return self.get_settings()
        if self.dialect == "redis":
            for k, v in settings.items():
                self._conn.hset("reapay:settings", str(k), json.dumps(v))
            return self.get_settings()
        col = "key" if self.dialect == "postgresql" else "setting_key"
        ph = self._placeholder()
        cur = self._conn.cursor()
        now = utc_now_iso()
        for k, v in settings.items():
            cur.execute(f"DELETE FROM app_settings WHERE {col} = {ph}", (str(k),))
            cur.execute(
                f"INSERT INTO app_settings ({col}, value_json, updated_at) VALUES ({ph}, {ph}, {ph})",
                (str(k), json.dumps(v), now),
            )
        if hasattr(self._conn, "commit"):
            self._conn.commit()
        return self.get_settings()

    def close(self) -> None:
        if hasattr(self._conn, "close"):
            self._conn.close()


class UniversalStorageRepository:
    """Any-database REAPay repository supporting SQLite, JSON, PostgreSQL, MySQL, MSSQL, DuckDB, Oracle, MongoDB & Redis."""

    def __init__(self, db_url_or_path: str | Path = ":memory:") -> None:
        raw = str(db_url_or_path)
        self.raw_url = raw
        self.dialect = DatabaseDialectManager.resolve_dialect(raw)
        if self.dialect == "sqlite":
            target = raw
            if raw.startswith("sqlite:///"):
                target = raw[len("sqlite:///"):]
            elif raw.startswith("sqlite://"):
                target = raw[len("sqlite://"):]
            self.backend: DatabaseBackend = SQLiteBackend(target or ":memory:")
        elif self.dialect == "jsonfile":
            target = raw.replace("json:///", "").replace("json://", "").replace("file://", "")
            self.backend = JsonFileBackend(target or "./data/reapay_store.json")
        else:
            self.backend = ExternalDBAdapter(self.dialect, raw)

    def status(self) -> dict[str, Any]:
        return DatabaseDialectManager.detect_driver_availability(self.raw_url)

    def create_project(self, name: str, description: str = "", module_id: str = "ai-intelligence") -> str:
        return self.backend.upsert_project(
            {
                "title": name,
                "subtitle": description,
                "moduleId": module_id,
                "timeAgo": "Just now",
                "status": "Completed",
                "iconColor": "blue",
                "summary": description or f"REAPay workspace project '{name}'",
                "pythonSnippet": "from reapay import REAPay\nclient = REAPay()\nprint(client.doctor())\n",
                "findings": [],
            }
        )

    def upsert_project(self, project: dict[str, Any]) -> str:
        return self.backend.upsert_project(project)

    def list_projects(self) -> list[dict[str, Any]]:
        return self.backend.list_projects()

    def delete_project(self, project_id: str) -> bool:
        return self.backend.delete_project(project_id)

    def record_job(
        self,
        project_id: str | None,
        module: str,
        status: str,
        result: dict[str, Any],
        duration_ms: float = 0.0,
    ) -> str:
        return self.backend.record_job(project_id, module, status, result, duration_ms=duration_ms)

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.backend.list_jobs(limit=limit)

    def log_audit(self, actor: str, action: str, target: str, outcome: str) -> str:
        return self.backend.log_audit(actor, action, target, outcome)

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.backend.list_audit_logs(limit=limit)

    def get_plugin_states(self) -> dict[str, bool]:
        return self.backend.get_plugin_states()

    def set_plugin_state(self, plugin_id: str, enabled: bool) -> None:
        self.backend.set_plugin_state(plugin_id, enabled)

    def get_settings(self) -> dict[str, Any]:
        return self.backend.get_settings()

    def save_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        return self.backend.save_settings(settings)

    def get_analytics_summary(self) -> dict[str, Any]:
        projects = self.list_projects()
        jobs = self.list_jobs(limit=500)
        total_jobs = len(jobs)
        ok_jobs = sum(1 for j in jobs if str(j.get("status", "")).lower() in {"completed", "ok", "passed"})
        success_rate = round((ok_jobs / total_jobs) * 100.0, 1) if total_jobs > 0 else 100.0
        durations = [float(j.get("duration_ms", 0.0)) for j in jobs if float(j.get("duration_ms", 0.0)) > 0]
        avg_ms = round(sum(durations) / len(durations), 1) if durations else 0.0
        return {
            "dialect": self.dialect,
            "project_count": len(projects),
            "job_count": total_jobs,
            "success_rate": success_rate,
            "avg_duration_ms": avg_ms,
        }

    def close(self) -> None:
        self.backend.close()
