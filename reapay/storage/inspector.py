"""Universal read-only database & schema forensic inspector (reapay.storage.inspector)."""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from reapay.core.config import redact_secrets


class DatabaseInspector:
    """Forensically inspect SQLite3 files, SQL dumps (Postgres/MySQL/MSSQL/Oracle), JSON/NDJSON, and CSV."""

    def inspect_sqlite(self, path: str | Path) -> dict[str, Any]:
        target = Path(path).resolve()
        if not target.exists():
            raise FileNotFoundError(f"Database not found: {target}")

        header = target.read_bytes()[:16]
        if header != b"SQLite format 3\x00":
            raise ValueError(f"'{target.name}' does not have a valid SQLite 3 header.")

        conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
        try:
            tables_rows = conn.execute(
                "SELECT name, type, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
            ).fetchall()

            tables: list[dict[str, Any]] = []
            triggers: list[dict[str, Any]] = []
            indexes: list[str] = []

            for name, obj_type, ddl in tables_rows:
                if obj_type == "table":
                    safe_ident = '"' + name.replace('"', '""') + '"'
                    cols_raw = conn.execute(f"PRAGMA table_info({safe_ident})").fetchall()
                    count_row = conn.execute(f"SELECT COUNT(*) FROM {safe_ident}").fetchone()
                    tables.append(
                        {
                            "name": name,
                            "row_count": int(count_row[0]) if count_row else 0,
                            "columns": [
                                {"name": c[1], "type": c[2], "pk": bool(c[5])} for c in cols_raw
                            ],
                        }
                    )
                elif obj_type == "trigger":
                    triggers.append({"name": name, "sql": ddl})
                elif obj_type == "index":
                    indexes.append(name)

            return {
                "target": str(target),
                "format": "SQLite3",
                "dialect": "sqlite",
                "table_count": len(tables),
                "tables": tables,
                "index_count": len(indexes),
                "indexes": indexes[:50],
                "triggers": triggers[:20],
            }
        finally:
            conn.close()

    def inspect_sql_dump(self, sql_or_path: str | Path, target_name: str = "dump.sql") -> dict[str, Any]:
        p = Path(str(sql_or_path))
        if p.exists() and p.is_file():
            sql_text = p.read_text(encoding="utf-8", errors="ignore")
            target_label = str(p)
        else:
            sql_text = str(sql_or_path)
            target_label = target_name

        dialect = self._detect_sql_dialect(sql_text)
        tables: list[dict[str, Any]] = []
        for match in re.finditer(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[`\"\[]?([A-Za-z0-9_.]+)[`\"\]]?)\s*\((.*?)\);",
            sql_text,
            re.IGNORECASE | re.DOTALL,
        ):
            tname = match.group(1)
            body = match.group(2)
            columns: list[dict[str, str]] = []
            for line in body.splitlines():
                stripped = line.strip().rstrip(",")
                if not stripped or re.match(r"^(?:PRIMARY|FOREIGN|UNIQUE|CONSTRAINT|KEY|INDEX|CHECK)\b", stripped, re.IGNORECASE):
                    continue
                col_m = re.match(r'^[`"\[]?([A-Za-z0-9_]+)[`"\]]?\s+([A-Za-z0-9_(),\s]+)', stripped)
                if col_m:
                    columns.append({"name": col_m.group(1), "type": col_m.group(2).strip().split()[0]})
            tables.append({"name": tname, "column_count": len(columns), "columns": columns[:30]})

        inserts = len(re.findall(r"\bINSERT\s+INTO\b", sql_text, re.IGNORECASE))
        indexes = re.findall(r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_`\"]+)", sql_text, re.IGNORECASE)
        secret_hits = len(re.findall(r"(?i)(password|secret|api_key|token)\s*[:=]", sql_text))

        return {
            "target": target_label,
            "format": f"SQL Dump ({dialect})",
            "dialect": dialect,
            "table_count": len(tables),
            "tables": tables,
            "insert_statements": inserts,
            "indexes": [i.strip('`"') for i in indexes[:50]],
            "sensitive_field_warnings": secret_hits,
            "sample_redacted_preview": redact_secrets(sql_text[:400]),
        }

    def inspect_document_store(self, source_or_path: str | Path, target_name: str = "records.json") -> dict[str, Any]:
        p = Path(str(source_or_path))
        if p.exists() and p.is_file():
            raw = p.read_text(encoding="utf-8", errors="ignore")
            target_label = str(p)
        else:
            raw = str(source_or_path)
            target_label = target_name

        stripped = raw.strip()
        records: list[dict[str, Any]] = []
        fmt = "JSON"
        if stripped.startswith("[") or stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    records = [r for r in parsed if isinstance(r, dict)]
                elif isinstance(parsed, dict):
                    records = [parsed]
            except json.JSONDecodeError:
                fmt = "NDJSON"
                for line in stripped.splitlines():
                    line = line.strip()
                    if line:
                        try:
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                records.append(obj)
                        except json.JSONDecodeError:
                            pass
        else:
            fmt = "CSV"
            reader = csv.DictReader(io.StringIO(raw))
            records = list(reader)[:500]

        keys: set[str] = set()
        for r in records[:200]:
            keys.update(str(k) for k in r.keys())

        return {
            "target": target_label,
            "format": fmt,
            "dialect": "mongodb" if fmt in {"JSON", "NDJSON"} else "csv",
            "document_count": len(records),
            "inferred_fields": sorted(keys)[:80],
        }

    def inspect_any(self, path_or_payload: str | Path, target_name: str = "database.dat") -> dict[str, Any]:
        p = Path(str(path_or_payload))
        if p.exists() and p.is_file():
            head = p.read_bytes()[:16]
            if head == b"SQLite format 3\x00":
                return self.inspect_sqlite(p)
            if p.suffix.lower() in {".json", ".jsonl", ".ndjson", ".csv"}:
                return self.inspect_document_store(p)
            return self.inspect_sql_dump(p)

        text = str(path_or_payload).strip()
        if text.startswith("{") or text.startswith("[") or target_name.endswith((".json", ".jsonl", ".csv")):
            return self.inspect_document_store(text, target_name=target_name)
        return self.inspect_sql_dump(text, target_name=target_name)

    def _detect_sql_dialect(self, sql_text: str) -> str:
        up = sql_text.upper()
        if "TIMESTAMPTZ" in up or "JSONB" in up or "SERIAL" in up or "::TEXT" in up:
            return "postgresql"
        if "AUTO_INCREMENT" in up or "ENGINE=INNODB" in up or "`" in sql_text:
            return "mysql"
        if "NVARCHAR(" in up or "IDENTITY(1,1)" in up or "OBJECT_ID(" in up or "SYSUTCDATETIME" in up:
            return "mssql"
        if "VARCHAR2(" in up or "CLOB" in up or "SYSDATE" in up:
            return "oracle"
        if "AUTOINCREMENT" in up or "PRAGMA" in up:
            return "sqlite"
        return "ansi-sql"
