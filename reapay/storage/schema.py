"""Storage repository & PostgreSQL DDL schema exporter (reapay.storage.schema)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .universal import DatabaseDialectManager, UniversalStorageRepository

POSTGRES_DDL = DatabaseDialectManager.generate_ddl("postgresql")


class StorageRepository(UniversalStorageRepository):
    """Backwards-compatible alias for UniversalStorageRepository defaulting to SQLite or REAPAY_DATABASE_URL."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        super().__init__(db_path)

    def get_ddl(self, dialect: str = "postgresql") -> str:
        return DatabaseDialectManager.generate_ddl(dialect)
