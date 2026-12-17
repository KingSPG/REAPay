"""Configuration, logging, hashing, and secret redaction utilities for REAPay."""

from __future__ import annotations

import hashlib
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urlunparse

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}

SECRET_PATTERNS = [
    re.compile(r"(sk-[A-Za-z0-9]{16,})"),
    re.compile(r"(ghp_[A-Za-z0-9]{20,})"),
    re.compile(r"(AIza[0-9A-Za-z\-_]{20,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE),
]


def redact_secrets(text: str) -> str:
    masked = text
    for pattern in SECRET_PATTERNS:
        masked = pattern.sub("[REDACTED_SECRET]", masked)
    return masked


def redact_database_url(url: str) -> str:
    """Redact credentials from any database connection URL before logging or display."""
    if not url or "://" not in url:
        return url
    parsed = urlparse(url)
    if parsed.password:
        user = parsed.username or ""
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        netloc = f"{user}:***@{host}{port}" if user else f"***@{host}{port}"
        return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    return url


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = redact_secrets(v)
    return cleaned


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(slots=True)
class REAPayConfig:
    ai_provider: str = "deterministic-local"
    model: str = "reapay-core"
    api_base_url: str | None = None
    database_url: str = field(default_factory=lambda: os.getenv("REAPAY_DATABASE_URL", "sqlite:///./data/reapay.db"))
    max_artifact_bytes: int = 100 * 1024 * 1024
    sandbox_timeout_sec: int = 15
    sandbox_memory_mb: int = 512
    sandbox_network_enabled: bool = False
    allowed_download_domains: list[str] = field(default_factory=list)
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "REAPayConfig":
        return cls(
            ai_provider=os.getenv("REAPAY_AI_PROVIDER", "deterministic-local"),
            model=os.getenv("REAPAY_AI_MODEL", "reapay-core"),
            api_base_url=os.getenv("REAPAY_AI_BASE_URL"),
            database_url=os.getenv("REAPAY_DATABASE_URL", "sqlite:///./data/reapay.db"),
            log_level=os.getenv("REAPAY_LOG_LEVEL", "INFO"),
        )


def get_logger(name: str = "reapay", level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    return logger
