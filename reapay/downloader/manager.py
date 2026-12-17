"""SSRF-hardened artifact downloader & local importer (reapay.downloader)."""

from __future__ import annotations

import ipaddress
import shutil
import socket
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from reapay.core.config import sha256_file


class SSRFBlockedError(ValueError):
    """Raised when a URL resolves to a private, loopback, link-local, or disallowed address."""


class ArtifactDownloader:
    """Secure artifact downloader with domain allowlist, private IP blocking, size limit, and SHA-256 verification."""

    def __init__(
        self,
        allowed_domains: list[str] | None = None,
        max_bytes: int = 100 * 1024 * 1024,
        timeout_sec: int = 15,
    ) -> None:
        self.allowed_domains = [d.lower() for d in (allowed_domains or [])]
        self.max_bytes = max_bytes
        self.timeout_sec = timeout_sec

    def validate_url(self, url: str) -> urllib.parse.ParseResult:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise SSRFBlockedError(f"Blocked unsupported URL scheme: {parsed.scheme}")
        host = (parsed.hostname or "").lower()
        if not host:
            raise SSRFBlockedError("Missing hostname in URL.")

        if self.allowed_domains and not any(
            host == d or host.endswith(f".{d}") for d in self.allowed_domains
        ):
            raise SSRFBlockedError(f"Domain '{host}' is not in allowed_domains.")

        # Direct IP check
        try:
            ip = ipaddress.ip_address(host)
            self._assert_public_ip(ip)
            return parsed
        except ValueError:
            pass

        if host in {"localhost", "metadata.google.internal"}:
            raise SSRFBlockedError(f"Blocked internal hostname '{host}'.")

        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr_str = str(info[4][0]).split("%")[0]
                self._assert_public_ip(ipaddress.ip_address(addr_str))
        except socket.gaierror:
            # Offline/sandbox environments without DNS still validate host syntax above
            pass
        return parsed

    @staticmethod
    def _assert_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise SSRFBlockedError(f"Blocked non-public IP address: {ip}")

    def import_local(self, source_path: str | Path, dest_dir: str | Path) -> dict[str, Any]:
        src = Path(source_path)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Artifact not found: {src}")
        size = src.stat().st_size
        if size > self.max_bytes:
            raise ValueError(f"Artifact exceeds max_bytes ({size} > {self.max_bytes}).")
        dest_root = Path(dest_dir)
        dest_root.mkdir(parents=True, exist_ok=True)
        target = dest_root / src.name
        shutil.copy2(src, target)
        return {
            "source": str(src),
            "imported_path": str(target),
            "size_bytes": size,
            "sha256": sha256_file(target),
            "executed": False,
        }

    def fetch(
        self,
        url: str,
        dest_path: str | Path,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        self.validate_url(url)
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "REAPay-Downloader/2.0"})
        total = 0
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp, open(dest, "wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > self.max_bytes:
                    out.close()
                    dest.unlink(missing_ok=True)
                    raise ValueError("Download exceeded max_bytes limit.")
                out.write(chunk)
        digest = sha256_file(dest)
        if expected_sha256 and digest.lower() != expected_sha256.lower():
            dest.unlink(missing_ok=True)
            raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {digest}")
        return {"url": url, "path": str(dest), "size_bytes": total, "sha256": digest, "executed": False}
