"""Cryptography auditing engine (reapay.crypto)."""

from __future__ import annotations

import ast
from pathlib import Path

from reapay.core.config import sha256_bytes
from reapay.core.models import AnalysisFinding, EvidenceRecord, Severity


class CryptoAuditEngine:
    """Detect weak cryptographic algorithms, legacy hashes, insecure RNG, and hardcoded secret literals."""

    def audit_python_source(self, source: str, target_name: str = "crypto.py") -> list[AnalysisFinding]:
        digest = sha256_bytes(source.encode("utf-8", errors="ignore"))
        findings: list[AnalysisFinding] = []
        tree = ast.parse(source, filename=target_name)

        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in {"MODE_ECB", "DES", "ARC4", "Blowfish"}:
                findings.append(
                    AnalysisFinding(
                        severity=Severity.CRITICAL,
                        category="cryptography",
                        title=f"CWE-327: Weak Cipher / Mode `{node.attr}` (line {node.lineno})",
                        detail="Avoid ECB, DES, RC4, or Blowfish. Migrate to AES-256-GCM or ChaCha20-Poly1305.",
                        evidence=EvidenceRecord(source=target_name, sha256=digest, offset=f"line:{node.lineno}"),
                    )
                )
            elif isinstance(node, ast.Attribute) and node.attr in {"md5", "sha1"}:
                findings.append(
                    AnalysisFinding(
                        severity=Severity.WARNING,
                        category="cryptography",
                        title=f"CWE-328: Legacy Hash `{node.attr}` (line {node.lineno})",
                        detail="Replace MD5/SHA-1 with SHA-256/BLAKE2b for integrity or Argon2id/scrypt for password hashing.",
                        evidence=EvidenceRecord(source=target_name, sha256=digest, offset=f"line:{node.lineno}"),
                    )
                )
            elif isinstance(node, ast.Attribute) and node.attr in {"randint", "choice", "random"}:
                if isinstance(node.value, ast.Name) and node.value.id == "random":
                    findings.append(
                        AnalysisFinding(
                            severity=Severity.WARNING,
                            category="cryptography",
                            title=f"CWE-338: Non-CSPRNG `random.{node.attr}` (line {node.lineno})",
                            detail="Use Python's `secrets` module (`secrets.token_bytes`) for tokens, nonces, or keys.",
                            evidence=EvidenceRecord(source=target_name, sha256=digest, offset=f"line:{node.lineno}"),
                        )
                    )
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and any(k in t.id.upper() for k in ("KEY", "SECRET", "TOKEN", "PASSWORD")):
                        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)):
                            findings.append(
                                AnalysisFinding(
                                    severity=Severity.CRITICAL,
                                    category="cryptography",
                                    title=f"CWE-798: Hardcoded Secret Variable `{t.id}` (line {node.lineno})",
                                    detail="Secret literal detected in source; load keys from environment secrets or KMS (literal redacted).",
                                    evidence=EvidenceRecord(source=target_name, sha256=digest, offset=f"line:{node.lineno}", excerpt="[REDACTED]"),
                                )
                            )

        if not findings:
            findings.append(
                AnalysisFinding(
                    severity=Severity.INFO,
                    category="cryptography",
                    title="Baseline Python Cryptographic Audit Passed",
                    detail="No weak cipher modes, legacy hashes, or hardcoded key literals flagged in AST.",
                )
            )
        return findings

    def inspect_file(self, path: str | Path) -> list[AnalysisFinding]:
        p = Path(path)
        return self.audit_python_source(p.read_text(encoding="utf-8", errors="ignore"), target_name=p.name)
