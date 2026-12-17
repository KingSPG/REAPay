"""Pure-Python byte/regex signature & packer rule engine (reapay.signatures)."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class SignatureRule:
    rule_id: str
    category: str
    description: str
    severity: str = "info"
    pattern_bytes: bytes | None = None
    pattern_regex: str | None = None


DEFAULT_RULES: tuple[SignatureRule, ...] = (
    SignatureRule(
        rule_id="packer.upx",
        category="packer",
        description="UPX executable packer signature",
        severity="warning",
        pattern_bytes=b"UPX!",
    ),
    SignatureRule(
        rule_id="packer.pyinstaller",
        category="bundle",
        description="PyInstaller MEIPASS archive marker",
        severity="info",
        pattern_bytes=b"MEI\x0c\x0b\x0a\x0b\x0e",
    ),
    SignatureRule(
        rule_id="runtime.cpython_ext",
        category="python",
        description="CPython C-extension module init export",
        severity="info",
        pattern_regex=r"PyInit_[A-Za-z0-9_]+",
    ),
    SignatureRule(
        rule_id="crypto.aes_sbox_marker",
        category="cryptography",
        description="AES encryption / cipher reference string",
        severity="info",
        pattern_regex=r"AES-(?:128|192|256)-(?:GCM|CBC|ECB|CTR)",
    ),
    SignatureRule(
        rule_id="obfuscation.eval_b64",
        category="obfuscation",
        description="Base64 + dynamic exec/eval loader pattern",
        severity="warning",
        pattern_regex=r"(?:exec|eval)\s*\([^\n]{0,60}b64decode",
    ),
)


class SignatureEngine:
    """Scan files or byte buffers against built-in and custom REAPay signature rules."""

    def __init__(self, rules: list[SignatureRule] | None = None) -> None:
        self.rules: list[SignatureRule] = list(DEFAULT_RULES)
        if rules:
            self.rules.extend(rules)

    def add_rule(self, rule: SignatureRule) -> None:
        self.rules.append(rule)

    def scan_bytes(self, data: bytes, target_name: str = "buffer") -> dict[str, Any]:
        matches: list[dict[str, Any]] = []
        text = data.decode("utf-8", errors="ignore")

        for rule in self.rules:
            offsets: list[int] = []
            if rule.pattern_bytes:
                start = 0
                while len(offsets) < 10:
                    idx = data.find(rule.pattern_bytes, start)
                    if idx == -1:
                        break
                    offsets.append(idx)
                    start = idx + 1
            elif rule.pattern_regex:
                for m in re.finditer(rule.pattern_regex, text):
                    offsets.append(m.start())
                    if len(offsets) >= 10:
                        break

            if offsets:
                matches.append(
                    {
                        "rule_id": rule.rule_id,
                        "category": rule.category,
                        "severity": rule.severity,
                        "description": rule.description,
                        "match_count": len(offsets),
                        "sample_offsets": [hex(o) for o in offsets[:5]],
                    }
                )

        return {
            "target": target_name,
            "bytes_scanned": len(data),
            "rules_evaluated": len(self.rules),
            "matches_found": len(matches),
            "matches": matches,
        }

    def scan_file(self, path: str | Path) -> dict[str, Any]:
        p = Path(path)
        return self.scan_bytes(p.read_bytes(), target_name=str(p))

    def list_rules(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in self.rules:
            d = asdict(r)
            if d["pattern_bytes"] is not None:
                d["pattern_bytes"] = d["pattern_bytes"].hex()
            out.append(d)
        return out
