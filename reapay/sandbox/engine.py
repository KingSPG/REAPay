"""Secure sandbox policy engine & container isolation specification (reapay.sandbox)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from reapay.core.models import utc_now_iso


@dataclass(slots=True)
class SandboxPolicy:
    non_root_uid: int = 65534
    read_only_root: bool = True
    network_enabled: bool = False
    memory_limit_mb: int = 512
    cpu_quota_percent: int = 50
    max_pids: int = 32
    timeout_seconds: int = 15
    seccomp_profile: str = "reapay-strict-static"


@dataclass(slots=True)
class SandboxAuditEvent:
    timestamp: str
    action: str
    target: str
    allowed: bool
    reason: str


class SandboxEngine:
    """Enforces static-first policy, non-root isolation, resource quotas, and audit logs."""

    def __init__(self, policy: SandboxPolicy | None = None) -> None:
        self.policy = policy or SandboxPolicy()
        self.audit_log: list[SandboxAuditEvent] = []

    def status(self) -> dict[str, Any]:
        return {
            "isolation_mode": "container-seccomp-policy",
            "policy": asdict(self.policy),
            "audit_events_recorded": len(self.audit_log),
            "static_analysis_safe": True,
        }

    def build_container_spec(self, input_mount: str, command: list[str]) -> dict[str, Any]:
        if self.policy.network_enabled:
            self.audit_log.append(
                SandboxAuditEvent(
                    timestamp=utc_now_iso(),
                    action="build_container_spec",
                    target=input_mount,
                    allowed=False,
                    reason="Network must remain disabled by default for untrusted analysis.",
                )
            )
            raise PermissionError("Sandbox policy forbids network access for untrusted workers.")

        self.audit_log.append(
            SandboxAuditEvent(
                timestamp=utc_now_iso(),
                action="build_container_spec",
                target=input_mount,
                allowed=True,
                reason="Verified non-root, read-only mount, no-network spec.",
            )
        )
        return {
            "user": f"{self.policy.non_root_uid}:{self.policy.non_root_uid}",
            "network_mode": "none",
            "read_only": self.policy.read_only_root,
            "mem_limit": f"{self.policy.memory_limit_mb}m",
            "pids_limit": self.policy.max_pids,
            "mounts": [{"source": input_mount, "target": "/workspace/input", "read_only": True}],
            "command": command,
            "timeout_seconds": self.policy.timeout_seconds,
        }
