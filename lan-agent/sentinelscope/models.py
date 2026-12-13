"""Typed domain models for SENTINELSCOPE scans, devices, ports, and findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    service_description: str = ""
    version: str = ""
    banner: str = ""
    latency_ms: float | None = None
    http_info: dict[str, Any] | None = None
    tls_info: dict[str, Any] | None = None
    extra_info: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Device:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_guess: str = ""
    status: str = "reachable"
    discovery_method: str = "tcp-probe"
    latency_ms: float | None = None
    host_risk_score: int = 0
    host_posture: str = "Minimal Exposure"
    ports: list[PortResult] = field(default_factory=list)
    port_state_counts: dict[str, int] = field(
        default_factory=lambda: {"open": 0, "closed": 0, "filtered": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ports"] = [p.to_dict() for p in self.ports]
        return data


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    category: str
    host_ip: str
    port: int | None
    protocol: str
    service: str
    description: str
    evidence: str
    remediation: str
    context_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AssessmentSummary:
    devices_scanned: int = 0
    devices_reachable: int = 0
    open_ports_total: int = 0
    findings_total: int = 0
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        }
    )
    risk_score: int = 0
    posture_rating: str = "Minimal Exposure"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanRecord:
    scan_id: str
    target: str
    profile: str
    status: str
    created_at: str
    completed_at: str | None = None
    duration_seconds: float | None = None
    engine: str = "python"
    authorization_confirmed: bool = False
    authorized_owner: str = ""
    notes: str = ""
    agent_id: str = ""
    created_by: str = ""
    progress: int = 0
    current_stage: str = "queued"
    error: str | None = None
    devices: list[Device] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: AssessmentSummary = field(default_factory=AssessmentSummary)
    activity_log: list[dict[str, str]] = field(default_factory=list)
    check_matrix: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "profile": self.profile,
            "status": self.status,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "engine": self.engine,
            "authorization_confirmed": self.authorization_confirmed,
            "authorized_owner": self.authorized_owner,
            "notes": self.notes,
            "agent_id": self.agent_id,
            "created_by": self.created_by,
            "progress": self.progress,
            "current_stage": self.current_stage,
            "error": self.error,
            "devices": [d.to_dict() for d in self.devices],
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary.to_dict(),
            "activity_log": list(self.activity_log),
            "check_matrix": list(self.check_matrix),
        }
