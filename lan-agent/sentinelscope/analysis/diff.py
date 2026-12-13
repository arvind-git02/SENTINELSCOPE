"""Assessment comparison engine to detect new/resolved hosts, ports, and findings across scans."""

from __future__ import annotations

from typing import Any

from sentinelscope.models import ScanRecord


def compare_scans(base: ScanRecord, target: ScanRecord) -> dict[str, Any]:
    """Compare a baseline ScanRecord against a target ScanRecord."""
    base_ips = {d.ip: d for d in base.devices}
    target_ips = {d.ip: d for d in target.devices}

    added_devices = sorted(set(target_ips) - set(base_ips))
    removed_devices = sorted(set(base_ips) - set(target_ips))
    common_devices = sorted(set(base_ips) & set(target_ips))

    base_ports = {
        (d.ip, p.port): {"ip": d.ip, "port": p.port, "service": p.service}
        for d in base.devices
        for p in d.ports
    }
    target_ports = {
        (d.ip, p.port): {"ip": d.ip, "port": p.port, "service": p.service}
        for d in target.devices
        for p in d.ports
    }

    opened_ports = [target_ports[k] for k in sorted(set(target_ports) - set(base_ports))]
    closed_ports = [base_ports[k] for k in sorted(set(base_ports) - set(target_ports))]

    base_findings = {(f.host_ip, f.port, f.rule_id): f for f in base.findings}
    target_findings = {(f.host_ip, f.port, f.rule_id): f for f in target.findings}

    new_findings = [target_findings[k].to_dict() for k in set(target_findings) - set(base_findings)]
    resolved_findings = [base_findings[k].to_dict() for k in set(base_findings) - set(target_findings)]
    persisting_count = len(set(base_findings) & set(target_findings))

    return {
        "base": {
            "scan_id": base.scan_id,
            "target": base.target,
            "created_at": base.created_at,
            "risk_score": base.summary.risk_score,
            "posture_rating": base.summary.posture_rating,
            "findings_total": base.summary.findings_total,
            "open_ports_total": base.summary.open_ports_total,
        },
        "target": {
            "scan_id": target.scan_id,
            "target": target.target,
            "created_at": target.created_at,
            "risk_score": target.summary.risk_score,
            "posture_rating": target.summary.posture_rating,
            "findings_total": target.summary.findings_total,
            "open_ports_total": target.summary.open_ports_total,
        },
        "risk_score_delta": target.summary.risk_score - base.summary.risk_score,
        "added_devices": added_devices,
        "removed_devices": removed_devices,
        "common_devices": common_devices,
        "opened_ports": opened_ports,
        "closed_ports": closed_ports,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persisting_findings_count": persisting_count,
    }
