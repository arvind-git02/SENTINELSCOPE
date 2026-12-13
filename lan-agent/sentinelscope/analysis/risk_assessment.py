"""Module 5: Risk Assessment engine for severity ordering, per-host scoring, and posture rating."""

from __future__ import annotations

from sentinelscope.config import SEVERITY_LEVELS, SEVERITY_WEIGHTS
from sentinelscope.models import AssessmentSummary, Device, Finding

_SEVERITY_ORDER = {level: idx for idx, level in enumerate(SEVERITY_LEVELS)}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings from critical down to informational, then by host IP and port."""
    def _key(f: Finding):
        sev_rank = _SEVERITY_ORDER.get(f.severity.lower(), 99)
        try:
            ip_tuple = tuple(int(x) for x in f.host_ip.split("."))
        except ValueError:
            ip_tuple = (0, 0, 0, 0)
        return (sev_rank, ip_tuple, f.port or 0, f.rule_id)

    return sorted(findings, key=_key)


def determine_posture_rating(counts: dict[str, int], risk_score: int) -> str:
    """Assign an overall exposure posture label from severity counts and risk score."""
    if counts.get("critical", 0) > 0 or risk_score >= 60:
        return "Critical Risk"
    if counts.get("high", 0) > 0 or risk_score >= 30:
        return "Elevated Risk"
    if counts.get("medium", 0) > 0 or risk_score >= 12:
        return "Moderate Exposure"
    if counts.get("low", 0) > 0 or risk_score > 0:
        return "Low Exposure"
    return "Minimal Exposure"


def assess_risk(
    devices_scanned: int,
    devices: list[Device],
    findings: list[Finding],
) -> tuple[list[Finding], AssessmentSummary]:
    """Normalize, sort, score per-host risk, and produce a structured AssessmentSummary."""
    valid_findings: list[Finding] = []
    counts = {level: 0 for level in SEVERITY_LEVELS}
    host_counts: dict[str, dict[str, int]] = {
        d.ip: {level: 0 for level in SEVERITY_LEVELS} for d in devices
    }

    for f in findings:
        sev = f.severity.lower().strip()
        if sev not in SEVERITY_LEVELS:
            sev = "informational"
        f.severity = sev
        if not f.evidence:
            f.evidence = f"Observed on {f.host_ip}:{f.port or 'host'} ({f.service})."
        counts[sev] += 1
        if f.host_ip in host_counts:
            host_counts[f.host_ip][sev] += 1
        valid_findings.append(f)

    for dev in devices:
        hc = host_counts.get(dev.ip, {level: 0 for level in SEVERITY_LEVELS})
        raw_host = sum(hc[sev] * SEVERITY_WEIGHTS[sev] for sev in SEVERITY_LEVELS)
        dev.host_risk_score = min(100, raw_host)
        dev.host_posture = determine_posture_rating(hc, dev.host_risk_score)

    sorted_findings = sort_findings(valid_findings)
    open_ports_total = sum(len(d.ports) for d in devices)
    raw_score = sum(counts[sev] * SEVERITY_WEIGHTS[sev] for sev in SEVERITY_LEVELS)
    risk_score = min(100, raw_score)
    posture = determine_posture_rating(counts, risk_score)

    summary = AssessmentSummary(
        devices_scanned=devices_scanned,
        devices_reachable=len(devices),
        open_ports_total=open_ports_total,
        findings_total=len(sorted_findings),
        severity_counts=counts,
        risk_score=risk_score,
        posture_rating=posture,
    )
    return sorted_findings, summary
