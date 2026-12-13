import type { ApiDevice, ApiFinding } from "../db";
import type { StoredSummary } from "../db/schema";

const SEVERITY_LEVELS = ["critical", "high", "medium", "low", "informational"] as const;
const SEVERITY_WEIGHTS: Record<string, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  informational: 0,
};

function severityRank(sev: string): number {
  const idx = SEVERITY_LEVELS.indexOf(sev.toLowerCase() as (typeof SEVERITY_LEVELS)[number]);
  return idx === -1 ? 99 : idx;
}

export function determinePostureRating(counts: Record<string, number>, riskScore: number): string {
  if ((counts.critical || 0) > 0 || riskScore >= 60) return "Critical Risk";
  if ((counts.high || 0) > 0 || riskScore >= 30) return "Elevated Risk";
  if ((counts.medium || 0) > 0 || riskScore >= 12) return "Moderate Exposure";
  if ((counts.low || 0) > 0 || riskScore > 0) return "Low Exposure";
  return "Minimal Exposure";
}

export function assessRisk(
  devicesScanned: number,
  devices: ApiDevice[],
  findings: ApiFinding[]
): { findings: ApiFinding[]; summary: StoredSummary; devices: ApiDevice[] } {
  const counts: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  };
  const hostCounts = new Map<string, Record<string, number>>();
  for (const d of devices) {
    hostCounts.set(d.ip, { critical: 0, high: 0, medium: 0, low: 0, informational: 0 });
  }

  const normalizedFindings: ApiFinding[] = findings.map((f) => {
    const rawSev = (f.severity || "").toLowerCase().trim();
    const sev = rawSev in SEVERITY_WEIGHTS ? rawSev : "informational";
    counts[sev] += 1;
    const hc = hostCounts.get(f.host_ip);
    if (hc) hc[sev] += 1;
    return {
      ...f,
      severity: sev,
      evidence: f.evidence || `Observed on ${f.host_ip}:${f.port ?? "host"} (${f.service}).`,
    };
  });

  const updatedDevices = devices.map((d) => {
    const hc = hostCounts.get(d.ip) || { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
    const rawHost = SEVERITY_LEVELS.reduce((sum, s) => sum + hc[s] * SEVERITY_WEIGHTS[s], 0);
    const hostScore = Math.min(100, rawHost);
    return {
      ...d,
      host_risk_score: hostScore,
      host_posture: determinePostureRating(hc, hostScore),
    };
  });

  const sortedFindings = [...normalizedFindings].sort((a, b) => {
    const r = severityRank(a.severity) - severityRank(b.severity);
    if (r !== 0) return r;
    if (a.host_ip !== b.host_ip) return a.host_ip.localeCompare(b.host_ip);
    if ((a.port || 0) !== (b.port || 0)) return (a.port || 0) - (b.port || 0);
    return a.rule_id.localeCompare(b.rule_id);
  });

  const openPortsTotal = updatedDevices.reduce((acc, d) => acc + (d.ports?.length || 0), 0);
  const rawScore = SEVERITY_LEVELS.reduce((sum, s) => sum + counts[s] * SEVERITY_WEIGHTS[s], 0);
  const riskScore = Math.min(100, rawScore);

  return {
    findings: sortedFindings,
    devices: updatedDevices,
    summary: {
      devices_scanned: devicesScanned,
      devices_reachable: updatedDevices.length,
      open_ports_total: openPortsTotal,
      findings_total: sortedFindings.length,
      severity_counts: counts,
      risk_score: riskScore,
      posture_rating: determinePostureRating(counts, riskScore),
    },
  };
}
