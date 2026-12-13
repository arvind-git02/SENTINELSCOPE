import type { ApiFinding, ApiScanRecord } from "../db";

export function compareScans(base: ApiScanRecord, target: ApiScanRecord) {
  const baseIps = new Set(base.devices.map((d) => d.ip));
  const targetIps = new Set(target.devices.map((d) => d.ip));

  const addedDevices = [...targetIps].filter((ip) => !baseIps.has(ip)).sort();
  const removedDevices = [...baseIps].filter((ip) => !targetIps.has(ip)).sort();
  const commonDevices = [...baseIps].filter((ip) => targetIps.has(ip)).sort();

  const basePorts = new Map<string, { ip: string; port: number; service: string }>();
  for (const d of base.devices) {
    for (const p of d.ports || []) {
      basePorts.set(`${d.ip}:${p.port}`, { ip: d.ip, port: p.port, service: p.service });
    }
  }
  const targetPorts = new Map<string, { ip: string; port: number; service: string }>();
  for (const d of target.devices) {
    for (const p of d.ports || []) {
      targetPorts.set(`${d.ip}:${p.port}`, { ip: d.ip, port: p.port, service: p.service });
    }
  }

  const openedPorts = [...targetPorts.entries()]
    .filter(([k]) => !basePorts.has(k))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, v]) => v);

  const closedPorts = [...basePorts.entries()]
    .filter(([k]) => !targetPorts.has(k))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, v]) => v);

  const fKey = (f: ApiFinding) => `${f.host_ip}|${f.port ?? ""}|${f.rule_id}`;
  const baseFnd = new Map<string, ApiFinding>();
  for (const f of base.findings) baseFnd.set(fKey(f), f);
  const targetFnd = new Map<string, ApiFinding>();
  for (const f of target.findings) targetFnd.set(fKey(f), f);

  const newFindings = [...targetFnd.entries()]
    .filter(([k]) => !baseFnd.has(k))
    .map(([, v]) => v);
  const resolvedFindings = [...baseFnd.entries()]
    .filter(([k]) => !targetFnd.has(k))
    .map(([, v]) => v);
  const persistingCount = [...baseFnd.keys()].filter((k) => targetFnd.has(k)).length;

  return {
    base: {
      scan_id: base.scan_id,
      target: base.target,
      created_at: base.created_at,
      risk_score: base.summary.risk_score,
      posture_rating: base.summary.posture_rating,
      findings_total: base.summary.findings_total,
      open_ports_total: base.summary.open_ports_total,
    },
    target: {
      scan_id: target.scan_id,
      target: target.target,
      created_at: target.created_at,
      risk_score: target.summary.risk_score,
      posture_rating: target.summary.posture_rating,
      findings_total: target.summary.findings_total,
      open_ports_total: target.summary.open_ports_total,
    },
    risk_score_delta: target.summary.risk_score - base.summary.risk_score,
    added_devices: addedDevices,
    removed_devices: removedDevices,
    common_devices: commonDevices,
    opened_ports: openedPorts,
    closed_ports: closedPorts,
    new_findings: newFindings,
    resolved_findings: resolvedFindings,
    persisting_findings_count: persistingCount,
  };
}
