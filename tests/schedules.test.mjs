import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import esbuild from "esbuild";

const built = esbuild.buildSync({
  entryPoints: [path.resolve("lib/schedules.ts")],
  bundle: true,
  platform: "node",
  format: "cjs",
  external: ["@netlify/database", "drizzle-orm", "bcryptjs"],
  write: false,
});

const mod = { exports: {} };
const require = createRequire(import.meta.url);
vm.runInNewContext(built.outputFiles[0].text, {
  module: mod,
  exports: mod.exports,
  require,
  Buffer,
  process,
  console,
});

const {
  isAgentOnline,
  validateScheduleInput,
  computeNextRunAtUtc,
  buildCompletionAlertsFromDiff,
} = mod.exports;

test("validateScheduleInput validates daily and weekly UTC schedules", () => {
  const daily = validateScheduleInput({ frequency: "daily", time_utc: "03:30" });
  assert.equal(daily.frequency, "daily");
  assert.equal(daily.timeUtc, "03:30");
  assert.equal(daily.dayOfWeek, null);

  const weekly = validateScheduleInput({ frequency: "weekly", time_utc: "21:15", day_of_week: 5 });
  assert.equal(weekly.frequency, "weekly");
  assert.equal(weekly.dayOfWeek, 5);

  assert.throws(() => validateScheduleInput({ frequency: "hourly", time_utc: "03:00" }));
  assert.throws(() => validateScheduleInput({ frequency: "daily", time_utc: "25:99" }));
  assert.throws(() => validateScheduleInput({ frequency: "weekly", time_utc: "08:00", day_of_week: 9 }));
});

test("computeNextRunAtUtc calculates next UTC occurrence cleanly", () => {
  // Before target time same day -> runs today
  const sameDay = computeNextRunAtUtc({
    frequency: "daily",
    timeUtc: "14:00",
    after: new Date("2026-12-14T10:00:00Z"),
  });
  assert.equal(sameDay, "2026-12-14T14:00:00.000Z");

  // At or past target time -> advances to tomorrow
  const nextDay = computeNextRunAtUtc({
    frequency: "daily",
    timeUtc: "10:00",
    after: new Date("2026-12-14T10:00:00Z"),
  });
  assert.equal(nextDay, "2026-12-15T10:00:00.000Z");

  // Weekly: 2026-12-14 is Monday (UTC day 1); schedule for Friday (day 5)
  const weeklyFri = computeNextRunAtUtc({
    frequency: "weekly",
    timeUtc: "09:30",
    dayOfWeek: 5,
    after: new Date("2026-12-14T08:00:00Z"),
  });
  assert.equal(weeklyFri, "2026-12-18T09:30:00.000Z");

  // Weekly already passed earlier today -> advances +7 days
  const weeklyNext = computeNextRunAtUtc({
    frequency: "weekly",
    timeUtc: "07:00",
    dayOfWeek: 1,
    after: new Date("2026-12-14T08:00:00Z"),
  });
  assert.equal(weeklyNext, "2026-12-21T07:00:00.000Z");
});

test("isAgentOnline respects 15s heartbeat window", () => {
  const now = Date.parse("2026-12-14T10:00:20Z");
  assert.equal(isAgentOnline("2026-12-14T10:00:10Z", now), true);
  assert.equal(isAgentOnline("2026-12-14T10:00:00Z", now), false);
  assert.equal(isAgentOnline(null, now), false);
});

test("buildCompletionAlertsFromDiff emits alerts for new devices, opened ports, and new critical/high findings only", () => {
  const baseScan = {
    scan_id: "scan-base",
    target: "192.168.1.0/24",
    profile: "quick",
    status: "completed",
    created_at: "2026-12-13T10:00:00Z",
    completed_at: "2026-12-13T10:01:00Z",
    duration_seconds: 12,
    engine: "agent-python",
    authorization_confirmed: true,
    authorized_owner: "Admin",
    agent_id: "agt-1",
    created_by: "admin",
    progress: 100,
    current_stage: "Completed",
    error: null,
    summary: {
      devices_scanned: 254,
      devices_reachable: 1,
      open_ports_total: 1,
      findings_total: 1,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 1, informational: 0 },
      risk_score: 2,
      posture_rating: "Low Exposure",
    },
    activity_log: [],
    check_matrix: [],
    devices: [
      {
        ip: "192.168.1.10",
        hostname: "pc",
        mac: "",
        vendor: "",
        os_guess: "Windows",
        status: "reachable",
        discovery_method: "icmp",
        latency_ms: 1.0,
        host_risk_score: 2,
        host_posture: "Low Exposure",
        ports: [{ port: 22, protocol: "tcp", state: "open", service: "ssh", product: "", version: "", banner: "", tls_info: {}, http_info: {}, extra: {} }],
        port_state_counts: { open: 1, closed: 19, filtered: 0 },
      },
    ],
    findings: [
      {
        finding_id: "FND-0001",
        rule_id: "SVC-SSH-01",
        title: "SSH",
        severity: "low",
        category: "Remote Admin",
        host_ip: "192.168.1.10",
        port: 22,
        protocol: "tcp",
        service: "ssh",
        description: "SSH open",
        evidence: "SSH banner",
        remediation: "Use keys",
        context_note: "",
      },
    ],
  };

  const targetScan = {
    ...baseScan,
    scan_id: "scan-next",
    created_at: "2026-12-14T10:00:00Z",
    completed_at: "2026-12-14T10:01:00Z",
    devices: [
      baseScan.devices[0],
      {
        ip: "192.168.1.50",
        hostname: "new-host",
        mac: "",
        vendor: "",
        os_guess: "Windows",
        status: "reachable",
        discovery_method: "tcp",
        latency_ms: 2.0,
        host_risk_score: 25,
        host_posture: "Critical Risk",
        ports: [{ port: 23, protocol: "tcp", state: "open", service: "telnet", product: "", version: "", banner: "", tls_info: {}, http_info: {}, extra: {} }],
        port_state_counts: { open: 1, closed: 19, filtered: 0 },
      },
    ],
    findings: [
      ...baseScan.findings,
      {
        finding_id: "FND-0002",
        rule_id: "SVC-TELNET-01",
        title: "Cleartext Telnet Exposed",
        severity: "critical",
        category: "Service Security",
        host_ip: "192.168.1.50",
        port: 23,
        protocol: "tcp",
        service: "telnet",
        description: "Telnet open",
        evidence: "Telnet open",
        remediation: "Disable Telnet",
        context_note: "",
      },
      {
        finding_id: "FND-0003",
        rule_id: "SVC-INFO-01",
        title: "Info Banner",
        severity: "low",
        category: "Info",
        host_ip: "192.168.1.50",
        port: 23,
        protocol: "tcp",
        service: "telnet",
        description: "Low notice",
        evidence: "Info",
        remediation: "Review",
        context_note: "",
      },
    ],
  };

  const alerts = buildCompletionAlertsFromDiff(baseScan, targetScan, "sch-abc");
  assert.equal(alerts.length, 3);
  assert.equal(alerts[0].alert_type, "new_device");
  assert.ok(alerts[0].message.includes("192.168.1.50"));
  assert.equal(alerts[1].alert_type, "opened_port");
  assert.ok(alerts[1].message.includes("192.168.1.50:23"));
  assert.equal(alerts[2].alert_type, "critical_high_finding");
  assert.equal(alerts[2].severity, "critical");
  assert.ok(alerts[2].message.includes("Cleartext Telnet Exposed"));
  assert.ok(!alerts[2].message.includes("Info Banner"), "Should not alert on low severity findings");
});
