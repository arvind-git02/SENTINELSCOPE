import crypto from "node:crypto";
import { and, desc, eq, inArray, ne } from "drizzle-orm";
import {
  ensureDbReady,
  getScan,
  saveScan,
  setSetting,
  typedDb,
  type ApiScanRecord,
} from "../db";
import { agents, alerts, scanSchedules, scans } from "../db/schema";
import { compareScans } from "./diff";
import { validateAuthorization, validatePorts, validateTarget, ValidationError } from "./validators";

export const AGENT_ONLINE_WINDOW_MS = 15_000;
const TIME_UTC_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;

export function isAgentOnline(lastSeenAt: string | null | undefined, nowMs = Date.now()): boolean {
  if (!lastSeenAt) return false;
  const ms = Date.parse(lastSeenAt);
  if (Number.isNaN(ms)) return false;
  return nowMs - ms <= AGENT_ONLINE_WINDOW_MS;
}

export function validateScheduleInput(raw: {
  frequency?: unknown;
  time_utc?: unknown;
  day_of_week?: unknown;
}) {
  const freq = String(raw.frequency || "").trim().toLowerCase();
  if (freq !== "daily" && freq !== "weekly") {
    throw new ValidationError("Schedule frequency must be 'daily' or 'weekly'.");
  }
  const timeUtc = String(raw.time_utc || "").trim();
  if (!TIME_UTC_RE.test(timeUtc)) {
    throw new ValidationError("Scheduled UTC time must be in HH:MM 24-hour format.");
  }
  let dayOfWeek: number | null = null;
  if (freq === "weekly") {
    const parsedDay = Number(raw.day_of_week);
    if (!Number.isInteger(parsedDay) || parsedDay < 0 || parsedDay > 6) {
      throw new ValidationError("Weekly schedules require a UTC day_of_week between 0 (Sun) and 6 (Sat).");
    }
    dayOfWeek = parsedDay;
  }
  return { frequency: freq as "daily" | "weekly", timeUtc, dayOfWeek };
}

export function computeNextRunAtUtc(options: {
  frequency: string;
  timeUtc: string;
  dayOfWeek?: number | null;
  after?: Date;
}): string {
  const now = options.after ? new Date(options.after.getTime()) : new Date();
  const match = TIME_UTC_RE.exec(options.timeUtc);
  if (!match) {
    throw new ValidationError("Invalid UTC time format.");
  }
  const hour = Number(match[1]);
  const minute = Number(match[2]);

  if (options.frequency === "daily") {
    const candidate = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), hour, minute, 0, 0)
    );
    if (candidate.getTime() <= now.getTime()) {
      candidate.setUTCDate(candidate.getUTCDate() + 1);
    }
    return candidate.toISOString();
  }

  const targetDow = Number.isInteger(options.dayOfWeek) ? Number(options.dayOfWeek) : 0;
  const currentDow = now.getUTCDay();
  let daysAhead = (targetDow - currentDow + 7) % 7;
  const candidate = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + daysAhead, hour, minute, 0, 0)
  );
  if (candidate.getTime() <= now.getTime()) {
    candidate.setUTCDate(candidate.getUTCDate() + 7);
  }
  return candidate.toISOString();
}

export async function createQueuedScanJob(params: {
  target: string;
  profile: string;
  customPorts?: string;
  authorizedOwner?: string;
  authorizationConfirmed: boolean;
  useNmap?: boolean;
  agentId: string;
  createdBy: string;
  scheduleId?: string;
  queueReason?: string;
}): Promise<ApiScanRecord> {
  const [, owner] = validateAuthorization(params.authorizationConfirmed, params.authorizedOwner || "");
  const validatedTarget = validateTarget(params.target);
  const cleanProfile = (params.profile || "quick").trim().toLowerCase();
  const ports = validatePorts(cleanProfile, params.customPorts || "");
  const useNmap = Boolean(params.useNmap);

  const agentRows = await typedDb()
    .select()
    .from(agents)
    .where(eq(agents.agentId, params.agentId))
    .limit(1);
  const agent = agentRows[0];
  if (!agent) {
    throw new Error("Selected LAN agent was not found.");
  }

  const now = new Date();
  const stamp = now.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
  const scanId = `scan-${stamp}-${crypto.randomBytes(3).toString("hex")}`;
  const engine = useNmap ? "agent-nmap+python" : "agent-python";
  const prefix = params.queueReason ? `[${params.queueReason}] ` : "";

  const record: ApiScanRecord = {
    scan_id: scanId,
    target: validatedTarget.normalized,
    profile: cleanProfile,
    status: "queued",
    created_at: now.toISOString(),
    completed_at: null,
    duration_seconds: null,
    engine,
    authorization_confirmed: true,
    authorized_owner: owner,
    agent_id: params.agentId,
    schedule_id: params.scheduleId || "",
    created_by: params.createdBy,
    progress: 1,
    current_stage: `${prefix}Queued for LAN agent '${agent.name}'...`,
    error: null,
    summary: {
      devices_scanned: validatedTarget.hosts.length,
      devices_reachable: 0,
      open_ports_total: 0,
      findings_total: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
      risk_score: 0,
      posture_rating: "Minimal Exposure",
    },
    activity_log: [
      {
        time: now.toISOString().slice(11, 19),
        level: "info",
        stage: "queue",
        message: `${prefix}Queued ${validatedTarget.normalized} (${ports.length} ports) for LAN agent '${agent.name}'.`,
      },
    ],
    check_matrix: [],
    devices: [],
    findings: [],
  };

  await saveScan(record);
  await setSetting(
    `job_params:${scanId}`,
    JSON.stringify({
      scan_id: scanId,
      raw_target: validatedTarget.raw_input,
      target: validatedTarget.normalized,
      hosts: validatedTarget.hosts,
      profile: cleanProfile,
      ports,
      use_nmap: useNmap,
    })
  );

  return record;
}

export interface AlertDraft {
  schedule_id: string | null;
  scan_id: string | null;
  baseline_scan_id: string | null;
  alert_type: "missed_run" | "new_device" | "opened_port" | "critical_high_finding" | "validation_failed";
  severity: "critical" | "high" | "medium" | "info";
  target: string;
  profile: string;
  title: string;
  message: string;
}

export function buildCompletionAlertsFromDiff(
  prevScan: ApiScanRecord,
  currentScan: ApiScanRecord,
  scheduleId: string | null
): AlertDraft[] {
  const diff = compareScans(prevScan, currentScan);
  const drafts: AlertDraft[] = [];

  if (diff.added_devices.length > 0) {
    drafts.push({
      schedule_id: scheduleId,
      scan_id: currentScan.scan_id,
      baseline_scan_id: prevScan.scan_id,
      alert_type: "new_device",
      severity: "medium",
      target: currentScan.target,
      profile: currentScan.profile,
      title: `${diff.added_devices.length} new device(s) detected on ${currentScan.target}`,
      message: `Newly discovered IP(s): ${diff.added_devices.slice(0, 8).join(", ")}${
        diff.added_devices.length > 8 ? ` (+${diff.added_devices.length - 8} more)` : ""
      }.`,
    });
  }

  if (diff.opened_ports.length > 0) {
    const portPreview = diff.opened_ports
      .slice(0, 8)
      .map((p) => `${p.ip}:${p.port} (${p.service || "tcp"})`)
      .join(", ");
    drafts.push({
      schedule_id: scheduleId,
      scan_id: currentScan.scan_id,
      baseline_scan_id: prevScan.scan_id,
      alert_type: "opened_port",
      severity: "high",
      target: currentScan.target,
      profile: currentScan.profile,
      title: `${diff.opened_ports.length} newly opened port(s) on ${currentScan.target}`,
      message: `Newly opened: ${portPreview}${
        diff.opened_ports.length > 8 ? ` (+${diff.opened_ports.length - 8} more)` : ""
      }.`,
    });
  }

  const urgentNewFindings = diff.new_findings.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  );
  if (urgentNewFindings.length > 0) {
    const hasCrit = urgentNewFindings.some((f) => f.severity === "critical");
    const summaryList = urgentNewFindings
      .slice(0, 5)
      .map((f) => `[${f.severity.toUpperCase()}] ${f.host_ip}${f.port ? `:${f.port}` : ""} ${f.title}`)
      .join("; ");
    drafts.push({
      schedule_id: scheduleId,
      scan_id: currentScan.scan_id,
      baseline_scan_id: prevScan.scan_id,
      alert_type: "critical_high_finding",
      severity: hasCrit ? "critical" : "high",
      target: currentScan.target,
      profile: currentScan.profile,
      title: `${urgentNewFindings.length} new critical/high finding(s) on ${currentScan.target}`,
      message: `${summaryList}${
        urgentNewFindings.length > 5 ? ` (+${urgentNewFindings.length - 5} more)` : ""
      }`,
    });
  }

  return drafts;
}

export async function insertAlert(draft: AlertDraft, createdAtIso = new Date().toISOString()) {
  await ensureDbReady();
  const alertId = `alr-${crypto.randomBytes(5).toString("hex")}`;
  await typedDb().insert(alerts).values({
    alertId,
    scheduleId: draft.schedule_id,
    scanId: draft.scan_id,
    baselineScanId: draft.baseline_scan_id,
    alertType: draft.alert_type,
    severity: draft.severity,
    target: draft.target,
    profile: draft.profile,
    title: draft.title.slice(0, 220),
    message: draft.message.slice(0, 1000),
    acknowledged: false,
    createdAt: createdAtIso,
  });
  return alertId;
}

export async function recordAlertsForCompletedScan(completedScan: ApiScanRecord): Promise<number> {
  if (completedScan.status !== "completed") return 0;
  await ensureDbReady();
  const db = typedDb();

  let linkedScheduleId: string | null = completedScan.schedule_id || null;
  if (!linkedScheduleId) {
    const matchingSchedules = await db
      .select({ scheduleId: scanSchedules.scheduleId })
      .from(scanSchedules)
      .where(
        and(
          eq(scanSchedules.target, completedScan.target),
          eq(scanSchedules.profile, completedScan.profile),
          eq(scanSchedules.paused, false)
        )
      )
      .limit(1);
    if (!matchingSchedules[0]) {
      return 0;
    }
    linkedScheduleId = matchingSchedules[0].scheduleId;
  }

  const prevRows = await db
    .select({ scanId: scans.scanId })
    .from(scans)
    .where(
      and(
        eq(scans.target, completedScan.target),
        eq(scans.profile, completedScan.profile),
        eq(scans.status, "completed"),
        ne(scans.scanId, completedScan.scan_id)
      )
    )
    .orderBy(desc(scans.completedAt), desc(scans.createdAt))
    .limit(1);

  if (!prevRows[0]) return 0;
  const prevScan = await getScan(prevRows[0].scanId);
  if (!prevScan) return 0;

  const drafts = buildCompletionAlertsFromDiff(prevScan, completedScan, linkedScheduleId);
  const nowIso = new Date().toISOString();
  for (const draft of drafts) {
    await insertAlert(draft, nowIso);
  }
  return drafts.length;
}

export type ScheduleExecutionOutcome = "queued" | "missed" | "skipped_duplicate" | "validation_failed";

export async function evaluateDueScheduleRow(
  sched: typeof scanSchedules.$inferSelect,
  now = new Date()
): Promise<{ outcome: ScheduleExecutionOutcome; scanId?: string; reason?: string }> {
  const db = typedDb();
  const nowIso = now.toISOString();
  const nextRunAt = computeNextRunAtUtc({
    frequency: sched.frequency,
    timeUtc: sched.timeUtc,
    dayOfWeek: sched.dayOfWeek,
    after: now,
  });

  // 1. Re-validate authorization, target, and ports on every scheduled run
  let normalizedTarget = sched.target;
  try {
    validateAuthorization(Boolean(sched.authorizationConfirmed), sched.authorizedOwner || "");
    const vt = validateTarget(sched.target);
    normalizedTarget = vt.normalized;
    validatePorts(sched.profile, sched.customPorts || "");
  } catch (err) {
    const reason = err instanceof ValidationError ? err.message : "Target re-validation failed.";
    await db
      .update(scanSchedules)
      .set({
        nextRunAt,
        lastRunAt: nowIso,
        lastRunStatus: "validation_failed",
        lastError: reason,
      })
      .where(eq(scanSchedules.scheduleId, sched.scheduleId));
    await insertAlert(
      {
        schedule_id: sched.scheduleId,
        scan_id: null,
        baseline_scan_id: null,
        alert_type: "validation_failed",
        severity: "high",
        target: sched.target,
        profile: sched.profile,
        title: `Scheduled scan blocked: ${sched.name}`,
        message: `Target re-validation failed: ${reason}`,
      },
      nowIso
    );
    return { outcome: "validation_failed", reason };
  }

  // 2. Duplicate job prevention: skip if an active scan exists for this schedule or (agent, target, profile)
  const activeStatuses = ["queued", "running", "cancelling"];
  const activeForSchedule = await db
    .select({ scanId: scans.scanId })
    .from(scans)
    .where(and(eq(scans.scheduleId, sched.scheduleId), inArray(scans.status, activeStatuses)))
    .limit(1);
  const activeForTuple = await db
    .select({ scanId: scans.scanId })
    .from(scans)
    .where(
      and(
        eq(scans.agentId, sched.agentId),
        eq(scans.target, normalizedTarget),
        eq(scans.profile, sched.profile),
        inArray(scans.status, activeStatuses)
      )
    )
    .limit(1);

  if (activeForSchedule.length > 0 || activeForTuple.length > 0) {
    const existingId = activeForSchedule[0]?.scanId || activeForTuple[0]?.scanId;
    const reason = `Skipped duplicate job; scan '${existingId}' is still active.`;
    await db
      .update(scanSchedules)
      .set({
        nextRunAt,
        lastRunAt: nowIso,
        lastRunStatus: "skipped_duplicate",
        lastError: reason,
      })
      .where(eq(scanSchedules.scheduleId, sched.scheduleId));
    return { outcome: "skipped_duplicate", reason };
  }

  // 3. Check if assigned LAN agent is online
  const agentRows = await db
    .select()
    .from(agents)
    .where(eq(agents.agentId, sched.agentId))
    .limit(1);
  const agent = agentRows[0];
  if (!agent || !isAgentOnline(agent.lastSeenAt, now.getTime())) {
    const agentLabel = agent ? `'${agent.name}'` : `'${sched.agentId}'`;
    const reason = `Assigned LAN agent ${agentLabel} is offline.`;
    await db
      .update(scanSchedules)
      .set({
        nextRunAt,
        lastRunAt: nowIso,
        lastRunStatus: "missed",
        lastError: reason,
      })
      .where(eq(scanSchedules.scheduleId, sched.scheduleId));
    await insertAlert(
      {
        schedule_id: sched.scheduleId,
        scan_id: null,
        baseline_scan_id: null,
        alert_type: "missed_run",
        severity: "high",
        target: normalizedTarget,
        profile: sched.profile,
        title: `Missed scheduled scan: ${sched.name}`,
        message: `Scheduled ${sched.frequency} scan of ${normalizedTarget} (${sched.profile}) did not run because LAN agent ${agentLabel} was offline.`,
      },
      nowIso
    );
    return { outcome: "missed", reason };
  }

  // 4. Queue job only (the local LAN agent performs all network scanning)
  const record = await createQueuedScanJob({
    target: normalizedTarget,
    profile: sched.profile,
    customPorts: sched.customPorts,
    authorizedOwner: sched.authorizedOwner,
    authorizationConfirmed: Boolean(sched.authorizationConfirmed),
    useNmap: Boolean(sched.useNmap),
    agentId: sched.agentId,
    createdBy: sched.confirmedBy,
    scheduleId: sched.scheduleId,
    queueReason: `Schedule: ${sched.name}`,
  });

  await db
    .update(scanSchedules)
    .set({
      nextRunAt,
      lastRunAt: nowIso,
      lastRunStatus: "queued",
      lastScanId: record.scan_id,
      lastError: null,
    })
    .where(eq(scanSchedules.scheduleId, sched.scheduleId));

  return { outcome: "queued", scanId: record.scan_id };
}

export async function processDueSchedules(now = new Date()) {
  await ensureDbReady();
  const db = typedDb();
  const activeSchedules = await db
    .select()
    .from(scanSchedules)
    .where(eq(scanSchedules.paused, false));

  const nowMs = now.getTime();
  const results: Array<{ scheduleId: string; outcome: ScheduleExecutionOutcome; scanId?: string; reason?: string }> = [];

  for (const sched of activeSchedules) {
    const dueMs = Date.parse(sched.nextRunAt);
    if (Number.isNaN(dueMs) || dueMs > nowMs) {
      continue;
    }
    const res = await evaluateDueScheduleRow(sched, now);
    results.push({ scheduleId: sched.scheduleId, ...res });
  }
  return results;
}
