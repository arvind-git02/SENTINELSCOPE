import { getDatabase } from "@netlify/database";
import { and, desc, eq, sql } from "drizzle-orm";
import { drizzle as drizzleNeon, type NeonHttpDatabase } from "drizzle-orm/neon-http";
import { drizzle as drizzleNodePg, type NodePgDatabase } from "drizzle-orm/node-postgres";
import bcrypt from "bcryptjs";
import * as schema from "./schema";

type AnyDb = NeonHttpDatabase<typeof schema> | NodePgDatabase<typeof schema>;

let cachedDb: AnyDb | null = null;
let initPromise: Promise<void> | null = null;

export function getDb(): AnyDb {
  if (!cachedDb) {
    const conn = getDatabase();
    if (conn.driver === "server") {
      cachedDb = drizzleNodePg({ client: conn.pool, schema });
    } else {
      cachedDb = drizzleNeon({ client: conn.httpClient, schema });
    }
  }
  return cachedDb;
}

const DDL_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    duration_seconds DOUBLE PRECISION,
    engine TEXT NOT NULL,
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorized_owner TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    schedule_id TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    progress INTEGER NOT NULL DEFAULT 0,
    current_stage TEXT NOT NULL DEFAULT 'queued',
    error TEXT,
    summary_json JSONB NOT NULL,
    activity_log_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    check_matrix_json JSONB NOT NULL DEFAULT '[]'::jsonb
  )`,
  `CREATE TABLE IF NOT EXISTS devices (
    id SERIAL PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    os_guess TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'reachable',
    discovery_method TEXT NOT NULL DEFAULT '',
    latency_ms DOUBLE PRECISION,
    host_risk_score INTEGER NOT NULL DEFAULT 0,
    host_posture TEXT NOT NULL DEFAULT 'Minimal Exposure',
    ports_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    port_state_counts_json JSONB NOT NULL DEFAULT '{}'::jsonb
  )`,
  `CREATE TABLE IF NOT EXISTS findings (
    id SERIAL PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    host_ip TEXT NOT NULL,
    port INTEGER,
    protocol TEXT NOT NULL,
    service TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    context_note TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    os_info TEXT NOT NULL DEFAULT '',
    local_ip TEXT NOT NULL DEFAULT '',
    local_cidr TEXT NOT NULL DEFAULT '',
    nmap_available BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_devices_scan_id ON devices(scan_id)`,
  `CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)`,
  `ALTER TABLE scans ADD COLUMN IF NOT EXISTS schedule_id TEXT NOT NULL DEFAULT ''`,
  `CREATE TABLE IF NOT EXISTS scan_schedules (
    schedule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    target TEXT NOT NULL,
    profile TEXT NOT NULL,
    custom_ports TEXT NOT NULL DEFAULT '',
    use_nmap BOOLEAN NOT NULL DEFAULT FALSE,
    frequency TEXT NOT NULL,
    time_utc TEXT NOT NULL,
    day_of_week INTEGER,
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorized_owner TEXT NOT NULL DEFAULT '',
    confirmed_by TEXT NOT NULL,
    confirmed_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    next_run_at TEXT NOT NULL,
    last_run_at TEXT,
    last_run_status TEXT NOT NULL DEFAULT 'never',
    last_scan_id TEXT,
    last_error TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    schedule_id TEXT,
    scan_id TEXT,
    baseline_scan_id TEXT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at)`,
  `CREATE TABLE IF NOT EXISTS login_rate_limits (
    rate_key TEXT PRIMARY KEY,
    attempts_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    locked_until_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
  )`,
];

export async function ensureDbReady(): Promise<AnyDb> {
  const db = getDb();
  if (!initPromise) {
    initPromise = (async () => {
      // Execute one DDL statement at a time (required by Neon HTTP serverless driver)
      for (const stmt of DDL_STATEMENTS) {
        await db.execute(sql.raw(stmt));
      }

      // Bootstrap initial Admin user from environment variables if database has no users
      const existingUsers = await (db as NodePgDatabase<typeof schema>)
        .select({ userId: schema.users.userId })
        .from(schema.users)
        .limit(1);

      if (existingUsers.length === 0) {
        const envAdmin = (process.env.SENTINELSCOPE_ADMIN_USER || "").trim().toLowerCase();
        const envPw = process.env.SENTINELSCOPE_ADMIN_PASSWORD || "";
        if (envAdmin && envPw) {
          const pwHash = await bcrypt.hash(envPw, 10);
          await (db as NodePgDatabase<typeof schema>)
            .insert(schema.users)
            .values({
              userId: `usr-env-admin`,
              username: envAdmin,
              passwordHash: pwHash,
              role: "admin",
              createdAt: new Date().toISOString(),
            })
            .onConflictDoNothing();
        }
      }
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  await initPromise;
  return db;
}

export function typedDb(): NodePgDatabase<typeof schema> {
  return getDb() as NodePgDatabase<typeof schema>;
}

export interface ApiDevice {
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  os_guess: string;
  status: string;
  discovery_method: string;
  latency_ms: number | null;
  host_risk_score: number;
  host_posture: string;
  ports: schema.StoredPortResult[];
  port_state_counts: Record<string, number>;
}

export interface ApiFinding {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: string;
  category: string;
  host_ip: string;
  port: number | null;
  protocol: string;
  service: string;
  description: string;
  evidence: string;
  remediation: string;
  context_note: string;
}

export interface ApiScanRecord {
  scan_id: string;
  target: string;
  profile: string;
  status: string;
  created_at: string;
  completed_at: string | null;
  duration_seconds: number | null;
  engine: string;
  authorization_confirmed: boolean;
  authorized_owner: string;
  agent_id: string;
  schedule_id?: string;
  created_by: string;
  progress: number;
  current_stage: string;
  error: string | null;
  summary: schema.StoredSummary;
  activity_log: schema.StoredActivityLog[];
  check_matrix: schema.StoredCheckMatrixEntry[];
  devices: ApiDevice[];
  findings: ApiFinding[];
}

export async function getSetting(key: string, defaultValue = ""): Promise<string> {
  await ensureDbReady();
  const rows = await typedDb()
    .select()
    .from(schema.appSettings)
    .where(eq(schema.appSettings.key, key))
    .limit(1);
  return rows[0]?.value ?? defaultValue;
}

export async function setSetting(key: string, value: string): Promise<void> {
  await ensureDbReady();
  await typedDb()
    .insert(schema.appSettings)
    .values({ key, value })
    .onConflictDoUpdate({
      target: schema.appSettings.key,
      set: { value },
    });
}

export async function deleteSetting(key: string): Promise<void> {
  await ensureDbReady();
  await typedDb().delete(schema.appSettings).where(eq(schema.appSettings.key, key));
}

export async function saveScan(scan: ApiScanRecord): Promise<void> {
  await ensureDbReady();
  const db = typedDb();
  await db
    .insert(schema.scans)
    .values({
      scanId: scan.scan_id,
      target: scan.target,
      profile: scan.profile,
      status: scan.status,
      createdAt: scan.created_at,
      completedAt: scan.completed_at,
      durationSeconds: scan.duration_seconds,
      engine: scan.engine,
      authorizationConfirmed: scan.authorization_confirmed,
      authorizedOwner: scan.authorized_owner,
      agentId: scan.agent_id,
      scheduleId: scan.schedule_id || "",
      createdBy: scan.created_by,
      progress: scan.progress,
      currentStage: scan.current_stage,
      error: scan.error,
      summaryJson: scan.summary,
      activityLogJson: scan.activity_log,
      checkMatrixJson: scan.check_matrix,
    })
    .onConflictDoUpdate({
      target: schema.scans.scanId,
      set: {
        target: scan.target,
        profile: scan.profile,
        status: scan.status,
        completedAt: scan.completed_at,
        durationSeconds: scan.duration_seconds,
        engine: scan.engine,
        authorizationConfirmed: scan.authorization_confirmed,
        authorizedOwner: scan.authorized_owner,
        agentId: scan.agent_id,
        scheduleId: scan.schedule_id || "",
        createdBy: scan.created_by,
        progress: scan.progress,
        currentStage: scan.current_stage,
        error: scan.error,
        summaryJson: scan.summary,
        activityLogJson: scan.activity_log,
        checkMatrixJson: scan.check_matrix,
      },
    });

  await db.delete(schema.devices).where(eq(schema.devices.scanId, scan.scan_id));
  if (scan.devices.length > 0) {
    await db.insert(schema.devices).values(
      scan.devices.map((d) => ({
        scanId: scan.scan_id,
        ip: d.ip,
        hostname: d.hostname || "",
        mac: d.mac || "",
        vendor: d.vendor || "",
        osGuess: d.os_guess || "",
        status: d.status || "reachable",
        discoveryMethod: d.discovery_method || "",
        latencyMs: d.latency_ms ?? null,
        hostRiskScore: d.host_risk_score ?? 0,
        hostPosture: d.host_posture || "Minimal Exposure",
        portsJson: d.ports || [],
        portStateCountsJson: d.port_state_counts || {},
      }))
    );
  }

  await db.delete(schema.findings).where(eq(schema.findings.scanId, scan.scan_id));
  if (scan.findings.length > 0) {
    await db.insert(schema.findings).values(
      scan.findings.map((f) => ({
        scanId: scan.scan_id,
        findingId: f.finding_id,
        ruleId: f.rule_id,
        title: f.title,
        severity: f.severity,
        category: f.category,
        hostIp: f.host_ip,
        port: f.port ?? null,
        protocol: f.protocol,
        service: f.service,
        description: f.description,
        evidence: f.evidence,
        remediation: f.remediation,
        contextNote: f.context_note || "",
      }))
    );
  }
}

export async function getScan(scanId: string): Promise<ApiScanRecord | null> {
  await ensureDbReady();
  const db = typedDb();
  const scanRows = await db
    .select()
    .from(schema.scans)
    .where(eq(schema.scans.scanId, scanId))
    .limit(1);
  const s = scanRows[0];
  if (!s) return null;

  const devRows = await db
    .select()
    .from(schema.devices)
    .where(eq(schema.devices.scanId, scanId))
    .orderBy(schema.devices.id);

  const fndRows = await db
    .select()
    .from(schema.findings)
    .where(eq(schema.findings.scanId, scanId))
    .orderBy(schema.findings.id);

  return {
    scan_id: s.scanId,
    target: s.target,
    profile: s.profile,
    status: s.status,
    created_at: s.createdAt,
    completed_at: s.completedAt,
    duration_seconds: s.durationSeconds,
    engine: s.engine,
    authorization_confirmed: s.authorizationConfirmed,
    authorized_owner: s.authorizedOwner,
    agent_id: s.agentId,
    schedule_id: s.scheduleId || "",
    created_by: s.createdBy,
    progress: s.progress,
    current_stage: s.currentStage,
    error: s.error,
    summary: s.summaryJson,
    activity_log: s.activityLogJson || [],
    check_matrix: s.checkMatrixJson || [],
    devices: devRows.map((d) => ({
      ip: d.ip,
      hostname: d.hostname,
      mac: d.mac,
      vendor: d.vendor,
      os_guess: d.osGuess,
      status: d.status,
      discovery_method: d.discoveryMethod,
      latency_ms: d.latencyMs,
      host_risk_score: d.hostRiskScore,
      host_posture: d.hostPosture,
      ports: d.portsJson || [],
      port_state_counts: d.portStateCountsJson || {},
    })),
    findings: fndRows.map((f) => ({
      finding_id: f.findingId,
      rule_id: f.ruleId,
      title: f.title,
      severity: f.severity,
      category: f.category,
      host_ip: f.hostIp,
      port: f.port,
      protocol: f.protocol,
      service: f.service,
      description: f.description,
      evidence: f.evidence,
      remediation: f.remediation,
      context_note: f.contextNote,
    })),
  };
}

export async function listScans(limit = 50) {
  await ensureDbReady();
  const rows = await typedDb()
    .select()
    .from(schema.scans)
    .orderBy(desc(schema.scans.createdAt))
    .limit(limit);
  return rows.map((r) => ({
    scan_id: r.scanId,
    target: r.target,
    profile: r.profile,
    status: r.status,
    created_at: r.createdAt,
    completed_at: r.completedAt,
    duration_seconds: r.durationSeconds,
    engine: r.engine,
    progress: r.progress,
    current_stage: r.currentStage,
    summary: r.summaryJson,
  }));
}

export async function deleteScan(scanId: string): Promise<boolean> {
  await ensureDbReady();
  const deleted = await typedDb()
    .delete(schema.scans)
    .where(eq(schema.scans.scanId, scanId))
    .returning({ scanId: schema.scans.scanId });
  return deleted.length > 0;
}

export async function getNextQueuedScanForAgent(agentId: string): Promise<ApiScanRecord | null> {
  await ensureDbReady();
  const rows = await typedDb()
    .select({ scanId: schema.scans.scanId })
    .from(schema.scans)
    .where(and(eq(schema.scans.agentId, agentId), eq(schema.scans.status, "queued")))
    .orderBy(schema.scans.createdAt)
    .limit(1);
  if (!rows[0]) return null;
  return getScan(rows[0].scanId);
}

export async function getCancellingScanIdsForAgent(agentId: string): Promise<string[]> {
  await ensureDbReady();
  const rows = await typedDb()
    .select({ scanId: schema.scans.scanId })
    .from(schema.scans)
    .where(and(eq(schema.scans.agentId, agentId), eq(schema.scans.status, "cancelling")));
  return rows.map((r) => r.scanId);
}
