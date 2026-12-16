import {
  boolean,
  doublePrecision,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
} from "drizzle-orm/pg-core";

export interface StoredActivityLog {
  time: string;
  level: string;
  stage: string;
  message: string;
}

export interface StoredCheckMatrixEntry {
  check_id: string;
  check_name: string;
  category: string;
  host_ip: string;
  port: number | null;
  status: string;
  detail: string;
}

export interface StoredSummary {
  devices_scanned: number;
  devices_reachable: number;
  open_ports_total: number;
  findings_total: number;
  severity_counts: Record<string, number>;
  risk_score: number;
  posture_rating: string;
}

export interface StoredPortResult {
  port: number;
  protocol: string;
  state: string;
  service: string;
  product: string;
  version: string;
  banner: string;
  tls_info: Record<string, unknown>;
  http_info: Record<string, unknown>;
  extra: Record<string, unknown>;
}

export const scans = pgTable("scans", {
  scanId: text("scan_id").primaryKey(),
  target: text("target").notNull(),
  profile: text("profile").notNull(),
  status: text("status").notNull(),
  createdAt: text("created_at").notNull(),
  completedAt: text("completed_at"),
  durationSeconds: doublePrecision("duration_seconds"),
  engine: text("engine").notNull(),
  authorizationConfirmed: boolean("authorization_confirmed").notNull().default(false),
  authorizedOwner: text("authorized_owner").notNull().default(""),
  agentId: text("agent_id").notNull().default(""),
  createdBy: text("created_by").notNull().default(""),
  progress: integer("progress").notNull().default(0),
  currentStage: text("current_stage").notNull().default("queued"),
  error: text("error"),
  summaryJson: jsonb("summary_json").$type<StoredSummary>().notNull(),
  activityLogJson: jsonb("activity_log_json").$type<StoredActivityLog[]>().notNull().default([]),
  checkMatrixJson: jsonb("check_matrix_json").$type<StoredCheckMatrixEntry[]>().notNull().default([]),
});

export const devices = pgTable(
  "devices",
  {
    id: serial("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.scanId, { onDelete: "cascade" }),
    ip: text("ip").notNull(),
    hostname: text("hostname").notNull().default(""),
    mac: text("mac").notNull().default(""),
    vendor: text("vendor").notNull().default(""),
    osGuess: text("os_guess").notNull().default(""),
    status: text("status").notNull().default("reachable"),
    discoveryMethod: text("discovery_method").notNull().default(""),
    latencyMs: doublePrecision("latency_ms"),
    hostRiskScore: integer("host_risk_score").notNull().default(0),
    hostPosture: text("host_posture").notNull().default("Minimal Exposure"),
    portsJson: jsonb("ports_json").$type<StoredPortResult[]>().notNull().default([]),
    portStateCountsJson: jsonb("port_state_counts_json").$type<Record<string, number>>().notNull().default({}),
  },
  (t) => [index("idx_devices_scan_id").on(t.scanId)]
);

export const findings = pgTable(
  "findings",
  {
    id: serial("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.scanId, { onDelete: "cascade" }),
    findingId: text("finding_id").notNull(),
    ruleId: text("rule_id").notNull(),
    title: text("title").notNull(),
    severity: text("severity").notNull(),
    category: text("category").notNull(),
    hostIp: text("host_ip").notNull(),
    port: integer("port"),
    protocol: text("protocol").notNull(),
    service: text("service").notNull(),
    description: text("description").notNull(),
    evidence: text("evidence").notNull(),
    remediation: text("remediation").notNull(),
    contextNote: text("context_note").notNull().default(""),
  },
  (t) => [index("idx_findings_scan_id").on(t.scanId)]
);

export const appSettings = pgTable("app_settings", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
});

export const users = pgTable("users", {
  userId: text("user_id").primaryKey(),
  username: text("username").notNull().unique(),
  passwordHash: text("password_hash").notNull(),
  role: text("role").notNull().default("analyst"),
  createdAt: text("created_at").notNull(),
});

export const agents = pgTable("agents", {
  agentId: text("agent_id").primaryKey(),
  name: text("name").notNull(),
  tokenHash: text("token_hash").notNull(),
  osInfo: text("os_info").notNull().default(""),
  localIp: text("local_ip").notNull().default(""),
  localCidr: text("local_cidr").notNull().default(""),
  nmapAvailable: boolean("nmap_available").notNull().default(false),
  lastSeenAt: text("last_seen_at"),
  createdAt: text("created_at").notNull(),
});

export const loginRateLimits = pgTable("login_rate_limits", {
  rateKey: text("rate_key").primaryKey(),
  attemptsJson: jsonb("attempts_json").$type<number[]>().notNull().default([]),
  lockedUntilMs: doublePrecision("locked_until_ms").notNull().default(0),
  updatedAt: text("updated_at").notNull(),
});
