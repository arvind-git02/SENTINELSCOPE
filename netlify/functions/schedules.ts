import crypto from "node:crypto";
import type { Config } from "@netlify/functions";
import { desc, eq } from "drizzle-orm";
import { ensureDbReady, typedDb } from "../../db";
import { agents, scanSchedules } from "../../db/schema";
import { requireAdmin, requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { computeNextRunAtUtc, validateScheduleInput } from "../../lib/schedules";
import { validateAuthorization, validatePorts, validateTarget, ValidationError } from "../../lib/validators";

function serializeSchedule(
  row: typeof scanSchedules.$inferSelect,
  agentMap: Map<string, string>
) {
  return {
    schedule_id: row.scheduleId,
    name: row.name,
    agent_id: row.agentId,
    agent_name: agentMap.get(row.agentId) || row.agentId,
    target: row.target,
    profile: row.profile,
    custom_ports: row.customPorts,
    use_nmap: row.useNmap,
    frequency: row.frequency,
    time_utc: row.timeUtc,
    day_of_week: row.dayOfWeek,
    paused: row.paused,
    authorization_confirmed: row.authorizationConfirmed,
    authorized_owner: row.authorizedOwner,
    confirmed_by: row.confirmedBy,
    confirmed_at: row.confirmedAt,
    created_by: row.createdBy,
    created_at: row.createdAt,
    next_run_at: row.nextRunAt,
    last_run_at: row.lastRunAt,
    last_run_status: row.lastRunStatus,
    last_scan_id: row.lastScanId,
    last_error: row.lastError,
  };
}

export default async function handler(req: Request): Promise<Response> {
  if (req.method === "GET") {
    const auth = await requireSession(req);
    if (auth.error) return auth.error;

    await ensureDbReady();
    const db = typedDb();
    const agentRows = await db.select({ agentId: agents.agentId, name: agents.name }).from(agents);
    const agentMap = new Map(agentRows.map((a) => [a.agentId, a.name]));
    const rows = await db.select().from(scanSchedules).orderBy(desc(scanSchedules.createdAt));

    return jsonResponse({ schedules: rows.map((r) => serializeSchedule(r, agentMap)) });
  }

  if (req.method === "POST") {
    const auth = await requireAdmin(req);
    if (auth.error) return auth.error;

    const body = await readJsonBody(req);
    if (!body) return errorResponse("Invalid JSON request body.", 400);

    try {
      await ensureDbReady();
      const db = typedDb();

      const rawAuth = body.authorization_confirmed ?? false;
      if (typeof rawAuth !== "boolean") {
        throw new ValidationError("authorization_confirmed must be a boolean true/false value.");
      }
      const [, owner] = validateAuthorization(rawAuth, String(body.authorized_owner || ""));
      const validatedTarget = validateTarget(String(body.target || ""));
      const profile = String(body.profile || "quick").trim().toLowerCase();
      const customPorts = String(body.custom_ports || "").trim();
      validatePorts(profile, customPorts);

      const schedCfg = validateScheduleInput({
        frequency: body.frequency,
        time_utc: body.time_utc,
        day_of_week: body.day_of_week,
      });

      const agentId = String(body.agent_id || "").trim();
      if (!agentId) {
        return errorResponse("Select an enrolled LAN agent for this scheduled scan.", 400);
      }
      const agentRows = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1);
      if (!agentRows[0]) {
        return errorResponse("Selected LAN agent was not found.", 404);
      }

      const now = new Date();
      const nowIso = now.toISOString();
      const scheduleId = `sch-${crypto.randomBytes(4).toString("hex")}`;
      const rawName = String(body.name || "").trim();
      const name = rawName ? rawName.slice(0, 80) : `${validatedTarget.normalized} (${profile})`;
      const nextRunAt = computeNextRunAtUtc({
        frequency: schedCfg.frequency,
        timeUtc: schedCfg.timeUtc,
        dayOfWeek: schedCfg.dayOfWeek,
        after: now,
      });

      const inserted = {
        scheduleId,
        name,
        agentId,
        target: validatedTarget.normalized,
        profile,
        customPorts,
        useNmap: Boolean(body.use_nmap),
        frequency: schedCfg.frequency,
        timeUtc: schedCfg.timeUtc,
        dayOfWeek: schedCfg.dayOfWeek,
        paused: false,
        authorizationConfirmed: true,
        authorizedOwner: owner,
        confirmedBy: auth.session.username,
        confirmedAt: nowIso,
        createdBy: auth.session.username,
        createdAt: nowIso,
        nextRunAt,
        lastRunAt: null,
        lastRunStatus: "never",
        lastScanId: null,
        lastError: null,
      };

      await db.insert(scanSchedules).values(inserted);
      const agentMap = new Map([[agentRows[0].agentId, agentRows[0].name]]);
      return jsonResponse({ schedule: serializeSchedule(inserted, agentMap) }, 201);
    } catch (err) {
      if (err instanceof ValidationError) {
        return errorResponse(err.message, 400);
      }
      return errorResponse(err instanceof Error ? err.message : "Failed to create schedule.", 400);
    }
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/schedules",
};
