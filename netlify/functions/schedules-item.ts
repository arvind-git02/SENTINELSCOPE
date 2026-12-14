import type { Config, Context } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { ensureDbReady, typedDb } from "../../db";
import { scanSchedules } from "../../db/schema";
import { requireAdmin } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { computeNextRunAtUtc } from "../../lib/schedules";

export default async function handler(req: Request, context: Context): Promise<Response> {
  const auth = await requireAdmin(req);
  if (auth.error) return auth.error;

  const scheduleId = decodeURIComponent(String(context.params.scheduleId || "")).trim();
  if (!scheduleId) return errorResponse("Schedule ID is required.", 400);

  await ensureDbReady();
  const db = typedDb();

  if (req.method === "PATCH") {
    const body = await readJsonBody(req);
    if (!body || typeof body.paused !== "boolean") {
      return errorResponse("paused boolean is required.", 400);
    }
    const rows = await db
      .select()
      .from(scanSchedules)
      .where(eq(scanSchedules.scheduleId, scheduleId))
      .limit(1);
    const existing = rows[0];
    if (!existing) return errorResponse("Schedule not found.", 404);

    let nextRunAt = existing.nextRunAt;
    if (!body.paused && Date.parse(existing.nextRunAt) <= Date.now()) {
      nextRunAt = computeNextRunAtUtc({
        frequency: existing.frequency,
        timeUtc: existing.timeUtc,
        dayOfWeek: existing.dayOfWeek,
        after: new Date(),
      });
    }

    await db
      .update(scanSchedules)
      .set({ paused: body.paused, nextRunAt })
      .where(eq(scanSchedules.scheduleId, scheduleId));

    return jsonResponse({
      ok: true,
      schedule_id: scheduleId,
      paused: body.paused,
      next_run_at: nextRunAt,
    });
  }

  if (req.method === "DELETE") {
    const deleted = await db
      .delete(scanSchedules)
      .where(eq(scanSchedules.scheduleId, scheduleId))
      .returning({ scheduleId: scanSchedules.scheduleId });
    if (!deleted.length) return errorResponse("Schedule not found.", 404);
    return jsonResponse({ deleted: true, schedule_id: scheduleId });
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/schedules/:scheduleId",
};
