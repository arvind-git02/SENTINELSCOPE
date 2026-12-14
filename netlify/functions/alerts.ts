import type { Config } from "@netlify/functions";
import { desc, eq } from "drizzle-orm";
import { ensureDbReady, typedDb } from "../../db";
import { alerts } from "../../db/schema";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  await ensureDbReady();
  const db = typedDb();

  if (req.method === "GET") {
    const rows = await db.select().from(alerts).orderBy(desc(alerts.createdAt)).limit(50);
    const list = rows.map((r) => ({
      alert_id: r.alertId,
      schedule_id: r.scheduleId,
      scan_id: r.scanId,
      baseline_scan_id: r.baselineScanId,
      alert_type: r.alertType,
      severity: r.severity,
      target: r.target,
      profile: r.profile,
      title: r.title,
      message: r.message,
      acknowledged: r.acknowledged,
      created_at: r.createdAt,
    }));
    const unreadCount = list.filter((a) => !a.acknowledged).length;
    return jsonResponse({ alerts: list, unread_count: unreadCount });
  }

  if (req.method === "POST") {
    const body = (await readJsonBody(req)) || {};
    const action = String(body.action || "").trim();
    const alertId = String(body.alert_id || "").trim();

    if (action === "acknowledge_all") {
      await db.update(alerts).set({ acknowledged: true }).where(eq(alerts.acknowledged, false));
      return jsonResponse({ ok: true });
    }
    if (alertId) {
      await db.update(alerts).set({ acknowledged: true }).where(eq(alerts.alertId, alertId));
      return jsonResponse({ ok: true, alert_id: alertId });
    }
    return errorResponse("Provide alert_id or action='acknowledge_all'.", 400);
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/alerts",
};
