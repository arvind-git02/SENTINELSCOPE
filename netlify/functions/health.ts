import type { Config } from "@netlify/functions";
import { sql } from "drizzle-orm";
import { ensureDbReady } from "../../db";
import { jsonResponse } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "GET") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }
  let dbOk = true;
  let dbError = "";
  try {
    const db = await ensureDbReady();
    await db.execute(sql`SELECT 1`);
  } catch (err) {
    dbOk = false;
    dbError = err instanceof Error ? err.message : "Database error";
    console.error("Health check DB error:", err);
  }
  return jsonResponse(
    {
      status: dbOk ? "ok" : "degraded",
      service: "sentinelscope-netlify",
      mode: "cloud",
      database: dbOk ? "ok" : "error",
      ...(dbError ? { error: dbError } : {}),
    },
    dbOk ? 200 : 503
  );
}

export const config: Config = {
  path: "/api/health",
};
