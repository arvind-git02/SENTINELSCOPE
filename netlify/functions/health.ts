import type { Config } from "@netlify/functions";
import { sql } from "drizzle-orm";
import { ensureDbReady } from "../../db";
import { jsonResponse } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "GET") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }
  let dbOk = true;
  try {
    const db = await ensureDbReady();
    await db.execute(sql`SELECT 1`);
  } catch {
    dbOk = false;
  }
  return jsonResponse(
    {
      status: dbOk ? "ok" : "degraded",
      service: "sentinelscope-netlify",
      mode: "cloud",
      database: dbOk ? "ok" : "error",
    },
    dbOk ? 200 : 503
  );
}

export const config: Config = {
  path: "/api/health",
};
