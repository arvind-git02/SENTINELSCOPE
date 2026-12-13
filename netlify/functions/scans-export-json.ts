import type { Config, Context } from "@netlify/functions";
import { getScan } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse } from "../../lib/http";
import { generateJsonReport } from "../../lib/reports";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "GET") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const scanId = decodeURIComponent(String(context.params.scanId || "")).trim();
  const rec = await getScan(scanId);
  if (!rec) return errorResponse("Assessment not found.", 404);

  const safeId = scanId.replace(/[^a-zA-Z0-9_-]/g, "");
  return new Response(generateJsonReport(rec), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Disposition": `attachment; filename="sentinelscope_${safeId}.json"`,
      "Cache-Control": "no-store",
    },
  });
}

export const config: Config = {
  path: "/api/scans/:scanId/export/json",
};
