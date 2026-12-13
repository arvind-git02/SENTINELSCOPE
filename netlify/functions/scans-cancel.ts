import type { Config, Context } from "@netlify/functions";
import { getScan, saveScan } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse } from "../../lib/http";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const scanId = decodeURIComponent(String(context.params.scanId || "")).trim();
  const rec = await getScan(scanId);
  if (!rec || !["running", "queued", "cancelling"].includes(rec.status)) {
    return errorResponse("Scan is not currently running or not found.", 404);
  }

  if (rec.status === "queued" || rec.status === "cancelling") {
    rec.status = "cancelled";
    rec.current_stage = "Cancelled by operator.";
    rec.completed_at = new Date().toISOString();
  } else {
    rec.status = "cancelling";
    rec.current_stage = "Cancellation requested (waiting for LAN agent)...";
  }
  await saveScan(rec);
  return jsonResponse({ status: rec.status, scan_id: scanId });
}

export const config: Config = {
  path: "/api/scans/:scanId/cancel",
};
