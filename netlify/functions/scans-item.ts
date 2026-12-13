import type { Config, Context } from "@netlify/functions";
import { deleteScan, getScan } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse } from "../../lib/http";

export default async function handler(req: Request, context: Context): Promise<Response> {
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const scanId = decodeURIComponent(String(context.params.scanId || "")).trim();
  if (!scanId) return errorResponse("Scan ID is required.", 400);

  if (req.method === "GET") {
    const rec = await getScan(scanId);
    if (!rec) return errorResponse("Assessment not found.", 404);
    return jsonResponse({ scan: rec });
  }

  if (req.method === "DELETE") {
    const rec = await getScan(scanId);
    if (!rec) return errorResponse("Assessment not found.", 404);
    if (["running", "queued", "cancelling"].includes(rec.status)) {
      return errorResponse("Cannot delete an active scan. Cancel it first.", 409);
    }
    await deleteScan(scanId);
    return jsonResponse({ deleted: true, scan_id: scanId });
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/scans/:scanId",
};
