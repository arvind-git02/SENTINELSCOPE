import type { Config } from "@netlify/functions";
import { getScan } from "../../db";
import { requireSession } from "../../lib/auth";
import { compareScans } from "../../lib/diff";
import { errorResponse, jsonResponse } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "GET") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const url = new URL(req.url);
  const baseId = (url.searchParams.get("base") || "").trim();
  const targetId = (url.searchParams.get("target") || "").trim();
  if (!baseId || !targetId) {
    return errorResponse("Both 'base' and 'target' scan_id query parameters are required.", 400);
  }

  const [baseRec, targetRec] = await Promise.all([getScan(baseId), getScan(targetId)]);
  if (!baseRec || !targetRec) {
    return errorResponse("One or both specified assessments were not found.", 404);
  }
  return jsonResponse({ comparison: compareScans(baseRec, targetRec) });
}

export const config: Config = {
  path: "/api/scans/compare",
};
