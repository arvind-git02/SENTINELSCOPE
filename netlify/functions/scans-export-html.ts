import type { Config, Context } from "@netlify/functions";
import { getScan } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse } from "../../lib/http";
import { generateHtmlReport } from "../../lib/reports";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "GET") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const scanId = decodeURIComponent(String(context.params.scanId || "")).trim();
  const rec = await getScan(scanId);
  if (!rec) return errorResponse("Assessment not found.", 404);

  const url = new URL(req.url);
  const inline = url.searchParams.get("inline") === "1";
  const disposition = inline ? "inline" : "attachment";
  const safeId = scanId.replace(/[^a-zA-Z0-9_-]/g, "");

  return new Response(generateHtmlReport(rec), {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Disposition": `${disposition}; filename="sentinelscope_${safeId}.html"`,
      "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline';",
      "Cache-Control": "no-store",
    },
  });
}

export const config: Config = {
  path: "/api/scans/:scanId/export/html",
};
