import type { Config } from "@netlify/functions";
import { getSetting } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { lookupThreatIntel } from "../../lib/threatIntel";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const body = await readJsonBody(req);
  if (!body) return errorResponse("Invalid JSON body.", 400);

  const indicator = String(body.indicator || "");
  const indicatorType = String(body.indicator_type || "auto");
  const vtKey = (await getSetting("virustotal_api_key", "")) || (process.env.VIRUSTOTAL_API_KEY || "").trim();

  try {
    const result = await lookupThreatIntel(indicator, vtKey, indicatorType);
    return jsonResponse({ result });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Threat intelligence lookup failed.";
    const status = msg.includes("VirusTotal API") ? 502 : 400;
    return errorResponse(msg, status);
  }
}

export const config: Config = {
  path: "/api/threat-intel/lookup",
};
