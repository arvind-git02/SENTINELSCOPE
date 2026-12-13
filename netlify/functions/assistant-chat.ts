import type { Config } from "@netlify/functions";
import { getScan, getSetting } from "../../db";
import { chatWithAiGateway } from "../../lib/aiGuide";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const body = await readJsonBody(req);
  if (!body) return errorResponse("Invalid JSON body.", 400);

  const userMessage = String(body.message || "");
  const history = Array.isArray(body.history) ? body.history : [];
  const scanId = String(body.scan_id || "").trim();
  const reqModel = String(body.model || "").trim();

  const savedModel = (await getSetting("ai_model", "")) || process.env.SENTINELSCOPE_AI_MODEL || "gpt-4o-mini";
  const scanRec = scanId ? await getScan(scanId) : null;

  try {
    const result = await chatWithAiGateway({
      model: reqModel || savedModel,
      userMessage,
      history,
      scan: scanRec,
    });
    return jsonResponse(result);
  } catch (err) {
    return errorResponse(err instanceof Error ? err.message : "Chat request failed.", 400);
  }
}

export const config: Config = {
  path: "/api/assistant/chat",
};
