import type { Config } from "@netlify/functions";
import { getSetting } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse } from "../../lib/http";

const GATEWAY_MODELS = ["gpt-4o-mini", "gpt-4o", "claude-3-5-sonnet-latest"];

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "GET") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const dbVt = await getSetting("virustotal_api_key", "");
  const envVt = (process.env.VIRUSTOTAL_API_KEY || "").trim();
  const activeVt = dbVt || envVt;

  const selectedModel = (await getSetting("ai_model", "")) || process.env.SENTINELSCOPE_AI_MODEL || "gpt-4o-mini";
  const aiAvailable = Boolean(process.env.OPENAI_API_KEY);

  return jsonResponse({
    ai: {
      available: aiAvailable,
      provider: aiAvailable ? "netlify-ai-gateway" : "builtin",
      models: GATEWAY_MODELS,
      selected_model: selectedModel,
    },
    virustotal: {
      configured: Boolean(activeVt),
      mode: activeVt ? "virustotal-v3" : "public-feeds",
    },
  });
}

export const config: Config = {
  path: "/api/integrations/status",
};
