import type { Config } from "@netlify/functions";
import { deleteSetting, getSetting, setSetting } from "../../db";
import { requireAdmin } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { maskApiKey } from "../../lib/threatIntel";

const GATEWAY_MODELS = ["gpt-4o-mini", "gpt-4o", "claude-3-5-sonnet-latest"];

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireAdmin(req);
  if (auth.error) return auth.error;

  const body = await readJsonBody(req);
  if (!body) return errorResponse("Invalid JSON body.", 400);

  if (typeof body.ai_model === "string") {
    await setSetting("ai_model", body.ai_model.trim().slice(0, 120));
  }

  if (body.clear_vt === true) {
    await deleteSetting("virustotal_api_key");
  } else if (typeof body.virustotal_api_key === "string" && body.virustotal_api_key.trim()) {
    const vtKey = body.virustotal_api_key.trim();
    if (vtKey.length < 16 || vtKey.length > 256) {
      return errorResponse("VirusTotal API key format looks invalid.", 400);
    }
    await setSetting("virustotal_api_key", vtKey);
  }

  const dbVt = await getSetting("virustotal_api_key", "");
  const envVt = (process.env.VIRUSTOTAL_API_KEY || "").trim();
  const activeVt = dbVt || envVt;
  const vtSource = dbVt ? "database" : envVt ? "env" : "";
  const selectedModel = (await getSetting("ai_model", "")) || "gpt-4o-mini";

  return jsonResponse({
    ai: {
      available: Boolean(process.env.OPENAI_API_KEY),
      provider: process.env.OPENAI_API_KEY ? "netlify-ai-gateway" : "builtin",
      models: GATEWAY_MODELS,
      selected_model: selectedModel,
    },
    virustotal: {
      configured: Boolean(activeVt),
      key_masked: maskApiKey(activeVt),
      source: vtSource,
    },
  });
}

export const config: Config = {
  path: "/api/integrations/settings",
};
