import type { Config, Context } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { typedDb } from "../../db";
import { agents } from "../../db/schema";
import { requireAdmin } from "../../lib/auth";
import { errorResponse, jsonResponse } from "../../lib/http";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "DELETE") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireAdmin(req);
  if (auth.error) return auth.error;

  const agentId = decodeURIComponent(String(context.params.agentId || "")).trim();
  if (!agentId) return errorResponse("Agent ID is required.", 400);

  const deleted = await typedDb()
    .delete(agents)
    .where(eq(agents.agentId, agentId))
    .returning({ agentId: agents.agentId });
  if (deleted.length === 0) {
    return errorResponse("Agent not found.", 404);
  }
  return jsonResponse({ deleted: true, agent_id: agentId });
}

export const config: Config = {
  path: "/api/agents/:agentId",
};
