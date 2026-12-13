import crypto from "node:crypto";
import type { Config } from "@netlify/functions";
import { typedDb } from "../../db";
import { agents } from "../../db/schema";
import { hashAgentToken, requireAdmin, requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

function serializeAgent(row: typeof agents.$inferSelect) {
  let online = false;
  if (row.lastSeenAt) {
    const ms = Date.parse(row.lastSeenAt);
    if (!Number.isNaN(ms)) {
      online = Date.now() - ms <= 15_000;
    }
  }
  return {
    agent_id: row.agentId,
    name: row.name,
    os_info: row.osInfo,
    local_ip: row.localIp,
    local_cidr: row.localCidr,
    nmap_available: row.nmapAvailable,
    last_seen_at: row.lastSeenAt || "",
    created_at: row.createdAt,
    online,
  };
}

export default async function handler(req: Request): Promise<Response> {
  if (req.method === "GET") {
    const auth = await requireSession(req);
    if (auth.error) return auth.error;
    const rows = await typedDb().select().from(agents).orderBy(agents.createdAt);
    return jsonResponse({ agents: rows.map(serializeAgent) });
  }

  if (req.method === "POST") {
    const auth = await requireAdmin(req);
    if (auth.error) return auth.error;

    const body = await readJsonBody(req);
    if (!body) return errorResponse("Invalid JSON body.", 400);

    const name = String(body.name || "").trim();
    if (!name || name.length > 60) {
      return errorResponse("Agent name is required (max 60 characters).", 400);
    }

    const agentId = `agt-${crypto.randomBytes(4).toString("hex")}`;
    const rawToken = `ssk_${crypto.randomBytes(24).toString("base64url")}`;
    const tokenHash = hashAgentToken(rawToken);
    const createdAt = new Date().toISOString();

    await typedDb().insert(agents).values({
      agentId,
      name,
      tokenHash,
      createdAt,
    });

    return jsonResponse(
      {
        agent: {
          agent_id: agentId,
          name,
          token: rawToken,
          created_at: createdAt,
        },
      },
      201
    );
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/agents",
};
