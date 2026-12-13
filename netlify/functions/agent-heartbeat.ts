import type { Config } from "@netlify/functions";
import { eq } from "drizzle-orm";
import {
  getCancellingScanIdsForAgent,
  getNextQueuedScanForAgent,
  getSetting,
  saveScan,
  typedDb,
} from "../../db";
import { agents } from "../../db/schema";
import { authenticateAgent } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const agent = await authenticateAgent(req);
  if (!agent) {
    return errorResponse("Invalid or missing agent credentials.", 401);
  }

  const body = (await readJsonBody(req)) || {};
  const now = new Date().toISOString();

  await typedDb()
    .update(agents)
    .set({
      osInfo: String(body.os_info || "").slice(0, 120),
      localIp: String(body.local_ip || "").slice(0, 64),
      localCidr: String(body.local_cidr || "").slice(0, 64),
      nmapAvailable: Boolean(body.nmap_available),
      lastSeenAt: now,
    })
    .where(eq(agents.agentId, agent.agentId));

  let claimedJob: Record<string, unknown> | null = null;
  const queued = await getNextQueuedScanForAgent(agent.agentId);
  if (queued) {
    const rawParams = await getSetting(`job_params:${queued.scan_id}`, "");
    if (rawParams) {
      claimedJob = JSON.parse(rawParams) as Record<string, unknown>;
      queued.status = "running";
      queued.progress = 4;
      queued.current_stage = `Claimed by LAN agent '${agent.name}'...`;
      queued.activity_log.push({
        time: now.slice(11, 19),
        level: "info",
        stage: "agent",
        message: `Job claimed by LAN agent '${agent.name}'.`,
      });
      await saveScan(queued);
    }
  }

  const cancelIds = await getCancellingScanIdsForAgent(agent.agentId);
  return jsonResponse({
    ok: true,
    agent_id: agent.agentId,
    job: claimedJob,
    cancel_scan_ids: cancelIds,
  });
}

export const config: Config = {
  path: "/api/agent/heartbeat",
};
