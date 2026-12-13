import crypto from "node:crypto";
import type { Config } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { listScans, saveScan, setSetting, typedDb, type ApiScanRecord } from "../../db";
import { agents } from "../../db/schema";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { validateAuthorization, validatePorts, validateTarget, ValidationError } from "../../lib/validators";

export default async function handler(req: Request): Promise<Response> {
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  if (req.method === "GET") {
    return jsonResponse({ scans: await listScans(50) });
  }

  if (req.method === "POST") {
    const body = await readJsonBody(req);
    if (!body) return errorResponse("Invalid JSON request body.", 400);

    try {
      const rawAuth = body.authorization_confirmed ?? false;
      if (typeof rawAuth !== "boolean") {
        throw new ValidationError("authorization_confirmed must be a boolean true/false value.");
      }
      const rawOwner = body.authorized_owner ?? "";
      const rawTarget = body.target ?? "";
      const rawProfile = body.profile ?? "quick";
      const rawCustomPorts = body.custom_ports ?? "";
      const rawNotes = body.notes ?? "";
      if (
        typeof rawOwner !== "string" ||
        typeof rawTarget !== "string" ||
        typeof rawProfile !== "string" ||
        typeof rawCustomPorts !== "string" ||
        typeof rawNotes !== "string"
      ) {
        throw new ValidationError("Text fields must be valid strings.");
      }

      const [, owner] = validateAuthorization(rawAuth, rawOwner);
      const validatedTarget = validateTarget(rawTarget);
      const profile = rawProfile.trim().toLowerCase();
      const ports = validatePorts(profile, rawCustomPorts);
      const useNmap = Boolean(body.use_nmap ?? false);
      if (typeof body.use_nmap !== "undefined" && typeof body.use_nmap !== "boolean") {
        throw new ValidationError("use_nmap must be a boolean value.");
      }

      const agentId = String(body.agent_id || "").trim();
      if (!agentId) {
        return errorResponse(
          "Cloud mode cannot scan private LANs directly. Enroll and select a Windows LAN Agent.",
          400
        );
      }

      const agentRows = await typedDb()
        .select()
        .from(agents)
        .where(eq(agents.agentId, agentId))
        .limit(1);
      const agent = agentRows[0];
      if (!agent) {
        return errorResponse("Selected LAN agent was not found.", 404);
      }

      const now = new Date();
      const stamp = now.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
      const scanId = `scan-${stamp}-${crypto.randomBytes(3).toString("hex")}`;
      const engine = useNmap ? "agent-nmap+python" : "agent-python";

      const record: ApiScanRecord = {
        scan_id: scanId,
        target: validatedTarget.normalized,
        profile,
        status: "queued",
        created_at: now.toISOString(),
        completed_at: null,
        duration_seconds: null,
        engine,
        authorization_confirmed: true,
        authorized_owner: owner,
        notes: rawNotes.trim().slice(0, 500),
        agent_id: agentId,
        created_by: auth.session.username,
        progress: 1,
        current_stage: `Queued for LAN agent '${agent.name}'...`,
        error: null,
        summary: {
          devices_scanned: validatedTarget.hosts.length,
          devices_reachable: 0,
          open_ports_total: 0,
          findings_total: 0,
          severity_counts: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
          risk_score: 0,
          posture_rating: "Minimal Exposure",
        },
        activity_log: [
          {
            time: now.toISOString().slice(11, 19),
            level: "info",
            stage: "queue",
            message: `Queued ${validatedTarget.normalized} (${ports.length} ports) for LAN agent '${agent.name}'.`,
          },
        ],
        check_matrix: [],
        devices: [],
        findings: [],
      };

      await saveScan(record);
      await setSetting(
        `job_params:${scanId}`,
        JSON.stringify({
          scan_id: scanId,
          raw_target: validatedTarget.raw_input,
          target: validatedTarget.normalized,
          hosts: validatedTarget.hosts,
          profile,
          ports,
          use_nmap: useNmap,
        })
      );

      return jsonResponse({ scan: record }, 202);
    } catch (err) {
      if (err instanceof ValidationError) {
        return errorResponse(err.message, 400);
      }
      return errorResponse(err instanceof Error ? err.message : "Failed to queue scan.", 400);
    }
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/scans",
};
