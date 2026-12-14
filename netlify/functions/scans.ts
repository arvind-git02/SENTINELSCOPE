import type { Config } from "@netlify/functions";
import { listScans } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { createQueuedScanJob } from "../../lib/schedules";
import { ValidationError } from "../../lib/validators";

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
      if (
        typeof rawOwner !== "string" ||
        typeof rawTarget !== "string" ||
        typeof rawProfile !== "string" ||
        typeof rawCustomPorts !== "string"
      ) {
        throw new ValidationError("Text fields must be valid strings.");
      }
      if (typeof body.use_nmap !== "undefined" && typeof body.use_nmap !== "boolean") {
        throw new ValidationError("use_nmap must be a boolean value.");
      }

      const agentId = String(body.agent_id || "").trim();
      if (!agentId) {
        return errorResponse(
          "Cloud mode cannot scan private LANs directly. Enroll and select a LAN Agent.",
          400
        );
      }

      const record = await createQueuedScanJob({
        target: rawTarget,
        profile: rawProfile,
        customPorts: rawCustomPorts,
        authorizedOwner: rawOwner,
        authorizationConfirmed: rawAuth,
        useNmap: Boolean(body.use_nmap ?? false),
        agentId,
        createdBy: auth.session.username,
      });

      return jsonResponse({ scan: record }, 202);
    } catch (err) {
      if (err instanceof ValidationError) {
        return errorResponse(err.message, 400);
      }
      const msg = err instanceof Error ? err.message : "Failed to queue scan.";
      return errorResponse(msg, msg.includes("not found") ? 404 : 400);
    }
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/scans",
};
