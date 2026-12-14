import type { Config, Context } from "@netlify/functions";
import { getScan, saveScan, type ApiDevice, type ApiFinding } from "../../db";
import { authenticateAgent } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";
import { recordAlertsForCompletedScan } from "../../lib/schedules";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const agent = await authenticateAgent(req);
  if (!agent) {
    return errorResponse("Invalid or missing agent credentials.", 401);
  }

  const scanId = decodeURIComponent(String(context.params.scanId || "")).trim();
  const body = await readJsonBody(req);
  if (!scanId || !body) {
    return errorResponse("Invalid JSON payload.", 400);
  }

  const rec = await getScan(scanId);
  if (!rec || rec.agent_id !== agent.agentId) {
    return errorResponse("Job not found or not assigned to this agent.", 404);
  }

  if (typeof body.progress === "number") {
    rec.progress = Math.max(0, Math.min(100, Math.trunc(body.progress)));
  }
  if (typeof body.current_stage === "string") {
    rec.current_stage = body.current_stage.slice(0, 200);
  }
  if (typeof body.engine === "string") {
    rec.engine = body.engine.slice(0, 40);
  }
  if (Array.isArray(body.activity_log)) {
    rec.activity_log = body.activity_log.slice(-250);
  }
  if (Array.isArray(body.check_matrix)) {
    rec.check_matrix = body.check_matrix;
  }
  if (Array.isArray(body.devices)) {
    rec.devices = body.devices as ApiDevice[];
  }
  if (Array.isArray(body.findings)) {
    rec.findings = body.findings as ApiFinding[];
  }
  if (body.summary && typeof body.summary === "object") {
    rec.summary = body.summary as ApiScanRecordSummary;
  }

  const newStatus = String(body.status || "").trim().toLowerCase();
  if (newStatus === "completed" || newStatus === "cancelled" || newStatus === "failed") {
    rec.status = newStatus;
    rec.completed_at = new Date().toISOString();
    if (typeof body.duration_seconds === "number") {
      rec.duration_seconds = body.duration_seconds;
    }
    if (typeof body.error === "string" && body.error) {
      rec.error = body.error.slice(0, 400);
    }
  } else if (rec.status === "queued") {
    rec.status = "running";
  }

  await saveScan(rec);
  if (rec.status === "completed") {
    await recordAlertsForCompletedScan(rec);
  }
  return jsonResponse({ ok: true, status: rec.status });
}

type ApiScanRecordSummary = NonNullable<Awaited<ReturnType<typeof getScan>>>["summary"];

export const config: Config = {
  path: "/api/agent/jobs/:scanId/update",
};
