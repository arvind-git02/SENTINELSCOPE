import type { Config } from "@netlify/functions";
import { hasAnyUsers, verifySessionCookie } from "../../lib/auth";
import { jsonResponse } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "GET") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }
  let hasUsers = false;
  let dbError = "";
  try {
    hasUsers = await hasAnyUsers();
  } catch (err) {
    hasUsers = false;
    dbError = err instanceof Error ? err.message : "Database connection failed";
    console.error("Auth status DB error:", err);
  }
  const sess = await verifySessionCookie(req);
  return jsonResponse({
    auth_mode: hasUsers ? "users" : "none",
    has_users: hasUsers,
    setup_required: !hasUsers,
    authenticated: Boolean(sess),
    username: sess?.username || "",
    role: sess?.role || "",
    ...(dbError ? { db_error: dbError } : {}),
  });
}

export const config: Config = {
  path: "/api/auth/status",
};
