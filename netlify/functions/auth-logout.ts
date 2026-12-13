import type { Config } from "@netlify/functions";
import { clearSessionCookieHeader } from "../../lib/auth";
import { jsonResponse } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }
  return jsonResponse(
    { authenticated: false },
    200,
    { "Set-Cookie": clearSessionCookieHeader(req) }
  );
}

export const config: Config = {
  path: "/api/auth/logout",
};
