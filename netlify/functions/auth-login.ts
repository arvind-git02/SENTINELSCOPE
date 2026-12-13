import type { Config } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { ensureDbReady, typedDb } from "../../db";
import { users } from "../../db/schema";
import {
  buildSessionCookieHeader,
  checkLoginRateLimit,
  createSignedSessionToken,
  hasAnyUsers,
  recordLoginFailure,
  resetLoginRateLimit,
  verifyPassword,
} from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }

  const limit = checkLoginRateLimit(req);
  if (limit.blocked) {
    return errorResponse(`Too many failed attempts. Try again in ${limit.retryAfter}s.`, 429);
  }

  await ensureDbReady();
  if (!(await hasAnyUsers())) {
    return errorResponse(
      "No user account is configured yet. Set SENTINELSCOPE_ADMIN_USER and SENTINELSCOPE_ADMIN_PASSWORD.",
      400
    );
  }

  const body = await readJsonBody(req);
  if (!body) return errorResponse("Invalid JSON body.", 400);

  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!username || !password) {
    recordLoginFailure(req);
    return errorResponse("Username and password are required.", 401);
  }

  const rows = await typedDb()
    .select()
    .from(users)
    .where(eq(users.username, username))
    .limit(1);
  const user = rows[0];
  if (!user || !(await verifyPassword(password, user.passwordHash))) {
    recordLoginFailure(req);
    return errorResponse("Invalid username or password.", 401);
  }

  resetLoginRateLimit(req);
  const sessionToken = await createSignedSessionToken(user.username, user.role);
  return jsonResponse(
    {
      authenticated: true,
      username: user.username,
      role: user.role,
      session_token: sessionToken,
    },
    200,
    { "Set-Cookie": buildSessionCookieHeader(req, sessionToken) }
  );
}

export const config: Config = {
  path: "/api/auth/login",
};
