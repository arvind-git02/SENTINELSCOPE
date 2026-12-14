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

const DUMMY_PASSWORD_HASH = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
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

  const limit = await checkLoginRateLimit(req, username);
  if (limit.blocked) {
    return jsonResponse(
      { error: `Too many failed login attempts. Try again in ${limit.retryAfter}s.` },
      429,
      { "Retry-After": String(limit.retryAfter) }
    );
  }

  if (!username || !password) {
    await recordLoginFailure(req, username);
    return errorResponse("Invalid username or password.", 401);
  }

  const rows = await typedDb()
    .select()
    .from(users)
    .where(eq(users.username, username))
    .limit(1);
  const user = rows[0];
  const pwMatches = await verifyPassword(password, user ? user.passwordHash : DUMMY_PASSWORD_HASH);
  if (!user || !pwMatches) {
    await recordLoginFailure(req, username);
    return errorResponse("Invalid username or password.", 401);
  }

  await resetLoginRateLimit(req, username);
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
