import crypto from "node:crypto";
import type { Config } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { typedDb } from "../../db";
import { users } from "../../db/schema";
import { hashPassword, requireAdmin, validatePasswordStrength, validateUsername } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  const auth = await requireAdmin(req);
  if (auth.error) return auth.error;

  const db = typedDb();

  if (req.method === "GET") {
    const rows = await db
      .select({
        user_id: users.userId,
        username: users.username,
        role: users.role,
        created_at: users.createdAt,
      })
      .from(users)
      .orderBy(users.createdAt);
    return jsonResponse({ users: rows });
  }

  if (req.method === "POST") {
    const body = await readJsonBody(req);
    if (!body) return errorResponse("Invalid JSON body.", 400);

    try {
      const username = validateUsername(String(body.username || ""));
      const password = String(body.password || "");
      validatePasswordStrength(password);
      const role = String(body.role || "analyst").trim().toLowerCase();
      if (role !== "admin" && role !== "analyst") {
        throw new Error("Role must be 'admin' or 'analyst'.");
      }

      const existing = await db
        .select({ userId: users.userId })
        .from(users)
        .where(eq(users.username, username))
        .limit(1);
      if (existing.length > 0) {
        return errorResponse(`User '${username}' already exists.`, 400);
      }

      const userId = `usr-${crypto.randomBytes(6).toString("hex")}`;
      const createdAt = new Date().toISOString();
      const passwordHash = await hashPassword(password);
      await db.insert(users).values({
        userId,
        username,
        passwordHash,
        role,
        createdAt,
      });

      return jsonResponse({ user: { user_id: userId, username, role, created_at: createdAt } }, 201);
    } catch (err) {
      return errorResponse(err instanceof Error ? err.message : "Invalid user data.", 400);
    }
  }

  return errorResponse("Method not allowed.", 405);
}

export const config: Config = {
  path: "/api/users",
};
