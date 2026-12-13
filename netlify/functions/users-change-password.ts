import type { Config } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { typedDb } from "../../db";
import { users } from "../../db/schema";
import { hashPassword, requireSession, validatePasswordStrength, verifyPassword } from "../../lib/auth";
import { errorResponse, jsonResponse, readJsonBody } from "../../lib/http";

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const body = await readJsonBody(req);
  if (!body) return errorResponse("Invalid JSON body.", 400);

  const actingUser = auth.session.username.toLowerCase();
  const isAdmin = auth.session.role === "admin";
  const targetUsername = String(body.username || actingUser).trim().toLowerCase();
  const currentPw = String(body.current_password || "");
  const newPw = String(body.new_password || "");

  if (!targetUsername) {
    return errorResponse("Username is required.", 400);
  }
  if (!isAdmin && targetUsername !== actingUser) {
    return errorResponse("You can only change your own password.", 403);
  }

  const db = typedDb();
  const rows = await db
    .select()
    .from(users)
    .where(eq(users.username, targetUsername))
    .limit(1);
  const user = rows[0];
  if (!user) {
    return errorResponse("User not found.", 404);
  }

  if (targetUsername === actingUser || !isAdmin) {
    if (!(await verifyPassword(currentPw, user.passwordHash))) {
      return errorResponse("Current password is incorrect.", 403);
    }
  }

  try {
    validatePasswordStrength(newPw);
    const passwordHash = await hashPassword(newPw);
    await db
      .update(users)
      .set({ passwordHash })
      .where(eq(users.username, targetUsername));
    return jsonResponse({ updated: true, username: targetUsername });
  } catch (err) {
    return errorResponse(err instanceof Error ? err.message : "Failed to update password.", 400);
  }
}

export const config: Config = {
  path: "/api/users/change-password",
};
