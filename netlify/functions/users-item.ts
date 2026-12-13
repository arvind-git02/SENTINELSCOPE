import type { Config, Context } from "@netlify/functions";
import { eq } from "drizzle-orm";
import { typedDb } from "../../db";
import { users } from "../../db/schema";
import { requireAdmin } from "../../lib/auth";
import { errorResponse, jsonResponse } from "../../lib/http";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "DELETE") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireAdmin(req);
  if (auth.error) return auth.error;

  const target = decodeURIComponent(String(context.params.username || "")).trim().toLowerCase();
  if (!target) return errorResponse("Username is required.", 400);

  const db = typedDb();
  const allUsers = await db.select().from(users);
  const admins = allUsers.filter((u) => u.role === "admin");
  const targetUser = allUsers.find((u) => u.username === target);

  if (!targetUser) {
    return errorResponse("User not found.", 404);
  }
  if (targetUser.role === "admin" && admins.length <= 1) {
    return errorResponse("Cannot delete the last admin account.", 400);
  }

  await db.delete(users).where(eq(users.username, target));
  return jsonResponse({ deleted: true, username: target });
}

export const config: Config = {
  path: "/api/users/:username",
};
