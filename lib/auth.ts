import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { eq } from "drizzle-orm";
import { ensureDbReady, typedDb } from "../db";
import { agents, users } from "../db/schema";
import { getClientIp, jsonResponse } from "./http";

const SESSION_COOKIE_NAME = "sentinelscope_session";
const SESSION_TTL_SEC = 12 * 60 * 60;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;

// Ephemeral fallback key only when SENTINELSCOPE_SECRET_KEY is not configured yet
const EPHEMERAL_SECRET = crypto.randomBytes(32).toString("hex");

function getSigningSecret(): string {
  const configured = (process.env.SENTINELSCOPE_SECRET_KEY || "").trim();
  return configured || EPHEMERAL_SECRET;
}

export interface SessionPayload {
  username: string;
  role: string;
  exp: number;
}

function signToken(payloadB64: string): string {
  return crypto
    .createHmac("sha256", getSigningSecret())
    .update(payloadB64)
    .digest("base64url");
}

export function createSessionCookieHeader(req: Request, username: string, role: string): string {
  const payload: SessionPayload = {
    username,
    role,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
  const sig = signToken(payloadB64);
  const proto = req.headers.get("x-forwarded-proto") || new URL(req.url).protocol.replace(":", "");
  const secureFlag = proto === "https" ? "; Secure" : "";
  return `${SESSION_COOKIE_NAME}=${payloadB64}.${sig}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SEC}${secureFlag}`;
}

export function clearSessionCookieHeader(req: Request): string {
  const proto = req.headers.get("x-forwarded-proto") || new URL(req.url).protocol.replace(":", "");
  const secureFlag = proto === "https" ? "; Secure" : "";
  return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureFlag}`;
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = val;
  }
  return out;
}

export function verifySessionCookie(req: Request): SessionPayload | null {
  const cookies = parseCookies(req.headers.get("cookie"));
  const raw = cookies[SESSION_COOKIE_NAME];
  if (!raw) return null;
  const dotIdx = raw.indexOf(".");
  if (dotIdx <= 0) return null;
  const payloadB64 = raw.slice(0, dotIdx);
  const sig = raw.slice(dotIdx + 1);
  const expected = signToken(payloadB64);

  const a = Buffer.from(sig, "utf-8");
  const b = Buffer.from(expected, "utf-8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as SessionPayload;
    if (!parsed.username || !parsed.role || typeof parsed.exp !== "number") return null;
    if (parsed.exp < Math.floor(Date.now() / 1000)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function requireSession(
  req: Request
): Promise<{ session: SessionPayload; error?: never } | { session?: never; error: Response }> {
  await ensureDbReady();
  const sess = verifySessionCookie(req);
  if (!sess) {
    return {
      error: jsonResponse({ error: "Authentication required.", auth_required: true }, 401),
    };
  }
  return { session: sess };
}

export async function requireAdmin(
  req: Request
): Promise<{ session: SessionPayload; error?: never } | { session?: never; error: Response }> {
  const res = await requireSession(req);
  if (res.error) return res;
  if (res.session.role !== "admin") {
    return {
      error: jsonResponse({ error: "Admin privileges required." }, 403),
    };
  }
  return { session: res.session };
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 10);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  try {
    return await bcrypt.compare(password, hash);
  } catch {
    return false;
  }
}

export function hashAgentToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export function verifyAgentTokenHash(token: string, expectedHex: string): boolean {
  const actual = hashAgentToken(token);
  const a = Buffer.from(actual, "hex");
  const b = Buffer.from(expectedHex, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function authenticateAgent(req: Request) {
  await ensureDbReady();
  const authHdr = req.headers.get("authorization") || "";
  const agentId = (req.headers.get("x-agent-id") || "").trim();
  if (!authHdr.startsWith("Bearer ") || !agentId) return null;
  const token = authHdr.slice("Bearer ".length).trim();
  if (!token) return null;

  const rows = await typedDb()
    .select()
    .from(agents)
    .where(eq(agents.agentId, agentId))
    .limit(1);
  const ag = rows[0];
  if (!ag) return null;
  if (!verifyAgentTokenHash(token, ag.tokenHash)) return null;
  return ag;
}

export function validateUsername(raw: string): string {
  const clean = raw.trim().toLowerCase();
  if (!USERNAME_RE.test(clean)) {
    throw new Error("Username must be 3-32 characters (letters, digits, '.', '_', '-').");
  }
  return clean;
}

export function validatePasswordStrength(pw: string): void {
  if (typeof pw !== "string" || pw.length < 8) {
    throw new Error("Password must be at least 8 characters long.");
  }
  if (pw.length > 128) {
    throw new Error("Password must not exceed 128 characters.");
  }
}

// Per-instance login rate limiter
const loginAttempts = new Map<string, number[]>();
const lockedUntil = new Map<string, number>();
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 60_000;
const LOCKOUT_MS = 60_000;

export function checkLoginRateLimit(req: Request): { blocked: boolean; retryAfter: number } {
  const ip = getClientIp(req);
  const now = Date.now();
  const until = lockedUntil.get(ip) || 0;
  if (until > now) {
    return { blocked: true, retryAfter: Math.max(1, Math.ceil((until - now) / 1000)) };
  }
  lockedUntil.delete(ip);
  return { blocked: false, retryAfter: 0 };
}

export function recordLoginFailure(req: Request): void {
  const ip = getClientIp(req);
  const now = Date.now();
  const recent = (loginAttempts.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  recent.push(now);
  loginAttempts.set(ip, recent);
  if (recent.length >= MAX_ATTEMPTS) {
    lockedUntil.set(ip, now + LOCKOUT_MS);
  }
}

export function resetLoginRateLimit(req: Request): void {
  const ip = getClientIp(req);
  loginAttempts.delete(ip);
  lockedUntil.delete(ip);
}

export async function hasAnyUsers(): Promise<boolean> {
  await ensureDbReady();
  const rows = await typedDb().select({ userId: users.userId }).from(users).limit(1);
  return rows.length > 0;
}
