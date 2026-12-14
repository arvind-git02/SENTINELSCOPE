import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { eq } from "drizzle-orm";
import { ensureDbReady, typedDb } from "../db";
import { agents, loginRateLimits, users } from "../db/schema";
import { getClientIp, jsonResponse } from "./http";

const SESSION_COOKIE_NAME = "sentinelscope_session";
const SESSION_TTL_SEC = 12 * 60 * 60;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;

let cachedSigningSecret: string | null = null;

async function getSigningSecret(): Promise<string> {
  if (cachedSigningSecret) return cachedSigningSecret;
  const netlifyEnv = (globalThis as { Netlify?: { env?: { get?: (k: string) => string | undefined } } }).Netlify?.env;
  const fromEnv = (netlifyEnv?.get?.("SENTINELSCOPE_SECRET_KEY") || process.env.SENTINELSCOPE_SECRET_KEY || "").trim();
  if (fromEnv) {
    cachedSigningSecret = fromEnv;
    return cachedSigningSecret;
  }
  await ensureDbReady();
  const db = typedDb();
  const { appSettings } = await import("../db/schema");
  const existing = await db
    .select()
    .from(appSettings)
    .where(eq(appSettings.key, "session_signing_secret"))
    .limit(1);
  if (existing[0]?.value) {
    cachedSigningSecret = existing[0].value;
    return cachedSigningSecret;
  }
  const generated = crypto.randomBytes(32).toString("hex");
  await db
    .insert(appSettings)
    .values({ key: "session_signing_secret", value: generated })
    .onConflictDoNothing();
  const confirmed = await db
    .select()
    .from(appSettings)
    .where(eq(appSettings.key, "session_signing_secret"))
    .limit(1);
  cachedSigningSecret = confirmed[0]?.value || generated;
  return cachedSigningSecret;
}

export interface SessionPayload {
  username: string;
  role: string;
  exp: number;
}

async function signToken(payloadB64: string): Promise<string> {
  const secret = await getSigningSecret();
  return crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("base64url");
}

export async function createSignedSessionToken(username: string, role: string): Promise<string> {
  const payload: SessionPayload = {
    username,
    role,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
  const sig = await signToken(payloadB64);
  return `${payloadB64}.${sig}`;
}

export function buildSessionCookieHeader(req: Request, token: string): string {
  const proto = req.headers.get("x-forwarded-proto") || new URL(req.url).protocol.replace(":", "");
  const isHttps = proto === "https";
  const sameSite = isHttps ? "SameSite=None; Secure" : "SameSite=Lax";
  return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; ${sameSite}; Path=/; Max-Age=${SESSION_TTL_SEC}`;
}

export function clearSessionCookieHeader(req: Request): string {
  const proto = req.headers.get("x-forwarded-proto") || new URL(req.url).protocol.replace(":", "");
  const isHttps = proto === "https";
  const sameSite = isHttps ? "SameSite=None; Secure" : "SameSite=Lax";
  return `${SESSION_COOKIE_NAME}=; HttpOnly; ${sameSite}; Path=/; Max-Age=0`;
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

async function verifyRawToken(raw: string): Promise<{ payload: SessionPayload | null; reason: string }> {
  const dotIdx = raw.indexOf(".");
  if (dotIdx <= 0) return { payload: null, reason: "malformed_token" };
  const payloadB64 = raw.slice(0, dotIdx);
  const sig = raw.slice(dotIdx + 1);
  const expected = await signToken(payloadB64);

  const a = Buffer.from(sig, "utf-8");
  const b = Buffer.from(expected, "utf-8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { payload: null, reason: "bad_signature" };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as SessionPayload;
    if (!parsed.username || !parsed.role || typeof parsed.exp !== "number") {
      return { payload: null, reason: "invalid_payload" };
    }
    if (parsed.exp < Math.floor(Date.now() / 1000)) {
      return { payload: null, reason: "expired" };
    }
    return { payload: parsed, reason: "ok" };
  } catch {
    return { payload: null, reason: "parse_error" };
  }
}

export async function verifySessionWithReason(
  req: Request
): Promise<{ session: SessionPayload | null; reason: string }> {
  const customHdr = (req.headers.get("x-sentinel-session") || "").trim();
  if (customHdr) {
    const res = await verifyRawToken(customHdr);
    if (res.payload) return { session: res.payload, reason: "ok" };
    return { session: null, reason: `hdr_${res.reason}` };
  }
  const authHdr = req.headers.get("authorization") || "";
  if (authHdr.startsWith("Bearer ")) {
    const bearer = authHdr.slice("Bearer ".length).trim();
    const res = await verifyRawToken(bearer);
    if (res.payload) return { session: res.payload, reason: "ok" };
    return { session: null, reason: `bearer_${res.reason}` };
  }
  const cookies = parseCookies(req.headers.get("cookie"));
  const raw = cookies[SESSION_COOKIE_NAME];
  if (!raw) return { session: null, reason: "missing_token" };
  const res = await verifyRawToken(raw);
  return { session: res.payload, reason: res.payload ? "ok" : `cookie_${res.reason}` };
}

export async function verifySessionCookie(req: Request): Promise<SessionPayload | null> {
  const res = await verifySessionWithReason(req);
  return res.session;
}

export async function requireSession(
  req: Request
): Promise<{ session: SessionPayload; error?: never } | { session?: never; error: Response }> {
  await ensureDbReady();
  const { session: sess, reason } = await verifySessionWithReason(req);
  if (!sess) {
    return {
      error: jsonResponse({ error: "Authentication required.", auth_required: true, reason }, 401),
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

export const LOGIN_MAX_ATTEMPTS = 5;
export const LOGIN_WINDOW_MS = 15 * 60 * 1000;

export function makeLoginRateKey(ip: string, username: string): string {
  const cleanIp = (ip || "unknown").trim() || "unknown";
  const cleanUser = (username || "").trim().toLowerCase() || "_empty_";
  return `${cleanIp}::${cleanUser}`;
}

export function evaluateRateLimitState(
  attempts: number[],
  lockedUntilMs: number,
  nowMs = Date.now()
): { blocked: boolean; retryAfter: number; recentAttempts: number[] } {
  const recentAttempts = (Array.isArray(attempts) ? attempts : []).filter(
    (t) => typeof t === "number" && nowMs - t < LOGIN_WINDOW_MS
  );
  if (lockedUntilMs > nowMs) {
    return {
      blocked: true,
      retryAfter: Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000)),
      recentAttempts,
    };
  }
  if (recentAttempts.length >= LOGIN_MAX_ATTEMPTS) {
    const unlockAt = recentAttempts[0] + LOGIN_WINDOW_MS;
    if (unlockAt > nowMs) {
      return {
        blocked: true,
        retryAfter: Math.max(1, Math.ceil((unlockAt - nowMs) / 1000)),
        recentAttempts,
      };
    }
  }
  return { blocked: false, retryAfter: 0, recentAttempts };
}

export async function checkLoginRateLimit(
  req: Request,
  username: string
): Promise<{ blocked: boolean; retryAfter: number }> {
  await ensureDbReady();
  const key = makeLoginRateKey(getClientIp(req), username);
  const rows = await typedDb()
    .select()
    .from(loginRateLimits)
    .where(eq(loginRateLimits.rateKey, key))
    .limit(1);
  const row = rows[0];
  if (!row) return { blocked: false, retryAfter: 0 };

  const res = evaluateRateLimitState(row.attemptsJson || [], row.lockedUntilMs || 0);
  if (!res.blocked && row.lockedUntilMs > 0) {
    await typedDb()
      .update(loginRateLimits)
      .set({
        attemptsJson: res.recentAttempts,
        lockedUntilMs: 0,
        updatedAt: new Date().toISOString(),
      })
      .where(eq(loginRateLimits.rateKey, key));
  }
  return { blocked: res.blocked, retryAfter: res.retryAfter };
}

export async function recordLoginFailure(req: Request, username: string): Promise<void> {
  await ensureDbReady();
  const nowMs = Date.now();
  const key = makeLoginRateKey(getClientIp(req), username);
  const db = typedDb();
  const rows = await db
    .select()
    .from(loginRateLimits)
    .where(eq(loginRateLimits.rateKey, key))
    .limit(1);

  const existing = rows[0];
  const recent = (existing?.attemptsJson || []).filter((t) => nowMs - t < LOGIN_WINDOW_MS);
  recent.push(nowMs);
  const nextLockUntil = recent.length >= LOGIN_MAX_ATTEMPTS ? recent[0] + LOGIN_WINDOW_MS : 0;
  const nowIso = new Date(nowMs).toISOString();

  await db
    .insert(loginRateLimits)
    .values({
      rateKey: key,
      attemptsJson: recent,
      lockedUntilMs: nextLockUntil,
      updatedAt: nowIso,
    })
    .onConflictDoUpdate({
      target: loginRateLimits.rateKey,
      set: {
        attemptsJson: recent,
        lockedUntilMs: nextLockUntil,
        updatedAt: nowIso,
      },
    });
}

export async function resetLoginRateLimit(req: Request, username: string): Promise<void> {
  await ensureDbReady();
  const key = makeLoginRateKey(getClientIp(req), username);
  await typedDb().delete(loginRateLimits).where(eq(loginRateLimits.rateKey, key));
}

export async function hasAnyUsers(): Promise<boolean> {
  await ensureDbReady();
  const rows = await typedDb().select({ userId: users.userId }).from(users).limit(1);
  return rows.length > 0;
}
