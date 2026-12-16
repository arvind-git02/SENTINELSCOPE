import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import esbuild from "esbuild";

const built = esbuild.buildSync({
  entryPoints: [path.resolve("lib/auth.ts")],
  bundle: true,
  platform: "node",
  format: "cjs",
  external: ["@netlify/database", "drizzle-orm", "bcryptjs"],
  write: false,
});

const mod = { exports: {} };
const require = createRequire(import.meta.url);
vm.runInNewContext(built.outputFiles[0].text, {
  module: mod,
  exports: mod.exports,
  require,
  Buffer,
  process,
  console,
});

const { LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MS, makeLoginRateKey, evaluateRateLimitState } = mod.exports;

test("makeLoginRateKey isolates rate-limit buckets by IP and normalized username", () => {
  assert.equal(makeLoginRateKey("1.2.3.4", "Admin"), "1.2.3.4::admin");
  assert.notEqual(makeLoginRateKey("1.2.3.4", "alice"), makeLoginRateKey("1.2.3.4", "bob"));
  assert.notEqual(makeLoginRateKey("1.2.3.4", "admin"), makeLoginRateKey("5.6.7.8", "admin"));
});

test("evaluateRateLimitState allows 5 failures in 15 minutes then blocks with Retry-After", () => {
  assert.equal(LOGIN_MAX_ATTEMPTS, 5);
  assert.equal(LOGIN_WINDOW_MS, 15 * 60 * 1000);

  const t0 = Date.parse("2026-12-14T10:00:00Z");
  const fourFailures = [t0, t0 + 1000, t0 + 2000, t0 + 3000];
  const beforeFifth = evaluateRateLimitState(fourFailures, 0, t0 + 4000);
  assert.equal(beforeFifth.blocked, false);
  assert.equal(beforeFifth.retryAfter, 0);

  const fiveFailures = [...fourFailures, t0 + 4000];
  const afterFifth = evaluateRateLimitState(fiveFailures, t0 + LOGIN_WINDOW_MS, t0 + 60_000);
  assert.equal(afterFifth.blocked, true);
  assert.equal(afterFifth.retryAfter, 840); // 14 minutes remaining

  // Once 15 minutes have passed since the oldest failure, lock expires (partial window retains newer timestamps)
  const partialExpired = evaluateRateLimitState(fiveFailures, t0 + LOGIN_WINDOW_MS, t0 + LOGIN_WINDOW_MS + 1000);
  assert.equal(partialExpired.blocked, false);
  assert.equal(partialExpired.recentAttempts.length, 3);

  // Once 15 minutes have passed since ALL failures, recentAttempts is empty
  const fullyExpired = evaluateRateLimitState(fiveFailures, t0 + LOGIN_WINDOW_MS, t0 + LOGIN_WINDOW_MS + 5000);
  assert.equal(fullyExpired.blocked, false);
  assert.equal(fullyExpired.recentAttempts.length, 0);
});
