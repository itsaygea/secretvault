#!/usr/bin/env node
// End-to-end auth + rate-limit smoke for the CI Compose stack.
//
// Proves that:
//   1. Pre-auth login succeeds against the shared Postgres rate-limit store.
//   2. A session token can make an authenticated call (tenant JWT minted from
//      SECRETVAULT_PGRST_JWT_SECRET, RLS enforced by the database).
//   3. Repeated login attempts are denied with 429 by the real limiter —
//      proven a genuine limit, not a store failure, by requiring several
//      401s first and a Retry-After + RATE_LIMITED envelope on the 429.
//
// Usage: node ci/rate-limit-smoke.mjs http://localhost:3004 admin ci-password

const baseUrl = process.argv[2] || "http://localhost:3004";
const username = process.argv[3] || "admin";
const password = process.argv[4] || "ci-password";

let failures = 0;
const fail = (message) => { failures += 1; console.error(`✗ ${message}`); };
const ok = (message) => console.log(`✓ ${message}`);

async function postLogin(body) {
  const res = await fetch(new URL("/api/auth/login", baseUrl), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { status: res.status, json, text, retryAfter: res.headers.get("retry-after") };
}

async function main() {
  const login = await postLogin({ username, password });
  if (login.status !== 200 || !login.json?.token) {
    fail(`login failed (status ${login.status}): ${login.text}`);
  } else {
    ok("admin login succeeds");
    const me = await fetch(new URL("/api/me", baseUrl), {
      headers: { Authorization: `Bearer ${login.json.token}` },
    });
    const meText = await me.text();
    let meJson = null;
    try { meJson = meText ? JSON.parse(meText) : null; } catch {}
    if (me.status === 200 && meJson?.username === username) {
      ok("authenticated GET /api/me succeeds");
    } else {
      fail(`authenticated GET /api/me failed (status ${me.status}): ${meText}`);
    }
  }

  // A fresh identity avoids the successful login's account bucket. The shared
  // source-IP login bucket is still charged, so repeated 401s must turn into 429.
  const probe = `ci-ratelimit-probe-${Date.now()}`;
  const attempts = [];
  for (let i = 0; i < 15; i += 1) {
    const res = await postLogin({ username: probe, password: "wrong-password" });
    attempts.push(res);
    if (res.status === 429) break;
  }
  const statuses = attempts.map((a) => a.status);
  const limitedIndex = attempts.findIndex((a) => a.status === 429);
  const limited = limitedIndex >= 0 ? attempts[limitedIndex] : null;
  const beforeLimit = limitedIndex >= 0 ? attempts.slice(0, limitedIndex) : attempts;

  if (!limited) {
    fail(`expected a 429 from repeated login attempts; got: ${statuses.join(",")}`);
  } else {
    // A store failure also surfaces as 429 (fail-closed), so a bare 429 proves
    // nothing: require several genuine 401s first, then a 429 carrying the
    // real-limit envelope and a positive Retry-After.
    if (beforeLimit.length < 3 || beforeLimit.some((a) => a.status !== 401)) {
      fail(`429 must follow several 401s (not a store failure on first attempt); got: ${statuses.join(",")}`);
    } else if (limited.json?.error?.code !== "RATE_LIMITED") {
      fail(`429 body is not the RATE_LIMITED envelope: ${limited.text}`);
    } else {
      const retryAfter = Number(limited.retryAfter);
      if (!Number.isInteger(retryAfter) || retryAfter <= 0) {
        fail(`429 missing a positive Retry-After header (got: ${limited.retryAfter})`);
      } else {
        ok(`repeated login attempts rate-limit with 429 after ${beforeLimit.length} 401s (Retry-After: ${retryAfter}s)`);
      }
    }
  }

  if (failures > 0) {
    console.error(`\n${failures} rate-limit smoke check(s) failed.`);
    process.exit(1);
  }
  console.log("✓ authenticated rate limiting works end to end");
}

main().catch((err) => {
  console.error("✗ unexpected error:", err);
  process.exit(1);
});
