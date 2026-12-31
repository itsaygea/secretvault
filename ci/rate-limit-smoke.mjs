#!/usr/bin/env node
// End-to-end auth + rate-limit smoke for the CI Compose stack.
//
// Proves that:
//   1. Pre-auth login succeeds against the shared Postgres rate-limit store.
//   2. A session token can make an authenticated call (tenant JWT minted from
//      SECRETVAULT_PGRST_JWT_SECRET, RLS enforced by the database).
//   3. Repeated login attempts are denied with 429 by the real limiter.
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
  return { status: res.status, json, text };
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
  const statuses = [];
  for (let i = 0; i < 15; i += 1) {
    const res = await postLogin({ username: probe, password: "wrong-password" });
    statuses.push(res.status);
    if (res.status === 429) break;
  }
  if (statuses.includes(401) && statuses.includes(429)) {
    ok(`repeated login attempts rate-limit with 429 (statuses: ${statuses.join(",")})`);
  } else {
    fail(`expected 401 then 429 from repeated login attempts; got: ${statuses.join(",")}`);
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
