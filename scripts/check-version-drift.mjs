#!/usr/bin/env node
// Check that installers, client, bridge, server, workspace manifests, and
// OpenAPI all agree with the single version source in root package.json.
// packages/sdk intentionally keeps its own version.

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const readText = (rel) => readFileSync(join(root, rel), "utf8");
const readJson = (rel) => JSON.parse(readText(rel));

const expected = readJson("package.json").version;
const errors = [];

const checkEq = (label, actual, want = expected) => {
  if (actual !== want) errors.push(`${label}: expected ${want}, got ${actual}`);
};

const checkMatch = (label, rel, re, want = expected) => {
  const m = readText(rel).match(re);
  if (!m) errors.push(`${label} (${rel}): version pattern not found`);
  else checkEq(`${label} (${rel})`, m[1], want);
};

for (const pkg of [
  "packages/admin/package.json",
  "packages/bridge/package.json",
  "packages/client/package.json",
  "packages/mcp-server/package.json",
  "packages/shared/package.json",
  "packages/testing/package.json",
]) {
  checkEq(pkg, readJson(pkg).version);
}

for (const [pkg, dep] of [
  ["packages/admin/package.json", "@secretvault/client"],
  ["packages/bridge/package.json", "@secretvault/client"],
  ["packages/sdk/package.json", "@secretvault/admin"],
  ["packages/sdk/package.json", "@secretvault/client"],
]) {
  checkEq(`${pkg} dependencies.${dep}`, readJson(pkg).dependencies?.[dep]);
}

checkEq("docs/openapi.json info.version", readJson("docs/openapi.json").info?.version);
checkMatch("client userAgent", "packages/client/src/internal.ts", /SecretVaultClient\/([0-9]+\.[0-9]+\.[0-9]+)/);
checkMatch("bridge userAgent", "packages/bridge/src/index.ts", /SecretVaultBridge\/([0-9]+\.[0-9]+\.[0-9]+)/);
checkMatch("install-server.sh VERSION", "install-server.sh", /^\s*VERSION="v([0-9]+\.[0-9]+\.[0-9]+)"/m);
checkMatch("install-client.sh VERSION", "install-client.sh", /^\s*VERSION="v([0-9]+\.[0-9]+\.[0-9]+)"/m);

if (errors.length > 0) {
  console.error("Version drift detected:");
  for (const error of errors) console.error(`- ${error}`);
  process.exit(1);
}

console.log(`Version drift check passed (${expected}).`);
