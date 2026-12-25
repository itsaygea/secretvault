import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";

const setupSrc = readFileSync(
  resolve(import.meta.dirname, "cli", "setup.ts"),
  "utf8",
);

// SV-AUD-012: the generated client launcher must pin mcp-remote to an audited
// exact version — it runs with the client key, so resolving "latest" at runtime
// is unverified remote code execution.
describe("mcp-remote version pinning (SV-AUD-012)", () => {
  it("declares a pinned MCP_REMOTE_VERSION constant", () => {
    expect(setupSrc).toMatch(/MCP_REMOTE_VERSION\s*=\s*"[\d.]+"/);
    expect(setupSrc).toMatch(/MCP_REMOTE_SPEC\s*=\s*`mcp-remote@\$\{MCP_REMOTE_VERSION\}`/);
  });

  it("the POSIX launcher execs the pinned spec, not bare mcp-remote", () => {
    expect(setupSrc).toMatch(/exec npx -y \$\{MCP_REMOTE_SPEC\}/);
  });

  it("the Windows launcher spawns npx-cli.js with the pinned spec and no shell", () => {
    expect(setupSrc).toMatch(/\[npxCli, "-y", \$\{JSON\.stringify\(MCP_REMOTE_SPEC\)\}/);
    expect(setupSrc).toMatch(/spawn\(process\.execPath, args, \{ stdio: "inherit" \}\)/);
    expect(setupSrc).not.toMatch(/shell:\s*true/);
  });

  it("keeps package.json and the lockfile in sync with the constant (SV-AUD-012)", () => {
    const version = /MCP_REMOTE_VERSION\s*=\s*"([\d.]+)"/.exec(setupSrc)?.[1];
    expect(version).toBeTruthy();
    const pkg = JSON.parse(readFileSync(resolve(import.meta.dirname, "..", "package.json"), "utf8"));
    expect(pkg.dependencies["mcp-remote"]).toBe(version);
    const lock = JSON.parse(readFileSync(resolve(import.meta.dirname, "..", "..", "..", "package-lock.json"), "utf8"));
    expect(lock.packages["packages/mcp-server"].dependencies["mcp-remote"]).toBe(version);
    // Resolved entry may be hoisted (node_modules/mcp-remote) or nested under
    // the workspace (packages/mcp-server/node_modules/mcp-remote) depending
    // on npm's layout for the starting tree — either must resolve the pin.
    const resolved = lock.packages["node_modules/mcp-remote"]
      ?? lock.packages["packages/mcp-server/node_modules/mcp-remote"];
    expect(resolved?.version).toBe(version);
  });

  it("does not emit an unpinned 'npx -y mcp-remote ' anywhere", () => {
    // Any remaining bare `mcp-remote` (no @version) in an npx invocation is a pinning leak.
    expect(setupSrc).not.toMatch(/npx\s+-y\s+"?mcp-remote"?(?!@)/);
  });
});
