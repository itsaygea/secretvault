import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";

// Source-level regression guards for two ESM-era entrypoint bugs found in
// independent review: CommonJS require() inside the ESM rotate-key CLI
// (crashes the built dist before reading any key), and the interactive
// rotate flow sending {value} where the server requires {new_value}.
describe("CLI entrypoint regressions", () => {
  it("rotateKey uses ESM imports, never require()", async () => {
    const src = readFileSync(resolve(import.meta.dirname, "cli", "rotateKey.ts"), "utf8");
    expect(src).not.toMatch(/\brequire\s*\(/);
    expect(src).toMatch(/from "node:fs"/);
    const mod = await import("./cli/rotateKey.js");
    expect(typeof mod.handleRotateMasterKeyCli).toBe("function");
  });

  it("interactive rotate sends the server's new_value field on both paths", () => {
    const src = readFileSync(resolve(import.meta.dirname, "cli", "interactive.ts"), "utf8");
    expect(src).not.toMatch(/JSON\.stringify\(\{\s*value\s*\}\)/);
    expect(src.match(/new_value: value/g)?.length).toBe(2);
  });
});
