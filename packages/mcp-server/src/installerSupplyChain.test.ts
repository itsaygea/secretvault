import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";

const root = resolve(import.meta.dirname, "..", "..", "..");
const server = readFileSync(resolve(root, "install-server.sh"), "utf8");
const client = readFileSync(resolve(root, "install-client.sh"), "utf8");

// SV-AUD-012: installers must be fail-closed, require git, and pin commits with --ref.
describe.each([
  ["install-server.sh", server],
  ["install-client.sh", client],
])("%s supply-chain posture (SV-AUD-012)", (_name, text) => {
  it("runs fail-closed with set -euo pipefail", () => {
    expect(text).toMatch(/set\s+-euo\s+pipefail/);
  });

  it("requires git with a clear message, refuses SECRETVAULT_TARBALL_SHA256, and drops the tarball download path", () => {
    expect(text).toMatch(/command -v git/);
    expect(text).toMatch(/git is required/i);
    expect(text).toMatch(/SECRETVAULT_TARBALL_SHA256.*is not supported/);
    expect(text).not.toMatch(/\.tar\.gz/);
  });

  it("supports an immutable 40-char commit ref via --ref, --ref=, and SECRETVAULT_RELEASE_TAG", () => {
    expect(text).toMatch(/--ref\)/);
    expect(text).toMatch(/--ref=\*\)/);
    expect(text).toMatch(/SECRETVAULT_RELEASE_TAG/);
    expect(text).toMatch(/\[0-9a-fA-F\]\{40\}/);
  });

  it("refuses mutable non-main release refs (fail-closed)", () => {
    expect(text).toMatch(/must be an exact 40-character commit SHA; mutable refs are refused/);
  });
});

describe("install-client.sh fail-closed install (SV-AUD-012)", () => {
  it("does not swallow the global npm CLI install with || true", () => {
    // The critical install line must NOT end in `|| true`. It may keep a
    // best-effort fallback (`|| npm install -g ... --prefix=...`), which is a
    // genuine alternate path, not a silent swallow. Find the line and assert it
    // is not terminated by a bare `|| true`.
    const lines = client.split("\n");
    const installLine = lines.find((l) => /npm install -g \.\/packages\/mcp-server/.test(l));
    expect(installLine, "npm install -g line should exist").toBeDefined();
    expect(installLine!).not.toMatch(/\|\|\s*true\s*$/);
  });
});

describe("install-client.sh PATH registration", () => {
  it("activates the user-local bin directory and persists it for future shells", () => {
    expect(client).toMatch(/LOCAL_BIN_DIR="\$HOME\/\.local\/bin"/);
    expect(client).toMatch(/export PATH="\$LOCAL_BIN_DIR:\$PATH"/);
    expect(client).toContain(".bashrc");
    expect(client).toContain(".zshrc");
    expect(client).toContain(".profile");
    expect(client).toMatch(/NPM_GLOBAL_PREFIX=.*npm prefix -g/);
    expect(client).toContain('NPM_BIN_DIR="$NPM_GLOBAL_PREFIX/bin"');
    expect(client).not.toContain("NODE_BIN_DIR=");
    // Allow node's fs.realpathSync, forbid the non-portable GNU realpath CLI.
    expect(client).not.toMatch(/\brealpath\s+/);
    expect(client).toMatch(/RUNTIME_DIR="\$HOME\/\.local\/share\/secretvault-cli\//);
    expect(client).toContain('cp -a "$TMP_DIR/." "$RUNTIME_DIR/"');
    expect(client).toContain('cd "$RUNTIME_DIR"');
    expect(client).toContain('"$LOCAL_BIN_DIR/securevault" --help');
    expect(client).toContain('current-commit');
    expect(client).toContain('printf \'%s\\n\' "$RUNTIME_VERSION"');
    expect(client).toMatch(/command -v secretvault/);
    expect(client).toMatch(/command -v securevault/);
  });
});

describe("SV-AUD-012 latest-release default", () => {
  it("resolves the latest GitHub Release and never falls back to mutable main", () => {
    expect(server).toMatch(/releases\/latest/);
    expect(client).toMatch(/releases\/latest/);
    expect(server).toMatch(/rate limit/i);
    expect(client).toMatch(/rate limit/i);
    expect(server).not.toMatch(/fetching mutable 'main'/i);
    expect(client).not.toMatch(/fetching mutable 'main'/i);
  });
});
