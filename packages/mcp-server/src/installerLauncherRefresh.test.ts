import { spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";
import { refreshMcpLauncherPin } from "./cli/setup.js";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..", "..");
const INSTALLER = resolve(REPO_ROOT, "install-client.sh");

async function writeExecutable(filePath: string, content: string): Promise<void> {
  await writeFile(filePath, content, { mode: 0o700 });
  await chmod(filePath, 0o700);
}

async function prepareFakeInstallerEnvironment(root: string): Promise<{ home: string; fakeBin: string }> {
  const home = join(root, "home");
  const fakeBin = join(root, "fake-bin");
  await mkdir(home, { recursive: true });
  await mkdir(fakeBin, { recursive: true });

  await writeExecutable(join(fakeBin, "git"), [
    "#!/bin/sh",
    'if [ "$1" = "clone" ]; then',
    "  for last do :; done",
    '  mkdir -p "$last/packages/mcp-server"',
    "  exit 0",
    "fi",
    'if [ "$1" = "-C" ] && [ "$3" = "rev-parse" ]; then',
    "  printf '%s\\n' 0123456789abcdef0123456789abcdef01234567",
    "  exit 0",
    "fi",
    "exit 0",
    "",
  ].join("\n"));

  await writeExecutable(join(fakeBin, "npx"), "#!/bin/sh\nexit 0\n");

  await writeExecutable(join(fakeBin, "npm"), [
    "#!/bin/sh",
    'if [ "$1" = "prefix" ] && [ "$2" = "-g" ]; then',
    "  printf '%s\\n' \"$HOME/.local\"",
    "  exit 0",
    "fi",
    'if [ "$1" = "install" ]; then',
    '  mkdir -p "$HOME/.local/bin"',
    "  for name in secretvault secretvault-cli secretvault-mcp securevault securevault-cli; do",
    "    cat > \"$HOME/.local/bin/$name\" <<'EOF'",
    "#!/bin/sh",
    'case "$1" in',
    "  --help) exit 0 ;;",
    "  __refresh-mcp-launcher)",
    "    printf '%s\\n' \"refresh-called\" >> \"$HOME/refresh.log\"",
    '    if [ "${FAKE_REFRESH_FAIL:-0}" = "1" ]; then',
    "      printf '%s\\n' \"simulated launcher refresh failure\" >&2",
    "      exit 7",
    "    fi",
    "    exit 0",
    "    ;;",
    "esac",
    "exit 0",
    "EOF",
    '    chmod +x "$HOME/.local/bin/$name"',
    "  done",
    "  exit 0",
    "fi",
    "exit 0",
    "",
  ].join("\n"));

  return { home, fakeBin };
}

function runFakeInstaller(home: string, fakeBin: string, fakeRefreshFail = false): ReturnType<typeof spawnSync> {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    PATH: `${fakeBin}${delimiter}${process.env.PATH ?? ""}`,
    SECRETVAULT_NON_INTERACTIVE: "1",
    SECRETVAULT_RELEASE_TAG: "0123456789abcdef0123456789abcdef01234567",
  };
  delete env.SECRETVAULT_TARBALL_SHA256;
  if (fakeRefreshFail) env.FAKE_REFRESH_FAIL = "1";
  return spawnSync("bash", [INSTALLER], { env, encoding: "utf8", timeout: 30_000 });
}

describe("install-client.sh non-interactive launcher refresh", () => {
  it("invokes the newly installed CLI's internal refresh entry point after install", async () => {
    const root = await mkdtemp(join(tmpdir(), "secretvault-installer-refresh-"));
    try {
      const { home, fakeBin } = await prepareFakeInstallerEnvironment(root);
      const result = runFakeInstaller(home, fakeBin);
      expect(result.status, String(result.stderr)).toBe(0);
      expect(await readFile(join(home, "refresh.log"), "utf8")).toContain("refresh-called");
      expect(String(result.stdout)).toContain("Non-interactive update complete");
      expect(String(result.stderr)).not.toContain("refreshing the MCP launcher failed");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("warns clearly but does not fail the install when launcher refresh fails", async () => {
    const root = await mkdtemp(join(tmpdir(), "secretvault-installer-refresh-"));
    try {
      const { home, fakeBin } = await prepareFakeInstallerEnvironment(root);
      const result = runFakeInstaller(home, fakeBin, true);
      expect(result.status, String(result.stderr)).toBe(0);
      expect(await readFile(join(home, "refresh.log"), "utf8")).toContain("refresh-called");
      expect(String(result.stderr)).toContain("simulated launcher refresh failure");
      expect(String(result.stderr)).toContain("Warning: SecretVault installed, but refreshing the MCP launcher failed");
      expect(String(result.stdout)).toContain("Non-interactive update complete");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("internal MCP launcher refresh entry point", () => {
  it("migrates a marked launcher without modifying credentials", async () => {
    const root = await mkdtemp(join(tmpdir(), "secretvault-refresh-entry-"));
    try {
      const home = join(root, "home");
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const credPath = join(dir, "mcp-credential.key");
      const key = "sv_fake_entrypoint_key_1234567890abcdef";
      await writeFile(credPath, key, { mode: 0o600 });
      const oldLauncher = [
        "#!/usr/bin/env sh",
        "# Auto-generated by secretvault setup. Reads the client key at runtime;",
        "set -eu",
        `key="$(cat '${credPath}')"`,
        "echo later",
        "exec npx -y mcp-remote@0.18.0 'https://entry.example.test/mcp' --header \"Authorization: Bearer $key\" --allow-http",
        "",
      ].join("\n");
      const launcherPath = join(dir, "mcp-launcher.sh");
      await writeFile(launcherPath, oldLauncher, { mode: 0o700 });

      const env: NodeJS.ProcessEnv = { ...process.env, HOME: home };
      const result = spawnSync(
        process.execPath,
        ["--import", "tsx", resolve(REPO_ROOT, "packages", "mcp-server", "src", "index.ts"), "__refresh-mcp-launcher"],
        { cwd: REPO_ROOT, env, encoding: "utf8", timeout: 30_000 },
      );
      expect(result.status, String(result.stderr)).toBe(0);
      expect(String(result.stdout)).toContain("Refreshed the MCP launcher");
      const migrated = await readFile(launcherPath, "utf8");
      expect(migrated).toContain("--header-file");
      expect(migrated).toContain("https://entry.example.test/mcp");
      expect(migrated).toContain('key="$(cat');
      expect(migrated).not.toMatch(/--header\s/);
      expect(await readFile(credPath, "utf8")).toBe(key);
      expect(refreshMcpLauncherPin(home)).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
