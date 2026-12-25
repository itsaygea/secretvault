import { spawn } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "@secretvault/testing";
import { refreshMcpLauncherPin, writeSecureMcpLauncher } from "./cli/setup.js";

const CURRENT_PIN = /MCP_REMOTE_VERSION\s*=\s*"([\d.]+)"/.exec(
  await readFile(new URL("./cli/setup.ts", import.meta.url), "utf8"),
)?.[1];

async function makeTempHome(homeName = "home with space"): Promise<{ root: string; home: string }> {
  const root = await mkdtemp(join(tmpdir(), "secretvault-launcher-test-"));
  const home = join(root, homeName);
  await mkdir(home, { recursive: true });
  return { root, home };
}

async function writeNpxStub(binDir: string): Promise<void> {
  await mkdir(binDir, { recursive: true });
  const stubPath = join(binDir, "npx");
  await writeFile(stubPath, '#!/bin/sh\nprintf \'%s\\n\' "$@" > "$NPX_ARGV_LOG"\n', { mode: 0o700 });
  await chmod(stubPath, 0o700);
}

function launchEnv(binDir: string, argvLog: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    PATH: `${binDir}${delimiter}${process.env.PATH ?? ""}`,
    NPX_ARGV_LOG: argvLog,
  };
}

function runCommand(
  file: string,
  args: string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(file, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("error", (error) => resolve({ code: null, stdout, stderr: `${stderr}${String(error)}` }));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

async function readArgv(argvLog: string): Promise<string[]> {
  return (await readFile(argvLog, "utf8")).split("\n").filter((line) => line.length > 0);
}

async function expectHeaderFile(headersPath: string, key: string): Promise<void> {
  expect(await readFile(headersPath, "utf8")).toBe(`Authorization: Bearer ${key}\n`);
  if (process.platform !== "win32") {
    expect((await stat(headersPath)).mode & 0o777).toBe(0o600);
  }
}

describe("generated MCP launchers keep the key out of argv", () => {
  it("executes with --header-file, rebuilds the 0600 header file, and follows credential rotation", async () => {
    const { root, home } = await makeTempHome("home with space's quote");
    try {
      const binDir = join(root, "bin");
      await writeNpxStub(binDir);
      const argvLog = join(root, "argv.log");
      const key = "sv_fake_launcher_key_1234567890abcdef";
      const launcher = writeSecureMcpLauncher("https://vault.example.com", key, home);
      const env = launchEnv(binDir, argvLog);
      const headersPath = join(home, ".secretvault", "mcp-headers.txt");
      const credPath = join(home, ".secretvault", "mcp-credential.key");

      const first = await runCommand(launcher.command, launcher.args, env);
      expect(first.stderr).toBe("");
      expect(first.code).toBe(0);

      const argv = await readArgv(argvLog);
      expect(argv).toContain("-y");
      expect(argv).toContain(`mcp-remote@${CURRENT_PIN}`);
      expect(argv).toContain("https://vault.example.com/mcp");
      expect(argv).toContain("--header-file");
      expect(argv).toContain(headersPath);
      expect(argv).toContain("--allow-http");
      expect(argv).not.toContain("--header");
      expect(argv.some((arg) => arg.includes(key))).toBe(false);
      await expectHeaderFile(headersPath, key);
      const entries = await readdir(join(home, ".secretvault"));
      expect(entries.filter((name) => name.startsWith("mcp-headers.txt."))).toEqual([]);

      // Replacing only the credential file is enough for rotation.
      const rotatedKey = "sv_fake_rotated_key_0987654321fedcba";
      await writeFile(credPath, rotatedKey, { mode: 0o600 });
      const second = await runCommand(launcher.command, launcher.args, env);
      expect(second.stderr).toBe("");
      expect(second.code).toBe(0);

      const rotatedArgv = await readArgv(argvLog);
      expect(rotatedArgv.some((arg) => arg.includes(key) || arg.includes(rotatedKey))).toBe(false);
      await expectHeaderFile(headersPath, rotatedKey);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("migrates legacy inline --header launchers for POSIX and Windows, preserving URL and flags", async () => {
    const { root, home } = await makeTempHome();
    try {
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const credPath = join(dir, "mcp-credential.key");
      const headersPath = join(dir, "mcp-headers.txt");
      const key = "sv_fake_migration_key_1234567890abcdef";
      await writeFile(credPath, key, { mode: 0o600 });

      const oldPosix = [
        "#!/usr/bin/env sh",
        "# Auto-generated by secretvault setup. Reads the client key at runtime;",
        "# the key is never placed in this script's argument list.",
        "set -eu",
        `key="$(cat '${credPath}')"`,
        "exec npx -y mcp-remote@0.18.0 'https://custom.example.test/prefix/mcp' --header \"Authorization: Bearer $key\" --allow-http --transport sse",
        "",
      ].join("\n");
      const oldWindows = [
        "#!/usr/bin/env node",
        "// Auto-generated by secretvault setup. Reads the client key at runtime.",
        'const { readFileSync } = require("node:fs");',
        'const { spawn } = require("node:child_process");',
        `const key = readFileSync(${JSON.stringify(credPath)}, "utf8").trim();`,
        'const child = spawn("npx", ["-y","mcp-remote@0.18.0","https://windows.example.test:8443/custom/mcp","--header",`Authorization: Bearer ${key}`,"--allow-http","--transport","sse"], { stdio: "inherit", shell: true });',
        'child.on("exit", (c) => process.exit(c ?? 0));',
        "",
      ].join("\n");
      const shPath = join(dir, "mcp-launcher.sh");
      const cjsPath = join(dir, "mcp-launcher.cjs");
      await writeFile(shPath, oldPosix, { mode: 0o700 });
      await writeFile(cjsPath, oldWindows, { mode: 0o700 });

      expect(refreshMcpLauncherPin(home)).toBe(true);

      const migratedSh = await readFile(shPath, "utf8");
      expect(migratedSh).toContain(`mcp-remote@${CURRENT_PIN}`);
      expect(migratedSh).not.toContain("0.18.0");
      expect(migratedSh).not.toMatch(/--header\s/);
      expect(migratedSh).toContain("--header-file");
      expect(migratedSh).toContain("'https://custom.example.test/prefix/mcp'");
      expect(migratedSh).toContain("--allow-http --transport sse");

      const migratedCjs = await readFile(cjsPath, "utf8");
      expect(migratedCjs).toContain(`mcp-remote@${CURRENT_PIN}`);
      expect(migratedCjs).not.toContain("0.18.0");
      expect(migratedCjs).not.toContain('"--header"');
      expect(migratedCjs).toContain("--header-file");
      expect(migratedCjs).toContain('"https://windows.example.test:8443/custom/mcp"');
      expect(migratedCjs).toContain('"--allow-http","--transport","sse"');
      expect(await readFile(credPath, "utf8")).toBe(key);

      const binDir = join(root, "bin");
      await writeNpxStub(binDir);
      const argvLog = join(root, "argv.log");
      const env = launchEnv(binDir, argvLog);
      const posixRun = await runCommand(shPath, [], env);
      expect(posixRun.stderr).toBe("");
      expect(posixRun.code).toBe(0);
      const posixArgv = await readArgv(argvLog);
      expect(posixArgv).toContain("https://custom.example.test/prefix/mcp");
      expect(posixArgv).toContain("--header-file");
      expect(posixArgv).toContain(headersPath);
      expect(posixArgv).toContain("--allow-http");
      expect(posixArgv).toContain("--transport");
      expect(posixArgv).toContain("sse");
      expect(posixArgv.some((arg) => arg.includes(key))).toBe(false);
      await expectHeaderFile(headersPath, key);

      const windowsRun = await runCommand(process.execPath, [cjsPath], env);
      expect(windowsRun.stderr).toBe("");
      expect(windowsRun.code).toBe(0);
      const windowsArgv = await readArgv(argvLog);
      expect(windowsArgv).toContain("https://windows.example.test:8443/custom/mcp");
      expect(windowsArgv).toContain("--header-file");
      expect(windowsArgv).toContain(headersPath);
      expect(windowsArgv).toContain("--allow-http");
      expect(windowsArgv).toContain("--transport");
      expect(windowsArgv).toContain("sse");
      expect(windowsArgv.some((arg) => arg.includes(key))).toBe(false);
      await expectHeaderFile(headersPath, key);

      // Idempotent: a second refresh leaves both migrated launchers unchanged.
      expect(refreshMcpLauncherPin(home)).toBe(false);
      expect(await readFile(shPath, "utf8")).toBe(migratedSh);
      expect(await readFile(cjsPath, "utf8")).toBe(migratedCjs);
      expect(await readFile(credPath, "utf8")).toBe(key);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("leaves an already-migrated header-file launcher alone", async () => {
    const { root, home } = await makeTempHome();
    try {
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const credPath = join(dir, "mcp-credential.key");
      const headersPath = join(dir, "mcp-headers.txt");
      await writeFile(credPath, "sv_fake_already_migrated_key\n", { mode: 0o600 });
      const launcher = [
        "#!/usr/bin/env sh",
        "# Auto-generated by secretvault setup. Reads the client key at runtime and",
        "# writes it to a private header file so it never enters any process argv.",
        "set -eu",
        "umask 077",
        `headers="${headersPath}"`,
        `tmp="$(mktemp "$headers.XXXXXX")"`,
        `printf 'Authorization: Bearer %s\\n' "$(cat "${credPath}")" > "$tmp"`,
        `mv -f "$tmp" "$headers"`,
        `exec npx -y mcp-remote@${CURRENT_PIN} 'https://already.example.test/mcp' --header-file "$headers" --allow-http`,
        "",
      ].join("\n");
      const launcherPath = join(dir, "mcp-launcher.sh");
      await writeFile(launcherPath, launcher, { mode: 0o700 });

      expect(refreshMcpLauncherPin(home)).toBe(false);
      expect(await readFile(launcherPath, "utf8")).toBe(launcher);
      expect(await readFile(credPath, "utf8")).toBe("sv_fake_already_migrated_key\n");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("never modifies hand-written scripts even when they use inline --header", async () => {
    const { root, home } = await makeTempHome();
    try {
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const credPath = join(dir, "mcp-credential.key");
      await writeFile(credPath, "sentinel-credential-value\n", { mode: 0o600 });
      const foreignSh = [
        "#!/usr/bin/env sh",
        "# hand-written user script",
        'exec npx -y mcp-remote@0.1.0 https://handwritten.example.test/mcp --header "Authorization: Bearer $key" --allow-http',
        "",
      ].join("\n");
      const foreignCjs = '// hand-written user script\nrequire("node:child_process").spawn("npx", ["-y","mcp-remote@0.1.0"], { shell: true });\n';
      const shPath = join(dir, "mcp-launcher.sh");
      const cjsPath = join(dir, "mcp-launcher.cjs");
      await writeFile(shPath, foreignSh, { mode: 0o700 });
      await writeFile(cjsPath, foreignCjs, { mode: 0o700 });

      expect(refreshMcpLauncherPin(home)).toBe(false);
      expect(await readFile(shPath, "utf8")).toBe(foreignSh);
      expect(await readFile(cjsPath, "utf8")).toBe(foreignCjs);
      expect(await readFile(credPath, "utf8")).toBe("sentinel-credential-value\n");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
