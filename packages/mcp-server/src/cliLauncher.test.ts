import { spawn } from "node:child_process";
import { access, chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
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
  await writeFile(
    stubPath,
    '#!/bin/sh\nprintf \'%s\\n\' "$@" > "$NPX_ARGV_LOG"\nif [ -n "${NPX_STUB_SLEEP:-}" ]; then sleep "$NPX_STUB_SLEEP"; fi\n',
    { mode: 0o700 },
  );
  await chmod(stubPath, 0o700);
}

async function writeNpxCliStub(binDir: string): Promise<void> {
  const stubDir = join(binDir, "node_modules", "npm", "bin");
  await mkdir(stubDir, { recursive: true });
  await writeFile(
    join(stubDir, "npx-cli.js"),
    'const fs = require("node:fs");\nfs.writeFileSync(process.env.NPX_ARGV_LOG, process.argv.slice(2).map((arg) => arg + "\\n").join(""));\n',
    "utf8",
  );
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
  extraEnv: Record<string, string> = {},
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(file, args, { env: { ...env, ...extraEnv }, stdio: ["ignore", "pipe", "pipe"] });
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

async function exists(filePath: string): Promise<boolean> {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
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

  it("fails closed without running npx when the credential file is missing or empty", async () => {
    const { root, home } = await makeTempHome();
    try {
      const binDir = join(root, "bin");
      await writeNpxStub(binDir);
      const argvLog = join(root, "argv.log");
      const env = launchEnv(binDir, argvLog);
      const dir = join(home, ".secretvault");
      const credPath = join(dir, "mcp-credential.key");
      const headersPath = join(dir, "mcp-headers.txt");
      const launcher = writeSecureMcpLauncher("https://vault.example.com", "sv_fake_key", home);

      await rm(credPath);
      const missing = await runCommand(launcher.command, launcher.args, env);
      expect(missing.code).not.toBe(0);
      expect(missing.stderr.length).toBeGreaterThan(0);
      expect(await exists(argvLog)).toBe(false);
      expect(await exists(headersPath)).toBe(false);

      await writeFile(credPath, "", { mode: 0o600 });
      const empty = await runCommand(launcher.command, launcher.args, env);
      expect(empty.code).not.toBe(0);
      expect(empty.stderr).toContain("empty");
      expect(await exists(argvLog)).toBe(false);
      expect(await exists(headersPath)).toBe(false);

      await writeFile(credPath, " \n\t\n", { mode: 0o600 });
      const blank = await runCommand(launcher.command, launcher.args, env);
      expect(blank.code).not.toBe(0);
      expect(blank.stderr).toContain("empty");
      expect(await exists(argvLog)).toBe(false);
      expect(await exists(headersPath)).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("handles concurrent launcher starts without temp collisions or bad header state", async () => {
    const { root, home } = await makeTempHome("home with space");
    try {
      const binDir = join(root, "bin");
      await writeNpxStub(binDir);
      const key = "sv_fake_concurrent_key_1234567890abcdef";
      const launcher = writeSecureMcpLauncher("https://vault.example.com", key, home);
      const runs = await Promise.all(
        Array.from({ length: 8 }, (_, index) =>
          runCommand(
            launcher.command,
            launcher.args,
            launchEnv(binDir, join(root, `argv-${index}.log`)),
            { NPX_STUB_SLEEP: "0.05" },
          ),
        ),
      );
      for (const run of runs) {
        expect(run.stderr).toBe("");
        expect(run.code).toBe(0);
      }
      const headersPath = join(home, ".secretvault", "mcp-headers.txt");
      await expectHeaderFile(headersPath, key);
      const entries = await readdir(join(home, ".secretvault"));
      expect(entries.filter((name) => name.startsWith("mcp-headers.txt."))).toEqual([]);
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

      const posixUrl = "https://custom.example.test/path with space's/mcp";
      const quotedPosixUrl = shellQuote(posixUrl);
      const windowsUrl = "https://windows.example.test:8443/custom/mcp?x=1&y=2";
      const oldPosix = [
        "#!/usr/bin/env sh",
        "# Auto-generated by secretvault setup. Reads the client key at runtime;",
        "# the key is never placed in this script's argument list.",
        "set -eu",
        `key="$(cat ${shellQuote(credPath)})"`,
        `exec npx -y mcp-remote@0.18.0 ${quotedPosixUrl} --header "Authorization: Bearer $key" --allow-http --transport sse`,
        "",
      ].join("\n");
      const oldWindows = [
        "#!/usr/bin/env node",
        "// Auto-generated by secretvault setup. Reads the client key at runtime.",
        'const { readFileSync } = require("node:fs");',
        'const { spawn } = require("node:child_process");',
        `const key = readFileSync(${JSON.stringify(credPath)}, "utf8").trim();`,
        `const child = spawn("npx", ["-y",${JSON.stringify("mcp-remote@0.18.0")},${JSON.stringify(windowsUrl)},"--header",\`Authorization: Bearer \${key}\`,"--allow-http","--transport","sse"], { stdio: "inherit", shell: true });`,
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
      expect(migratedSh).toContain(quotedPosixUrl);
      expect(migratedSh).toContain("--allow-http --transport sse");
      expect(migratedSh).toContain('key="$(cat');
      expect(migratedSh).toMatch(/trap 'rm -f "\$tmp"' EXIT/);

      const migratedCjs = await readFile(cjsPath, "utf8");
      expect(migratedCjs).toContain(`mcp-remote@${CURRENT_PIN}`);
      expect(migratedCjs).not.toContain("0.18.0");
      expect(migratedCjs).not.toContain('"--header"');
      expect(migratedCjs).not.toMatch(/shell:\s*true/);
      expect(migratedCjs).toContain("--header-file");
      expect(migratedCjs).toContain(JSON.stringify(windowsUrl));
      expect(migratedCjs).toContain('"--allow-http", "--transport", "sse"');
      expect(await readFile(credPath, "utf8")).toBe(key);

      const binDir = join(root, "bin");
      await writeNpxStub(binDir);
      await writeNpxCliStub(binDir);
      const argvLog = join(root, "argv.log");
      const env = launchEnv(binDir, argvLog);
      const posixRun = await runCommand(shPath, [], env);
      expect(posixRun.stderr).toBe("");
      expect(posixRun.code).toBe(0);
      const posixArgv = await readArgv(argvLog);
      expect(posixArgv).toContain(posixUrl);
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
      expect(windowsArgv).toContain(windowsUrl);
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

  it("upgrades marked fail-open header-file launchers to the canonical fail-closed form", async () => {
    const { root, home } = await makeTempHome();
    try {
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const credPath = join(dir, "mcp-credential.key");
      const headersPath = join(dir, "mcp-headers.txt");
      const key = "sv_fake_headerfile_key_1234567890abcdef";
      await writeFile(credPath, key, { mode: 0o600 });

      const posixUrlToken = "'https://headerfile.example.test/mcp'";
      const oldPosix = [
        "#!/usr/bin/env sh",
        "# Auto-generated by secretvault setup. Reads the client key at runtime and",
        "# writes it to a private header file so it never enters any process argv.",
        "set -eu",
        "umask 077",
        `headers="${headersPath}"`,
        `tmp="$(mktemp "$headers.XXXXXX")"`,
        `printf 'Authorization: Bearer %s\\n' "$(cat "${credPath}")" > "$tmp"`,
        `mv -f "$tmp" "$headers"`,
        `exec npx -y mcp-remote@${CURRENT_PIN} ${posixUrlToken} --header-file "$headers" --allow-http`,
        "",
      ].join("\n");
      const windowsUrl = "https://headerfile-win.example.test/mcp";
      const oldWindows = [
        "#!/usr/bin/env node",
        "// Auto-generated by secretvault setup. Reads the client key at runtime and",
        "// writes it to a private header file so it never enters any process argv.",
        'const { readFileSync } = require("node:fs");',
        'const { spawn } = require("node:child_process");',
        `const key = readFileSync(${JSON.stringify(credPath)}, "utf8").trim();`,
        `const headers = ${JSON.stringify(headersPath)};`,
        "const tmp = headers + '.' + process.pid;",
        'require("node:fs").writeFileSync(tmp, "Authorization: Bearer " + key + "\\n", { mode: 0o600 });',
        'require("node:fs").renameSync(tmp, headers);',
        `const args = ["-y", ${JSON.stringify(`mcp-remote@${CURRENT_PIN}`)}, ${JSON.stringify(windowsUrl)}, "--header-file", headers, "--allow-http"];`,
        'const command = "npx " + args.join(" ");',
        'const child = spawn(command, { stdio: "inherit", shell: true });',
        'child.on("exit", (c) => process.exit(c ?? 0));',
        "",
      ].join("\n");
      const shPath = join(dir, "mcp-launcher.sh");
      const cjsPath = join(dir, "mcp-launcher.cjs");
      await writeFile(shPath, oldPosix, { mode: 0o700 });
      await writeFile(cjsPath, oldWindows, { mode: 0o700 });

      expect(refreshMcpLauncherPin(home)).toBe(true);

      const migratedSh = await readFile(shPath, "utf8");
      expect(migratedSh).toContain('key="$(cat');
      expect(migratedSh).not.toMatch(/printf[^\n]*\$\(cat/);
      expect(migratedSh).toContain(`"$key"`);
      expect(migratedSh).toMatch(/trap 'rm -f "\$tmp"' EXIT/);
      expect(migratedSh).toContain(posixUrlToken);
      expect(migratedSh).toContain("--allow-http");

      const migratedCjs = await readFile(cjsPath, "utf8");
      expect(migratedCjs).not.toMatch(/shell:\s*true/);
      expect(migratedCjs).toContain("process.execPath");
      expect(migratedCjs).toContain("npx-cli.js");
      expect(migratedCjs).toContain(JSON.stringify(windowsUrl));
      expect(migratedCjs).toContain('"--allow-http"');
      expect(migratedCjs).toContain("if (!key)");

      expect(refreshMcpLauncherPin(home)).toBe(false);
      expect(await readFile(shPath, "utf8")).toBe(migratedSh);
      expect(await readFile(cjsPath, "utf8")).toBe(migratedCjs);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("Windows launcher handles metacharacter paths/URLs without a shell and fails closed on missing or empty key", async () => {
    const { root, home } = await makeTempHome("home with space & %PATH% 'quote'");
    try {
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const credPath = join(dir, "mcp-credential.key");
      const headersPath = join(dir, "mcp-headers.txt");
      const key = "sv_fake_windows_key_1234567890abcdef";
      const windowsUrl = "https://windows.example.test/a b&c%PATH%'d/mcp";
      await writeFile(credPath, key, { mode: 0o600 });
      const oldWindows = [
        "#!/usr/bin/env node",
        "// Auto-generated by secretvault setup. Reads the client key at runtime.",
        'const { readFileSync } = require("node:fs");',
        'const { spawn } = require("node:child_process");',
        `const key = readFileSync(${JSON.stringify(credPath)}, "utf8").trim();`,
        `const child = spawn("npx", ["-y","mcp-remote@0.18.0",${JSON.stringify(windowsUrl)},"--header",\`Authorization: Bearer \${key}\`,"--allow-http"], { stdio: "inherit", shell: true });`,
        'child.on("exit", (c) => process.exit(c ?? 0));',
        "",
      ].join("\n");
      const cjsPath = join(dir, "mcp-launcher.cjs");
      await writeFile(cjsPath, oldWindows, { mode: 0o700 });
      expect(refreshMcpLauncherPin(home)).toBe(true);

      const binDir = join(root, "bin");
      await writeNpxCliStub(binDir);
      const argvLog = join(root, "argv.log");
      const env = launchEnv(binDir, argvLog);
      const run = await runCommand(process.execPath, [cjsPath], env);
      expect(run.stderr).toBe("");
      expect(run.code).toBe(0);
      const argv = await readArgv(argvLog);
      expect(argv).toContain(windowsUrl);
      expect(argv).toContain(headersPath);
      expect(argv).toContain("--header-file");
      expect(argv.some((arg) => arg.includes(key))).toBe(false);
      await expectHeaderFile(headersPath, key);

      await rm(credPath);
      await rm(argvLog, { force: true });
      const missing = await runCommand(process.execPath, [cjsPath], env);
      expect(missing.code).not.toBe(0);
      expect(missing.stderr).toContain("missing or empty");
      expect(await exists(argvLog)).toBe(false);

      await writeFile(credPath, "\n", { mode: 0o600 });
      const empty = await runCommand(process.execPath, [cjsPath], env);
      expect(empty.code).not.toBe(0);
      expect(empty.stderr).toContain("missing or empty");
      expect(await exists(argvLog)).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("leaves a canonical launcher alone and warns on unparseable marked inline-header scripts", async () => {
    const { root, home } = await makeTempHome();
    try {
      const dir = join(home, ".secretvault");
      await mkdir(dir, { recursive: true });
      const key = "sv_fake_canonical_key\n";
      await writeFile(join(dir, "mcp-credential.key"), key, { mode: 0o600 });
      writeSecureMcpLauncher("https://vault.example.com", key, home);
      const shPath = join(dir, "mcp-launcher.sh");
      const canonical = await readFile(shPath, "utf8");
      expect(refreshMcpLauncherPin(home)).toBe(false);
      expect(await readFile(shPath, "utf8")).toBe(canonical);

      const unparseable = [
        "#!/usr/bin/env sh",
        "# Auto-generated by secretvault setup",
        'echo --header "Authorization: Bearer $key"',
        "",
      ].join("\n");
      await writeFile(shPath, unparseable, { mode: 0o700 });
      const messages: string[] = [];
      const originalError = console.error;
      console.error = ((...args: unknown[]) => { messages.push(args.map(String).join(" ")); }) as typeof console.error;
      let changed: boolean;
      try {
        changed = refreshMcpLauncherPin(home);
      } finally {
        console.error = originalError;
      }
      expect(changed).toBe(false);
      expect(await readFile(shPath, "utf8")).toBe(unparseable);
      expect(messages.join("\n")).toContain("rerun `secretvault setup`");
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
