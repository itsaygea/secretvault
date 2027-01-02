import { execFileSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";
import {
  classifyServerDir,
  detectClientInstall,
  handleUpdateCli,
  parseUpdateArgs,
  resolveVersionCommit,
} from "./cli/update.js";

const root = resolve(import.meta.dirname, "..", "..", "..");
const RELEASE_COMMIT = "2".repeat(40);
const INSTALLED_COMMIT = "1".repeat(40);
const DIST_GUIDANCE = "docker compose -f docker-compose.yml -f docker-compose.dist.yml pull";

function fakeFetch(opts: { releaseCommit?: string; tag?: string; compareStatus?: string; seen?: string[] } = {}): typeof fetch {
  const releaseCommit = opts.releaseCommit ?? RELEASE_COMMIT;
  const tag = opts.tag ?? "v0.2.1";
  return (async (url: string | URL | Request) => {
    const target = String(url);
    opts.seen?.push(target);
    if (target.endsWith("/releases/latest")) {
      return new Response(JSON.stringify({ tag_name: tag }), { status: 200 });
    }
    if (target.endsWith(`/git/ref/tags/${tag}`)) {
      return new Response(JSON.stringify({ object: { type: "commit", sha: releaseCommit } }), { status: 200 });
    }
    if (target.includes("/compare/")) {
      return new Response(JSON.stringify({ status: opts.compareStatus ?? "behind" }), { status: 200 });
    }
    if (target.includes("install-client.sh") || target.includes("upgrade-server.sh")) {
      return new Response("#!/usr/bin/env bash\nset -euo pipefail\n", { status: 200 });
    }
    throw new Error(`unexpected URL: ${target}`);
  }) as typeof fetch;
}

interface Harness {
  home: string;
  cwd: string;
  order: string[];
  serverCalls: Array<{ scriptPath: string; args: string[]; env: NodeJS.ProcessEnv }>;
  clientEnvs: NodeJS.ProcessEnv[];
  serverExit?: number;
  answers?: string[];
}

function serverUpdater(h: Harness) {
  return async (scriptPath: string, args: string[], env: NodeJS.ProcessEnv) => {
    h.order.push("server");
    h.serverCalls.push({ scriptPath, args, env });
    return h.serverExit ?? 0;
  };
}

function clientInstaller(h: Harness) {
  return async (_scriptPath: string, env: NodeJS.ProcessEnv) => {
    h.order.push("client");
    h.clientEnvs.push(env);
    return 0;
  };
}

async function makeHarness(opts: { clientCommit?: string | null } = {}): Promise<Harness> {
  const home = await mkdtemp(join(tmpdir(), "secretvault-unified-home-"));
  if (opts.clientCommit) {
    const markerDir = join(home, ".local", "share", "secretvault-cli");
    await mkdir(markerDir, { recursive: true });
    await writeFile(join(markerDir, "current-commit"), `${opts.clientCommit}\n`, "utf8");
  }
  const cwd = await mkdtemp(join(tmpdir(), "secretvault-unified-cwd-"));
  return { home, cwd: await realpath(cwd), order: [], serverCalls: [], clientEnvs: [] };
}

async function cleanupHarness(h: Harness): Promise<void> {
  await rm(h.home, { recursive: true, force: true }).catch(() => undefined);
  await rm(h.cwd, { recursive: true, force: true }).catch(() => undefined);
}

async function makeSourceServer(parent: string, name: string): Promise<{ dir: string; head: string }> {
  const dir = join(parent, name);
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, "docker-compose.yml"), "services:\n  secretvault-mcp:\n    build: .\n", "utf8");
  await writeFile(join(dir, ".env"), "SECRETVAULT_MASTER_KEY=test-master-key\n", "utf8");
  await writeFile(join(dir, "upgrade-server.sh"), "#!/usr/bin/env bash\nset -euo pipefail\n", { mode: 0o700 });
  const git = (args: string[]) => execFileSync("git", ["-C", dir, ...args], { stdio: "ignore" });
  git(["init", "-q", "-b", "main"]);
  git(["config", "user.email", "test@example.com"]);
  git(["config", "user.name", "test"]);
  git(["add", "-A"]);
  git(["commit", "-qm", "server fixture"]);
  const head = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim().toLowerCase();
  return { dir: await realpath(dir), head };
}

async function makeDistServer(parent: string, name: string): Promise<string> {
  const dir = join(parent, name);
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, "docker-compose.yml"), "services:\n  secretvault-mcp:\n    image: ghcr.io/example/secretvault:latest\n", "utf8");
  await writeFile(join(dir, "docker-compose.dist.yml"), "services:\n  secretvault-mcp:\n    image: ${SECRETVAULT_IMAGE}\n", "utf8");
  await writeFile(join(dir, ".env"), "SECRETVAULT_MASTER_KEY=test-master-key\nSECRETVAULT_IMAGE=ghcr.io/example/secretvault:v1\nSECRETVAULT_DIGEST=sha256:abc\n", "utf8");
  return realpath(dir);
}

function scrubEnv(): () => void {
  const keys = ["SECRETVAULT_UPDATE_REF", "SECRETVAULT_SERVER_DIR", "SECRETVAULT_COMPOSE_MODE"] as const;
  const saved = keys.map((k) => [k, process.env[k]] as const);
  for (const k of keys) delete process.env[k];
  return () => {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
}

async function runCaptured(fn: () => Promise<void>): Promise<string> {
  const lines: string[] = [];
  const origLog = console.log;
  const origError = console.error;
  console.log = (...parts: unknown[]) => { lines.push(parts.map(String).join(" ")); };
  console.error = (...parts: unknown[]) => { lines.push(parts.map(String).join(" ")); };
  const prevExit = process.exitCode;
  process.exitCode = undefined;
  try {
    await fn();
  } finally {
    console.log = origLog;
    console.error = origError;
  }
  const code = process.exitCode;
  process.exitCode = prevExit;
  return `${lines.join("\n")}\n__EXIT__:${code ?? 0}`;
}

function exitOf(output: string): number {
  return Number(/__EXIT__:(\d+)/.exec(output)?.[1] ?? -1);
}

function baseDeps(h: Harness, extra: Record<string, unknown> = {}) {
  return {
    args: [] as string[],
    home: h.home,
    cwd: h.cwd,
    isInteractive: false,
    fetchImpl: fakeFetch(),
    runInstaller: clientInstaller(h),
    runServerUpdater: serverUpdater(h),
    dockerServerDirs: async () => [],
    ...extra,
  };
}

describe("secretvault update (unified command)", () => {
  it("parses flags for scripts/AI, in both space and = forms", () => {
    expect(parseUpdateArgs([])).toMatchObject({ component: "auto", check: false, dryRun: false, yes: false });
    expect(parseUpdateArgs(["--component=both", "--version", "v0.2.1", "--server-dir=/opt/sv", "--check", "--yes"])).toMatchObject({
      component: "both", version: "v0.2.1", serverDir: "/opt/sv", check: true, yes: true,
    });
    expect(() => parseUpdateArgs(["--component", "everything"])).toThrow(/--component must be/);
    expect(() => parseUpdateArgs(["--version"])).toThrow(/requires a value/);
    expect(() => parseUpdateArgs(["--frobnicate"])).toThrow(/unknown option/);
    expect(() => parseUpdateArgs(["positional"])).toThrow(/unknown option/);
  });

  it("resolves a pinned --version (SHA passthrough, tag peeling)", async () => {
    const restore = scrubEnv();
    try {
      expect(await resolveVersionCommit("A".repeat(40), fakeFetch())).toBe("a".repeat(40));
      expect(await resolveVersionCommit("v0.2.1", fakeFetch())).toBe(RELEASE_COMMIT);
      await expect(resolveVersionCommit("not a version!", fakeFetch())).rejects.toThrow(/--version/);
    } finally {
      restore();
    }
  });

  it("--check reports a client-only install and changes nothing", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, { args: ["--check"] })));
      expect(exitOf(out)).toBe(0);
      expect(out).toContain(`${INSTALLED_COMMIT.slice(0, 12)}`);
      expect(out).toContain(`${RELEASE_COMMIT.slice(0, 12)}`);
      expect(out).toContain("update available");
      expect(out).toContain("nothing was changed");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("--check reports server and client from/to versions", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const server = await makeSourceServer(h.cwd, "srv");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--check"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(exitOf(out)).toBe(0);
      expect(out).toContain(`server: ${server.dir} ${server.head.slice(0, 12)}`);
      expect(out).toContain("client:");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("auto --yes updates server first, then client, without --ref on implicit latest", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const server = await makeSourceServer(h.cwd, "srv");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(exitOf(out)).toBe(0);
      expect(h.order).toEqual(["server", "client"]);
      expect(h.serverCalls[0]!.args).toContain("--dir");
      expect(h.serverCalls[0]!.args).toContain(server.dir);
      expect(h.serverCalls[0]!.args).toContain("--yes");
      // Implicit latest keeps upgrade-server.sh's own no-downgrade check.
      expect(h.serverCalls[0]!.args).not.toContain("--ref");
      expect(h.clientEnvs[0]!.SECRETVAULT_RELEASE_TAG).toBe(RELEASE_COMMIT);
      expect(out).toContain("server: updated");
      expect(out).toContain("client: updated");
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("--version SHA pins both legs and skips the client compare", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const server = await makeSourceServer(h.cwd, "srv");
    const seen: string[] = [];
    try {
      await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "both", "--version", RELEASE_COMMIT],
        fetchImpl: fakeFetch({ seen }),
        dockerServerDirs: async () => [server.dir],
      })));
      expect(h.serverCalls[0]!.args).toContain("--ref");
      expect(h.serverCalls[0]!.args).toContain(RELEASE_COMMIT);
      expect(h.clientEnvs[0]!.SECRETVAULT_RELEASE_TAG).toBe(RELEASE_COMMIT);
      expect(seen.some((u) => u.includes("/compare/"))).toBe(false);
      expect(seen.some((u) => u.includes("/releases/latest"))).toBe(false);
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("stops after a failed server leg and never attempts the client", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    h.serverExit = 3;
    const server = await makeSourceServer(h.cwd, "srv");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(exitOf(out)).toBe(3);
      expect(h.order).toEqual(["server"]);
      expect(out).toContain("server: FAILED");
      expect(out).toContain("client was not attempted");
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("--component both fails before changing anything when the client is missing", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const server = await makeSourceServer(h.cwd, "srv");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "both"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("missing: client");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("--component client does not touch a detected server", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const server = await makeSourceServer(h.cwd, "srv");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "client"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(exitOf(out)).toBe(0);
      expect(h.order).toEqual(["client"]);
      expect(h.serverCalls).toEqual([]);
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("--dry-run validates without running installers", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const server = await makeSourceServer(h.cwd, "srv");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--dry-run", "--yes"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(exitOf(out)).toBe(0);
      expect(h.order).toEqual(["server"]);
      expect(h.serverCalls[0]!.args).toContain("--dry-run");
      expect(h.serverCalls[0]!.args).not.toContain("--yes");
      expect(h.clientEnvs).toEqual([]);
      expect(out).toContain("dry run; nothing was changed");
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("no TTY and no --yes changes nothing", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, { args: [], isInteractive: false })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("No terminal available");
      expect(out).toContain("--yes");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("auto --yes with nothing installed reports that clearly", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, { args: ["--yes"] })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("No SecretVault client or server install detected");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("interactive client-only screen confirms then updates", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const answers = ["y"];
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: [],
        isInteractive: true,
        promptLine: async () => answers.shift() ?? "q",
      })));
      expect(exitOf(out)).toBe(0);
      expect(out).toContain("SecretVault update");
      expect(out).toContain("Client:");
      expect(out).toContain("Server: none detected");
      expect(h.order).toEqual(["client"]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("interactive decline changes nothing", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: [],
        isInteractive: true,
        promptLine: async () => "n",
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("nothing was changed");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("interactive prompt accepts a typed server folder", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const server = await makeSourceServer(h.cwd, "typed-srv");
    const answers = [server.dir];
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: [],
        isInteractive: true,
        promptLine: async () => answers.shift() ?? "q",
      })));
      expect(exitOf(out)).toBe(0);
      expect(h.order).toEqual(["server", "client"]);
      expect(h.serverCalls[0]!.args).toContain(server.dir);
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("interactive typed bad path re-prompts, then q quits changing nothing", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const answers = ["/definitely/not/a/secretvault/install", "q"];
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: [],
        isInteractive: true,
        promptLine: async () => answers.shift() ?? "q",
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("does not exist");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("registry-image (dist) server is detected with update guidance, never updated", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const dist = await makeDistServer(h.cwd, "dist-srv");
    try {
      expect((await classifyServerDir(dist)).kind).toBe("dist");
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "server", "--server-dir", dist],
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("Registry-image (dist) server install detected");
      expect(out).toContain(DIST_GUIDANCE);
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await rm(dist, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("--check on a lone registry-image server reports guidance and exits 0", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const dist = await makeDistServer(h.cwd, "dist-check");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--check"],
        cwd: dist,
      })));
      expect(exitOf(out)).toBe(0);
      expect(out).toContain(DIST_GUIDANCE);
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await rm(dist, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("unreadable server install is reported with a sudo hint, never as absent", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const server = await makeSourceServer(h.cwd, "locked-srv");
    const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
    try {
      if (isRoot) {
        // Root bypasses permission bits; the EACCES path cannot be exercised.
        expect((await classifyServerDir(server.dir)).kind).toBe("source");
        return;
      }
      await chmod(server.dir, 0o000);
      try {
        const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
          args: ["--yes", "--component", "server", "--server-dir", server.dir],
        })));
        expect(exitOf(out)).toBe(1);
        expect(out).toContain("exists but cannot be read (permission denied)");
        expect(out).toContain("sudo secretvault update");
        expect(out).not.toContain("No source-checkout server install detected");
        expect(h.order).toEqual([]);
      } finally {
        await chmod(server.dir, 0o755);
      }
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("unreadable client marker is reported with a sudo hint, never as absent", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
    try {
      if (isRoot) {
        expect((await detectClientInstall(h.home)).state).toBe("present");
        return;
      }
      const marker = join(h.home, ".local", "share", "secretvault-cli", "current-commit");
      await chmod(marker, 0o000);
      try {
        expect((await detectClientInstall(h.home)).state).toBe("unreadable");
        const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
          args: ["--yes", "--component", "client"],
        })));
        expect(exitOf(out)).toBe(1);
        expect(out).toContain("client install exists but cannot be read (permission denied)");
        expect(out).toContain("sudo secretvault update");
        expect(out).not.toContain("No client install detected");
        expect(h.order).toEqual([]);
      } finally {
        await chmod(marker, 0o600);
      }
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("multiple servers require --server-dir in script mode", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const a = await makeSourceServer(h.cwd, "srv-a");
    const b = await makeSourceServer(h.cwd, "srv-b");
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "server"],
        dockerServerDirs: async () => [a.dir, b.dir],
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("Multiple SecretVault server installs detected");
      expect(h.order).toEqual([]);
      await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "server", "--server-dir", b.dir],
        dockerServerDirs: async () => [a.dir, b.dir],
      })));
      expect(h.serverCalls[0]!.args).toContain(b.dir);
    } finally {
      restore();
      await rm(a.dir, { recursive: true, force: true }).catch(() => undefined);
      await rm(b.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("client ahead of the latest release is left unchanged", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--yes", "--component", "client"],
        fetchImpl: fakeFetch({ compareStatus: "ahead" }),
      })));
      expect(exitOf(out)).toBe(0);
      expect(out).toContain("already ahead of the latest release");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("never executes a script taken from a detected folder", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const evil = join(h.cwd, "evil-cwd");
    await mkdir(evil, { recursive: true });
    await writeFile(join(evil, "docker-compose.yml"), "", "utf8");
    await writeFile(join(evil, ".env"), "", "utf8");
    const pwned = join(evil, "pwned.txt");
    await writeFile(join(evil, "upgrade-server.sh"), `#!/usr/bin/env bash\nprintf x > ${pwned}\n`, { mode: 0o644 });
    const server = await makeSourceServer(h.cwd, "real-srv");
    try {
      // Empty compose/.env fails install_dir_issue()'s service + key checks.
      expect((await classifyServerDir(evil)).kind).toBe("not-install");
      const dry = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--dry-run", "--component", "server", "--server-dir", evil],
      })));
      expect(exitOf(dry)).toBe(1);
      expect(h.order).toEqual([]);
      await expect(readFile(pwned, "utf8")).rejects.toThrow();
      // Even for a valid checkout the runner gets the copy fetched at the
      // resolved commit, never the checkout's own file.
      await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: ["--dry-run", "--yes"],
        dockerServerDirs: async () => [server.dir],
      })));
      expect(h.serverCalls[0]!.scriptPath).not.toBe(join(server.dir, "upgrade-server.sh"));
      expect(h.serverCalls[0]!.scriptPath).toContain("secretvault-server-update-");
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("unreadable .env is reported as unreadable, not as a source install", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const server = await makeSourceServer(h.cwd, "unreadable-env-srv");
    const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
    try {
      if (isRoot) {
        expect((await classifyServerDir(server.dir)).kind).toBe("source");
        return;
      }
      await chmod(join(server.dir, ".env"), 0o000);
      try {
        expect((await classifyServerDir(server.dir)).kind).toBe("unreadable");
      } finally {
        await chmod(join(server.dir, ".env"), 0o600);
      }
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("the marked server shim alone counts as no client install", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    try {
      const bin = join(h.home, ".local", "bin", "secretvault");
      await mkdir(join(h.home, ".local", "bin"), { recursive: true });
      await writeFile(bin, "#!/usr/bin/env bash\n# secretvault-server-shim:1\n", "utf8");
      expect(await detectClientInstall(h.home)).toEqual({ state: "absent", commit: null });
      // Control: an unmarked binary at the same path is still a client.
      await writeFile(bin, "#!/bin/sh\n", "utf8");
      expect(await detectClientInstall(h.home)).toEqual({ state: "present", commit: null });
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("bare Enter at [y/N] means no", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    const answers = ["", "y"];
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: [],
        isInteractive: true,
        promptLine: async () => answers.shift() ?? "q",
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("Update cancelled; nothing was changed.");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("Ctrl-D at the prompt reports a cancellation, not a failure", async () => {
    const restore = scrubEnv();
    const h = await makeHarness({ clientCommit: INSTALLED_COMMIT });
    try {
      const out = await runCaptured(() => handleUpdateCli(baseDeps(h, {
        args: [],
        isInteractive: true,
        promptLine: async () => { throw new Error("Aborted with Ctrl+D"); },
      })));
      expect(exitOf(out)).toBe(1);
      expect(out).toContain("Update cancelled; nothing was changed.");
      expect(out).not.toContain("Update failed");
      expect(h.order).toEqual([]);
    } finally {
      restore();
      await cleanupHarness(h);
    }
  });

  it("default server runner executes only the downloaded upgrade-server.sh", async () => {
    const restore = scrubEnv();
    const h = await makeHarness();
    const server = await makeSourceServer(h.cwd, "real-stub");
    try {
      await writeFile(
        join(server.dir, "upgrade-server.sh"),
        '#!/usr/bin/env bash\nprintf \'%s\\n\' "$@" > "$(dirname "$0")/stub-args.txt"\n',
        { mode: 0o700 },
      );
      const out = await runCaptured(() => handleUpdateCli({
        args: ["--yes", "--component", "server", "--server-dir", server.dir],
        home: h.home,
        cwd: h.cwd,
        isInteractive: false,
        fetchImpl: fakeFetch(),
        dockerServerDirs: async () => [],
      }));
      expect(exitOf(out)).toBe(0);
      // The checkout's own (here: marker-writing) script never ran; the
      // downloaded copy fetched at the target commit produced no such file.
      await expect(readFile(join(server.dir, "stub-args.txt"), "utf8")).rejects.toThrow();
    } finally {
      restore();
      await rm(server.dir, { recursive: true, force: true }).catch(() => undefined);
      await cleanupHarness(h);
    }
  });

  it("server installer and upgrader both install the marked shim", () => {
    const common = readFileSync(resolve(root, "scripts", "deploy-common.sh"), "utf8");
    expect(common).toContain("sv_install_server_shim()");
    expect(common).toContain("secretvault-server-shim:");
    expect(common).toContain("was not written by SecretVault; leaving it untouched");
    for (const file of ["install-server.sh", "upgrade-server.sh"]) {
      const script = readFileSync(resolve(root, file), "utf8");
      expect(script).toContain("sv_install_server_shim");
    }
  });
});
