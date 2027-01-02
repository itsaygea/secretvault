import { access, lstat, mkdtemp, mkdir, open, readFile, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { spawn } from "node:child_process";
import * as readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { refreshMcpLauncherPin } from "./setup.js";

const UPDATE_REPOSITORY = "itsaygea/secretvault";
const UPDATE_API_BASE_URL = `https://api.github.com/repos/${UPDATE_REPOSITORY}`;
const UPDATE_API_URL = `${UPDATE_API_BASE_URL}/releases/latest`;
const UPDATE_SCRIPT_BASE_URL = `https://raw.githubusercontent.com/${UPDATE_REPOSITORY}`;
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/i;
const TAG_NAME_RE = /^[A-Za-z0-9._-]+$/;
const INSTALL_MARKER_PATH = [".local", "share", "secretvault-cli", "current-commit"] as const;
const PERSISTENT_RUNTIME_RE = /(?:^|\/)secretvault-cli\/([0-9a-f]{40})\/packages\/mcp-server\/dist\/index\.js$/i;

export const UPDATE_USAGE = `SecretVault update — updates whatever is installed (server first, then client)

Usage:
  secretvault update [options]

Options:
  --component auto|server|client|both   What to update (default: auto = whatever is installed)
  --version <commit-sha|tag>            Target release instead of the latest GitHub Release
  --server-dir <path>                   Server source-checkout folder
  --check                               Report detected installs and target versions; change nothing
  --dry-run                             Validate the update plan only; change nothing
  --yes                                 Skip confirmation (required without a terminal)
  --help                                Show this help

The latest-release and no-downgrade rules still apply unless a target is
pinned with --version or SECRETVAULT_UPDATE_REF. Registry-image (dist)
servers are not updated by this command; see docs/upgrade.md.`;

interface ReleaseResponse {
  tag_name?: unknown;
}

interface GitObjectRef {
  type?: unknown;
  sha?: unknown;
}

interface GitRefResponse {
  object?: GitObjectRef;
}

interface CompareResponse {
  status?: unknown;
}

export function isImmutableCommitRef(value: string): boolean {
  return COMMIT_SHA_RE.test(value);
}

export function shouldSkipUpdate(latestCommit: string, installedCommit: string | null): boolean {
  return installedCommit !== null && latestCommit.toLowerCase() === installedCommit.toLowerCase();
}

export function extractInstalledCommit(runtimePath: string): string | null {
  const match = runtimePath.match(PERSISTENT_RUNTIME_RE);
  return match?.[1]?.toLowerCase() ?? null;
}

function installedCommitPath(home = process.env.HOME || homedir()): string {
  return join(home, ...INSTALL_MARKER_PATH);
}

async function readInstalledCommit(home?: string): Promise<string | null> {
  try {
    const marker = (await readFile(installedCommitPath(home), "utf8")).trim();
    if (isImmutableCommitRef(marker)) return marker.toLowerCase();
  } catch {
    // Older installers did not write a marker; fall back to their persistent
    // runtime path below.
  }

  try {
    if (!process.argv[1]) return null;
    return extractInstalledCommit(await realpath(process.argv[1]));
  } catch {
    return null;
  }
}

async function writeInstalledCommit(commit: string, home?: string): Promise<void> {
  if (!isImmutableCommitRef(commit)) throw new Error("refusing to record an invalid installed commit");
  const markerPath = installedCommitPath(home);
  await mkdir(dirname(markerPath), { recursive: true, mode: 0o700 });
  const temporaryMarkerPath = `${markerPath}.tmp-${process.pid}`;
  await writeFile(temporaryMarkerPath, `${commit.toLowerCase()}\n`, { encoding: "utf8", mode: 0o600 });
  await rename(temporaryMarkerPath, markerPath);
}

function isPermissionError(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === "EACCES" || code === "EPERM";
}

type PathProbe = "yes" | "no" | "unreadable";

async function probePath(path: string): Promise<PathProbe> {
  try {
    await lstat(path);
  } catch (error) {
    return isPermissionError(error) ? "unreadable" : "no";
  }
  // lstat succeeds on POSIX for a mode-0000 file in an executable directory;
  // upgrade-server.sh additionally requires R_OK, so probe readability too.
  try {
    await access(path, fsConstants.R_OK);
    return "yes";
  } catch (error) {
    return isPermissionError(error) ? "unreadable" : "no";
  }
}

const SERVER_SHIM_MARKER = "# secretvault-server-shim:";

async function isServerShim(path: string): Promise<boolean> {
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(path, "r");
    const buf = Buffer.alloc(2048);
    const { bytesRead } = await handle.read(buf, 0, buf.length, 0);
    return buf.toString("utf8", 0, bytesRead).split(/\r?\n/).some((line) => line.startsWith(SERVER_SHIM_MARKER));
  } catch {
    return false;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

function shortCommit(commit: string | null): string {
  return commit ? `${commit.slice(0, 12)}…` : "unknown";
}

async function fetchText(url: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  const response = await fetchImpl(url, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "secretvault-cli-updater",
    },
    signal: AbortSignal.timeout(30_000),
  });
  if (response.status === 403 || response.status === 429) {
    throw new Error(`GitHub API rate limit exceeded (HTTP ${response.status}); set SECRETVAULT_UPDATE_REF=<40-char-sha> or retry later`);
  }
  if (!response.ok) throw new Error(`remote update source returned HTTP ${response.status}`);
  return response.text();
}

async function fetchLatestTag(fetchImpl: typeof fetch): Promise<string> {
  const release = JSON.parse(await fetchText(UPDATE_API_URL, fetchImpl)) as ReleaseResponse;
  if (typeof release.tag_name !== "string" || !TAG_NAME_RE.test(release.tag_name)) {
    throw new Error("latest GitHub Release response did not contain a valid tag_name");
  }
  return release.tag_name;
}

async function peelTagToCommit(tag: string, fetchImpl: typeof fetch): Promise<string> {
  const refPayload = JSON.parse(
    await fetchText(`${UPDATE_API_BASE_URL}/git/ref/tags/${encodeURIComponent(tag)}`, fetchImpl),
  ) as GitRefResponse;
  let obj = refPayload.object;
  for (let hops = 0; hops < 5 && obj?.type === "tag"; hops += 1) {
    if (typeof obj.sha !== "string" || !isImmutableCommitRef(obj.sha)) {
      throw new Error(`annotated release tag '${tag}' did not contain a valid object SHA`);
    }
    const tagPayload = JSON.parse(
      await fetchText(`${UPDATE_API_BASE_URL}/git/tags/${obj.sha}`, fetchImpl),
    ) as GitRefResponse;
    obj = tagPayload.object;
  }

  if (obj?.type !== "commit" || typeof obj.sha !== "string" || !isImmutableCommitRef(obj.sha)) {
    throw new Error(`could not resolve release tag '${tag}' to a 40-character commit SHA`);
  }
  return obj.sha.toLowerCase();
}

export async function resolveUpdateCommit(fetchImpl: typeof fetch = fetch): Promise<string> {
  const configuredRef = process.env.SECRETVAULT_UPDATE_REF?.trim();
  if (configuredRef) {
    if (!isImmutableCommitRef(configuredRef)) {
      throw new Error("SECRETVAULT_UPDATE_REF must be a 40-character commit SHA");
    }
    return configuredRef.toLowerCase();
  }
  return peelTagToCommit(await fetchLatestTag(fetchImpl), fetchImpl);
}

export async function resolveVersionCommit(version: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  const value = version.trim();
  if (isImmutableCommitRef(value)) return value.toLowerCase();
  if (!TAG_NAME_RE.test(value)) {
    throw new Error(`--version '${version}' must be a 40-character commit SHA or a release tag like v0.2.1`);
  }
  return peelTagToCommit(value, fetchImpl);
}

async function compareWithRelease(
  releaseCommit: string,
  installedCommit: string,
  fetchImpl: typeof fetch,
): Promise<string> {
  const payload = JSON.parse(
    await fetchText(`${UPDATE_API_BASE_URL}/compare/${releaseCommit}...${installedCommit}`, fetchImpl),
  ) as CompareResponse;
  if (typeof payload.status !== "string" || !payload.status) {
    throw new Error(
      "could not verify how the installed commit compares to the latest release; set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit",
    );
  }
  return payload.status;
}

export function buildUpdateEnvironment(
  commit: string,
  baseEnvironment: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  if (!isImmutableCommitRef(commit)) throw new Error("refusing to run an update without an immutable commit SHA");
  // The installer is third-party code from outside the running process. Give
  // it only the process context needed to build/install, never the server,
  // client, cloud, or package-registry credentials inherited by the CLI.
  const allowedKeys = new Set([
    "HOME", "PATH", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP",
    "LANG", "LC_ALL", "CI", "TERM", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "npm_config_cache", "NPM_CONFIG_CACHE", "NPM_CONFIG_PREFIX",
  ]);
  const safeEnvironment: NodeJS.ProcessEnv = {};
  for (const key of allowedKeys) {
    if (baseEnvironment[key] !== undefined) safeEnvironment[key] = baseEnvironment[key];
  }
  return {
    ...safeEnvironment,
    SECRETVAULT_RELEASE_TAG: commit,
    SECRETVAULT_NON_INTERACTIVE: "1",
  };
}

function buildServerUpdateEnvironment(baseEnvironment: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  // Same credential-stripping rule as the client installer; the server
  // updater reads its own .env file and only needs these deployment knobs.
  const allowedKeys = new Set([
    "HOME", "PATH", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP",
    "LANG", "LC_ALL", "CI", "TERM", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "SECRETVAULT_UPDATE_API_URL", "SECRETVAULT_RAW_BASE_URL",
    "SECRETVAULT_COMPOSE_MODE", "SECRETVAULT_BACKUP_DIR",
  ]);
  const safeEnvironment: NodeJS.ProcessEnv = {};
  for (const key of allowedKeys) {
    if (baseEnvironment[key] !== undefined) safeEnvironment[key] = baseEnvironment[key];
  }
  return safeEnvironment;
}

async function downloadScript(url: string, fileName: string, directory: string, fetchImpl: typeof fetch): Promise<string> {
  const script = await fetchText(url, fetchImpl);
  if (!script.startsWith("#!/usr/bin/env bash") || !script.includes("set -euo pipefail")) {
    throw new Error("downloaded installer failed its safety checks");
  }
  const scriptPath = join(directory, fileName);
  await writeFile(scriptPath, script, { encoding: "utf8", mode: 0o700 });
  return scriptPath;
}

async function downloadInstaller(commit: string, directory: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  return downloadScript(`${UPDATE_SCRIPT_BASE_URL}/${commit}/install-client.sh`, "install-client.sh", directory, fetchImpl);
}

async function downloadUpgradeScript(commit: string, directory: string, fetchImpl: typeof fetch): Promise<string> {
  return downloadScript(`${UPDATE_SCRIPT_BASE_URL}/${commit}/upgrade-server.sh`, "upgrade-server.sh", directory, fetchImpl);
}

function runScriptFile(scriptPath: string, extraArgs: string[], environment: NodeJS.ProcessEnv): Promise<number> {
  return new Promise((resolvePromise) => {
    // Execute a local file fetched at the immutable commit. This avoids the
    // old curl | bash pipeline and preserves the child exit status.
    const child = spawn("bash", [scriptPath, ...extraArgs], {
      stdio: "inherit",
      env: environment,
    });
    child.on("close", (code) => resolvePromise(code ?? 1));
    child.on("error", () => resolvePromise(1));
  });
}

function runInstaller(scriptPath: string, environment: NodeJS.ProcessEnv): Promise<number> {
  return runScriptFile(scriptPath, [], environment);
}

function spawnText(command: string, argv: string[], timeoutMs = 3000): Promise<{ code: number | null; stdout: string }> {
  return new Promise((resolvePromise) => {
    const child = spawn(command, argv, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch { /* already gone */ }
    }, timeoutMs);
    child.stdout.on("data", (chunk) => { stdout += String(chunk); });
    child.on("error", () => { clearTimeout(timer); resolvePromise({ code: null, stdout }); });
    child.on("close", (code) => { clearTimeout(timer); resolvePromise({ code, stdout }); });
  });
}

async function gitHeadCommit(dir: string): Promise<string | null> {
  const { code, stdout } = await spawnText("git", ["-C", dir, "rev-parse", "HEAD"]);
  const value = stdout.trim().toLowerCase();
  return code === 0 && isImmutableCommitRef(value) ? value : null;
}

async function dockerServerDirsDefault(): Promise<string[]> {
  const dirs: string[] = [];
  for (const container of ["secretvault-mcp", "secretvault-postgres"]) {
    const { code, stdout } = await spawnText("docker", [
      "inspect",
      "--format",
      '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}',
      container,
    ]);
    const value = stdout.trim();
    if (code === 0 && value && value !== "<no value>") dirs.push(value);
  }
  return dirs;
}

// ---------------------------------------------------------------------------
// Detection. Client state comes from the installer's marker/runtime layout.
// Server validity stays with upgrade-server.sh: detection here only probes
// locations it considers and mirrors install_dir_issue()'s checks (the
// compose service + a non-empty master key) without trusting any file in
// them — the server upgrader is always fetched at the target commit.
// ---------------------------------------------------------------------------

export interface ClientInstallInfo {
  state: "absent" | "present" | "unreadable";
  commit: string | null;
}

export async function detectClientInstall(home?: string): Promise<ClientInstallInfo> {
  const effectiveHome = home ?? (process.env.HOME || homedir());
  const markerPath = installedCommitPath(effectiveHome);
  const markerProbe = await probePath(markerPath);
  if (markerProbe === "unreadable") return { state: "unreadable", commit: null };
  if (markerProbe === "yes") {
    try {
      const marker = (await readFile(markerPath, "utf8")).trim();
      if (isImmutableCommitRef(marker)) return { state: "present", commit: marker.toLowerCase() };
    } catch (error) {
      if (isPermissionError(error)) return { state: "unreadable", commit: null };
      // Invalid marker content falls through: the install exists, its commit
      // may still be recoverable from the runtime path.
    }
  }

  const runtimeCommit = await readInstalledCommit(effectiveHome);
  if (runtimeCommit) return { state: "present", commit: runtimeCommit };

  const binPath = join(effectiveHome, ".local", "bin", "secretvault");
  const binProbe = await probePath(binPath);
  if (binProbe === "unreadable") return { state: "unreadable", commit: null };
  // The server-only installer's marked shim is no client: it neither counts
  // as an install nor blocks a later client install.
  const binIsClient = binProbe === "yes" && !(await isServerShim(binPath));
  const runtimeDirProbe = await probePath(join(effectiveHome, ".local", "share", "secretvault-cli"));
  if (runtimeDirProbe === "unreadable") return { state: "unreadable", commit: null };
  if (markerProbe === "yes" || binIsClient || runtimeDirProbe === "yes") {
    return { state: "present", commit: null };
  }
  return { state: "absent", commit: null };
}

export type ServerSourceInfo = { kind: "source"; dir: string; currentCommit: string | null };
export type ServerDirInfo =
  | ServerSourceInfo
  | { kind: "dist"; dir: string }
  | { kind: "unreadable"; dir: string }
  | { kind: "not-install"; dir: string }
  | { kind: "absent"; dir: string };

export async function classifyServerDir(rawDir: string): Promise<ServerDirInfo> {
  const dir = isAbsolute(rawDir) ? rawDir : resolve(rawDir);
  const probe = await probePath(dir);
  if (probe === "no") return { kind: "absent", dir };
  if (probe === "unreadable") return { kind: "unreadable", dir };
  try {
    await access(dir, fsConstants.R_OK | fsConstants.X_OK);
  } catch (error) {
    if (isPermissionError(error)) return { kind: "unreadable", dir };
  }
  let info;
  try {
    info = await stat(dir);
  } catch (error) {
    return isPermissionError(error) ? { kind: "unreadable", dir } : { kind: "not-install", dir };
  }
  if (!info.isDirectory()) return { kind: "not-install", dir };

  const composeProbe = await probePath(join(dir, "docker-compose.yml"));
  const envProbe = await probePath(join(dir, ".env"));
  if (composeProbe === "unreadable" || envProbe === "unreadable") return { kind: "unreadable", dir };
  if (composeProbe !== "yes" || envProbe !== "yes") return { kind: "not-install", dir };
  // Match upgrade-server.sh install_dir_issue(): a real install has the
  // secretvault-mcp service and a non-empty master key. File contents are
  // only pattern-checked here, never parsed, logged, or trusted as code.
  if (!((await stat(join(dir, "docker-compose.yml")).catch(() => null))?.isFile())
    || !((await stat(join(dir, ".env")).catch(() => null))?.isFile())) {
    return { kind: "not-install", dir };
  }
  let composeText: string;
  let envText: string;
  try {
    composeText = await readFile(join(dir, "docker-compose.yml"), "utf8");
    envText = await readFile(join(dir, ".env"), "utf8");
  } catch (error) {
    return isPermissionError(error) ? { kind: "unreadable", dir } : { kind: "not-install", dir };
  }
  if (!/^[ \t]+secretvault-mcp:[ \t]*$/m.test(composeText)
    || !/^[ \t]*(?:export[ \t]+)?SECRETVAULT_(?:MASTER_KEY|MASTER_KEY_FILE)=(?:[^ \t\r\n'"]|'[^'\r\n]|"[^"\r\n])/m.test(envText)) {
    return { kind: "not-install", dir };
  }

  const distFile = (await probePath(join(dir, "docker-compose.dist.yml"))) === "yes";
  const gitCheckout = (await probePath(join(dir, ".git"))) === "yes";
  const upgrader = (await probePath(join(dir, "upgrade-server.sh"))) === "yes";
  // A registry-image deployment carries only the Compose files and .env (no
  // Git checkout, no upgrader); a source checkout always has one of those.
  // SECRETVAULT_COMPOSE_MODE=dist is the upgrader's own override and wins.
  if (process.env.SECRETVAULT_COMPOSE_MODE?.trim() === "dist" || (distFile && !gitCheckout && !upgrader)) {
    return { kind: "dist", dir };
  }
  if (gitCheckout || upgrader) {
    let canonical = dir;
    try { canonical = await realpath(dir); } catch { /* keep unresolved path */ }
    return { kind: "source", dir: canonical, currentCommit: await gitHeadCommit(canonical) };
  }
  return { kind: "not-install", dir };
}

export interface DetectedServers {
  sources: ServerSourceInfo[];
  dists: string[];
  unreadable: string[];
}

export async function detectServers(opts: {
  explicitDir?: string | null;
  cwd: string;
  home: string;
  dockerDirs?: string[];
}): Promise<DetectedServers> {
  const explicit = opts.explicitDir ?? (process.env.SECRETVAULT_SERVER_DIR?.trim() || null);
  const candidates = explicit
    ? [explicit]
    : [
        opts.cwd,
        join(opts.cwd, "secretvault"),
        ...(opts.dockerDirs ?? []),
        "/opt/secretvault",
        "/srv/secretvault",
        join(opts.home, "secretvault"),
      ];
  const detected: DetectedServers = { sources: [], dists: [], unreadable: [] };
  const seen = new Set<string>();
  for (const candidate of candidates) {
    const key = resolve(candidate);
    if (seen.has(key)) continue;
    seen.add(key);
    const info = await classifyServerDir(candidate);
    if (info.kind === "source") {
      if (!detected.sources.some((s) => s.dir === info.dir)) detected.sources.push(info);
    } else if (info.kind === "dist") {
      if (!detected.dists.includes(info.dir)) detected.dists.push(info.dir);
    } else if (info.kind === "unreadable") {
      if (!detected.unreadable.includes(info.dir)) detected.unreadable.push(info.dir);
    }
  }
  return detected;
}

function distGuidanceLines(dir: string): string[] {
  return [
    `Registry-image (dist) server install detected at ${dir}: this command does not update it.`,
    "Update it by pinning the new image in .env (SECRETVAULT_IMAGE / SECRETVAULT_DIGEST), then run:",
    "  docker compose -f docker-compose.yml -f docker-compose.dist.yml pull",
    "  docker compose -f docker-compose.yml -f docker-compose.dist.yml up -d",
    "See docs/upgrade.md (Registry-image upgrade).",
  ];
}

// ---------------------------------------------------------------------------
// Flags for scripts/AI. `secretvault update --version X` pins the target
// (a commit SHA or release tag); bare `secretvault --version` still prints
// the installed version in index.ts and is a different flag.
// ---------------------------------------------------------------------------

export type UpdateComponent = "auto" | "server" | "client" | "both";

export interface UpdateArgs {
  component: UpdateComponent;
  version?: string;
  serverDir?: string;
  check: boolean;
  dryRun: boolean;
  yes: boolean;
  help: boolean;
}

export function parseUpdateArgs(argv: string[]): UpdateArgs {
  const parsed: UpdateArgs = { component: "auto", check: false, dryRun: false, yes: false, help: false };
  const takeValue = (flag: string, inline: string | undefined, index: { i: number }): string => {
    if (inline !== undefined) {
      if (!inline) throw new Error(`${flag} requires a value\n\n${UPDATE_USAGE}`);
      return inline;
    }
    const next = argv[index.i + 1];
    if (next === undefined) throw new Error(`${flag} requires a value\n\n${UPDATE_USAGE}`);
    index.i += 1;
    return next;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const eq = arg.indexOf("=");
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const inline = eq === -1 ? undefined : arg.slice(eq + 1);
    const index = { i };
    switch (flag) {
      case "--component": {
        const value = takeValue(flag, inline, index).toLowerCase();
        if (value !== "auto" && value !== "server" && value !== "client" && value !== "both") {
          throw new Error(`--component must be auto|server|client|both (got '${value}')\n\n${UPDATE_USAGE}`);
        }
        parsed.component = value;
        break;
      }
      case "--version":
        parsed.version = takeValue(flag, inline, index);
        break;
      case "--server-dir":
        parsed.serverDir = takeValue(flag, inline, index);
        break;
      case "--check":
      case "--dry-run":
      case "--yes": {
        if (inline !== undefined) throw new Error(`${flag} takes no value\n\n${UPDATE_USAGE}`);
        if (flag === "--check") parsed.check = true;
        else if (flag === "--dry-run") parsed.dryRun = true;
        else parsed.yes = true;
        break;
      }
      case "--help":
      case "-h":
        parsed.help = true;
        break;
      default:
        throw new Error(`unknown option '${arg}'\n\n${UPDATE_USAGE}`);
    }
    i = index.i;
  }
  return parsed;
}

interface UpdateTarget {
  commit: string;
  explicit: boolean;
  label: string;
}

async function resolveTarget(args: UpdateArgs, fetchImpl: typeof fetch): Promise<UpdateTarget> {
  if (args.version !== undefined) {
    const commit = await resolveVersionCommit(args.version, fetchImpl);
    return { commit, explicit: true, label: args.version };
  }
  const envRef = process.env.SECRETVAULT_UPDATE_REF?.trim();
  if (envRef) {
    if (!isImmutableCommitRef(envRef)) throw new Error("SECRETVAULT_UPDATE_REF must be a 40-character commit SHA");
    return { commit: envRef.toLowerCase(), explicit: true, label: shortCommit(envRef.toLowerCase()) };
  }
  const tag = await fetchLatestTag(fetchImpl);
  const commit = await peelTagToCommit(tag, fetchImpl);
  return { commit, explicit: false, label: tag };
}

// ---------------------------------------------------------------------------
// Update legs. Server first (existing upgrade-server.sh owns server rules),
// then the client leg (existing latest-release/no-downgrade client rules).
// ---------------------------------------------------------------------------

type LegStatus = "updated" | "current" | "ahead" | "refused" | "failed" | "dry-run";

interface LegResult {
  status: LegStatus;
  exitCode: number;
}

async function runServerLeg(opts: {
  serverDir: string;
  target: UpdateTarget;
  dryRun: boolean;
  fetchImpl: typeof fetch;
  runServerUpdater: (scriptPath: string, args: string[], env: NodeJS.ProcessEnv) => Promise<number>;
}): Promise<LegResult> {
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "secretvault-server-update-"));
  try {
    // Never execute a script found in a detected folder: like the client
    // installer, run only the copy fetched at the resolved release commit.
    // This also holds for --dry-run; --check runs no script at all.
    const scriptPath = await downloadUpgradeScript(opts.target.commit, temporaryDirectory, opts.fetchImpl);
    const scriptArgs = ["--dir", opts.serverDir];
    // Only a pinned target becomes --ref: an implicit latest-release target
    // must keep upgrade-server.sh's own no-downgrade relation check, which
    // an explicit --ref would bypass.
    if (opts.target.explicit) scriptArgs.push("--ref", opts.target.commit);
    scriptArgs.push(opts.dryRun ? "--dry-run" : "--yes");
    const exitCode = await opts.runServerUpdater(scriptPath, scriptArgs, buildServerUpdateEnvironment());
    if (exitCode !== 0) return { status: "failed", exitCode };
    return { status: opts.dryRun ? "dry-run" : "updated", exitCode: 0 };
  } finally {
    await rm(temporaryDirectory, { recursive: true, force: true }).catch(() => undefined);
  }
}

async function runClientLeg(opts: {
  target: UpdateTarget;
  client: ClientInstallInfo;
  home?: string;
  fetchImpl: typeof fetch;
  runInstaller: (scriptPath: string, environment: NodeJS.ProcessEnv) => Promise<number>;
  dryRun: boolean;
}): Promise<LegResult> {
  const { commit, explicit } = opts.target;
  if (shouldSkipUpdate(commit, opts.client.commit)) {
    if (!opts.dryRun) {
      await writeInstalledCommit(commit, opts.home).catch(() => undefined);
      if (refreshMcpLauncherPin(opts.home)) {
        console.log("Refreshed the MCP launcher (current pin, header-file form).");
      }
    }
    console.log(`SecretVault CLI is already up to date (${shortCommit(commit)}).`);
    return { status: "current", exitCode: 0 };
  }

  if (!explicit) {
    if (opts.client.commit === null) {
      console.error(
        "Update refused: could not determine the currently installed commit; nothing was changed. Pass --version <commit-sha> or set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit.",
      );
      return { status: "refused", exitCode: 1 };
    }
    const status = await compareWithRelease(commit, opts.client.commit, opts.fetchImpl);
    if (status === "ahead") {
      console.log(
        `SecretVault CLI (${shortCommit(opts.client.commit)}) is already ahead of the latest release (${shortCommit(commit)}). Nothing was changed. Pass --version <commit-sha> or set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit.`,
      );
      return { status: "ahead", exitCode: 0 };
    }
    if (status !== "behind" && status !== "identical") {
      console.error(
        `Update refused: installed commit (${shortCommit(opts.client.commit)}) is '${status}' relative to the latest release (${shortCommit(commit)}); nothing was changed. Pass --version <commit-sha> or set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit.`,
      );
      return { status: "refused", exitCode: 1 };
    }
  }

  if (opts.dryRun) {
    console.log(`client: would update ${shortCommit(opts.client.commit)} -> ${shortCommit(commit)} (dry run; nothing was changed)`);
    return { status: "dry-run", exitCode: 0 };
  }

  const temporaryDirectory = await mkdtemp(join(tmpdir(), "secretvault-update-"));
  try {
    const installerPath = await downloadInstaller(commit, temporaryDirectory, opts.fetchImpl);
    const exitCode = await opts.runInstaller(installerPath, buildUpdateEnvironment(commit));
    if (exitCode !== 0) {
      console.error(`Client update failed with exit code ${exitCode}`);
      return { status: "failed", exitCode };
    }
    await writeInstalledCommit(commit, opts.home);
    if (refreshMcpLauncherPin(opts.home)) {
      console.log("Refreshed the MCP launcher (current pin, header-file form).");
    }
    console.log(`SecretVault CLI updated successfully (${shortCommit(commit)}).`);
    return { status: "updated", exitCode: 0 };
  } finally {
    await rm(temporaryDirectory, { recursive: true, force: true }).catch(() => undefined);
  }
}

interface UpdatePlan {
  runServer: boolean;
  runClient: boolean;
  serverDir: string | null;
}

function multipleServersError(sources: ServerSourceInfo[]): string {
  const list = sources.map((s, i) => `  ${i + 1}) ${s.dir}`).join("\n");
  return `Multiple SecretVault server installs detected; pass --server-dir <path> to choose one:\n${list}`;
}

function validatePlan(opts: {
  component: UpdateComponent;
  client: ClientInstallInfo;
  servers: DetectedServers;
  explicitServerDir?: string;
}): { plan: UpdatePlan } | { error: string; distDirs: string[] } {
  const { component, client, servers } = opts;
  const serverPresent = servers.sources.length > 0;
  const clientPresent = client.state === "present";
  const ambiguous = serverPresent && servers.sources.length > 1 && !opts.explicitServerDir;
  const pickServer = (): string | null => (opts.explicitServerDir && serverPresent
    ? servers.sources[0]!.dir
    : serverPresent
      ? servers.sources[0]!.dir
      : null);

  if (component === "server") {
    if (!serverPresent) {
      return {
        error: "No source-checkout server install detected. Pass --server-dir <path> to your server folder (see docs/upgrade.md).",
        distDirs: servers.dists,
      };
    }
    if (ambiguous) return { error: multipleServersError(servers.sources), distDirs: [] };
    return { plan: { runServer: true, runClient: false, serverDir: pickServer() } };
  }
  if (component === "client") {
    if (!clientPresent) return { error: "No client install detected on this host.", distDirs: [] };
    return { plan: { runServer: false, runClient: true, serverDir: null } };
  }
  if (component === "both") {
    const missing: string[] = [];
    if (!serverPresent) missing.push("server");
    if (!clientPresent) missing.push("client");
    if (missing.length > 0) {
      return {
        error: `--component both requires a server and a client install; missing: ${missing.join(", ")}.`,
        distDirs: serverPresent ? [] : servers.dists,
      };
    }
    if (ambiguous) return { error: multipleServersError(servers.sources), distDirs: [] };
    return { plan: { runServer: true, runClient: true, serverDir: pickServer() } };
  }
  // auto
  if (!serverPresent && !clientPresent) {
    return {
      error: servers.dists.length > 0
        ? "No updatable install detected (only a registry-image server; see below)."
        : "No SecretVault client or server install detected on this host.",
      distDirs: servers.dists,
    };
  }
  if (ambiguous) return { error: multipleServersError(servers.sources), distDirs: [] };
  return {
    plan: {
      runServer: serverPresent,
      runClient: clientPresent,
      serverDir: serverPresent ? pickServer() : null,
    },
  };
}

function printScreen(opts: {
  target: UpdateTarget;
  component: UpdateComponent;
  client: ClientInstallInfo;
  servers: DetectedServers;
}): void {
  const { target, component, client, servers } = opts;
  console.log("SecretVault update");
  console.log(`Target: ${target.label} (${shortCommit(target.commit)})${target.explicit ? " [pinned]" : ""}`);
  if (component === "client") {
    console.log("Server: skipped (--component client)");
  } else if (servers.sources.length === 1) {
    const s = servers.sources[0]!;
    console.log(`Server: ${s.dir}  ${shortCommit(s.currentCommit)} -> ${shortCommit(target.commit)}`);
  } else if (servers.sources.length > 1) {
    console.log("Server installs found:");
    servers.sources.forEach((s, i) => {
      console.log(`  ${i + 1}) ${s.dir}  ${shortCommit(s.currentCommit)} -> ${shortCommit(target.commit)}`);
    });
  } else {
    console.log("Server: none detected (type a server folder path at the prompt to add one)");
  }
  for (const dir of servers.dists) {
    for (const line of distGuidanceLines(dir)) console.log(line);
  }
  if (component === "server") {
    console.log("Client: skipped (--component server)");
  } else if (client.state === "present") {
    console.log(
      client.commit === target.commit
        ? `Client: ${shortCommit(client.commit)} (already at target)`
        : `Client: ${shortCommit(client.commit)} -> ${shortCommit(target.commit)}`,
    );
  } else {
    console.log("Client: none detected");
  }
}

type PromptOutcome =
  | { action: "proceed"; plan: UpdatePlan }
  | { action: "abort" };

async function promptForPlan(opts: {
  component: UpdateComponent;
  client: ClientInstallInfo;
  servers: DetectedServers;
  cwd: string;
  promptLine: (question: string) => Promise<string>;
}): Promise<PromptOutcome> {
  const { component, client, servers } = opts;
  const wantServer = component !== "client";
  const wantClient = component !== "server";
  const clientPresent = client.state === "present";
  let canonicalCwd = resolve(opts.cwd);
  try { canonicalCwd = await realpath(opts.cwd); } catch { /* keep resolved path */ }
  const defaultIndex = servers.sources.findIndex((s) => s.dir === canonicalCwd);
  const defaultServerDir = servers.sources.length === 1
    ? servers.sources[0]!.dir
    : defaultIndex >= 0
      ? servers.sources[defaultIndex]!.dir
      : null;

  const proceed = (serverDir: string | null): Extract<PromptOutcome, { action: "proceed" }> => ({
    action: "proceed",
    plan: {
      runServer: serverDir !== null,
      runClient: wantClient && clientPresent,
      serverDir,
    },
  });

  while (true) {
    const question = servers.sources.length > 1 && wantServer
      ? `Select a server [1-${servers.sources.length}]${defaultServerDir ? ` (default: ${servers.sources[defaultIndex]!.dir})` : ""}, type a folder path, press Enter/y to update, or q to quit: `
      : "Update now? [y/N] (type a server folder path to add/use that server, q to quit): ";
    const answer = (await opts.promptLine(question)).trim();
    const lowered = answer.toLowerCase();
    if (lowered === "q" || lowered === "n" || lowered === "no") return { action: "abort" };
    // [y/N] means Enter = No. Bare Enter only selects a default on the
    // multi-server picker, whose prompt says so explicitly.
    if (answer === "" && !(wantServer && servers.sources.length > 1)) return { action: "abort" };
    if (answer === "" || lowered === "y" || lowered === "yes") {
      if (wantServer && servers.sources.length > 1 && !defaultServerDir) {
        console.log("Several server installs exist, so nothing is preselected: pick a number or type a folder path.");
        continue;
      }
      const plan = proceed(wantServer ? defaultServerDir : null);
      if (!plan.plan.runServer && !plan.plan.runClient) {
        console.log("Nothing detected to update: type a server folder path, or q to quit.");
        continue;
      }
      return plan;
    }
    if (wantServer && /^\d+$/.test(answer)) {
      const index = Number(answer) - 1;
      if (index >= 0 && index < servers.sources.length) return proceed(servers.sources[index]!.dir);
      console.log(`Please enter a number between 1 and ${servers.sources.length}, a folder path, or q.`);
      continue;
    }
    // Anything else is treated as a typed server folder.
    if (!wantServer) {
      console.log("Server updates are disabled by --component client; type y to update the client or q to quit.");
      continue;
    }
    const info = await classifyServerDir(answer);
    if (info.kind === "source") return proceed(info.dir);
    if (info.kind === "dist") {
      for (const line of distGuidanceLines(info.dir)) console.log(line);
      console.log("Type another folder path, or q to quit.");
      continue;
    }
    if (info.kind === "unreadable") {
      console.log(`'${answer}' exists but cannot be read (permission denied).`);
      console.log("Re-run as the user that owns the install, or with sudo: sudo secretvault update");
      continue;
    }
    console.log(
      info.kind === "absent"
        ? `'${answer}' does not exist. Type another folder path, or q to quit.`
        : `'${answer}' is not a SecretVault server install (no readable docker-compose.yml + .env). Type another folder path, or q to quit.`,
    );
  }
}

async function printCheckPlan(opts: {
  target: UpdateTarget;
  plan: UpdatePlan;
  client: ClientInstallInfo;
  servers: DetectedServers;
  fetchImpl: typeof fetch;
}): Promise<number> {
  const { target, plan, client, servers } = opts;
  let exitCode = 0;
  if (plan.runServer && plan.serverDir) {
    const source = servers.sources.find((s) => s.dir === plan.serverDir);
    const current = source?.currentCommit ?? null;
    const label = current === target.commit ? "up to date" : "update available";
    console.log(`server: ${plan.serverDir} ${shortCommit(current)} -> ${shortCommit(target.commit)} (${label}; target ${target.label})`);
  }
  if (!plan.runServer) {
    for (const dir of servers.dists) {
      for (const line of distGuidanceLines(dir)) console.log(line);
    }
  }
  if (plan.runClient) {
    if (client.commit === target.commit) {
      console.log(`client: ${shortCommit(client.commit)} (up to date)`);
    } else if (target.explicit) {
      console.log(`client: ${shortCommit(client.commit)} -> ${shortCommit(target.commit)} (update available; target ${target.label})`);
    } else if (client.commit === null) {
      console.log("client: installed, version unknown (pass --version <commit-sha> to check against a pinned target)");
      exitCode = 1;
    } else {
      const status = await compareWithRelease(target.commit, client.commit, opts.fetchImpl);
      if (status === "ahead") {
        console.log(`client: ${shortCommit(client.commit)} (ahead of latest release ${shortCommit(target.commit)}; no update)`);
      } else if (status === "behind" || status === "identical") {
        console.log(`client: ${shortCommit(client.commit)} -> ${shortCommit(target.commit)} (update available; target ${target.label})`);
      } else {
        console.log(`client: ${shortCommit(client.commit)} is '${status}' relative to the latest release ${shortCommit(target.commit)} (update refused)`);
        exitCode = 1;
      }
    }
  }
  console.log("Check complete; nothing was changed.");
  return exitCode;
}

function legSummaryLabel(status: LegStatus): string {
  switch (status) {
    case "updated": return "updated";
    case "current": return "already up to date";
    case "ahead": return "ahead of latest release (no change)";
    case "refused": return "refused (no change)";
    case "failed": return "FAILED";
    case "dry-run": return "dry run (no change)";
  }
}

// ---------------------------------------------------------------------------
// Legacy programmatic entry (interactive menu, older tests): client-only
// update with the original behavior. The unified command path below is used
// whenever argv is supplied (index.ts passes process.argv.slice(3)).
// ---------------------------------------------------------------------------

async function runLegacyClientUpdate(dependencies: UpdateCliDependencies): Promise<void> {
  console.log("\x1b[1;36m");
  console.log("════════════════════════════════════════════════════════════════════════");
  console.log("       ⚡ SecretVault CLI Auto-Updater                                  ");
  console.log("════════════════════════════════════════════════════════════════════════");
  console.log("\x1b[0m");
  console.log("\n\x1b[36mResolving the latest SecretVault CLI...\x1b[0m");
  console.log("\x1b[90mExisting local credential files will be left untouched.\x1b[0m\n");

  let temporaryDirectory: string | null = null;
  try {
    const fetchImpl = dependencies.fetchImpl ?? fetch;
    const explicitRef = Boolean(process.env.SECRETVAULT_UPDATE_REF?.trim());
    const commit = await resolveUpdateCommit(fetchImpl);
    const installedCommit = await readInstalledCommit(dependencies.home);
    if (shouldSkipUpdate(commit, installedCommit)) {
      await writeInstalledCommit(commit, dependencies.home).catch(() => undefined);
      // Even when the CLI itself is current, a launcher generated by an older
      // setup may still carry a stale mcp-remote pin or an inline-header form
      // — refresh or migrate it in place.
      if (refreshMcpLauncherPin(dependencies.home)) {
        console.log("\n\x1b[36mRefreshed the MCP launcher (current pin, header-file form).\x1b[0m");
      }
      console.log(`\n\x1b[1;32mSecretVault CLI is already up to date (${commit.slice(0, 12)}…). No build required.\x1b[0m\n`);
      return;
    }

    if (!explicitRef) {
      if (installedCommit === null) {
        console.error(
          "\n\x1b[1;31mUpdate refused: could not determine the currently installed commit; nothing was changed. Set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit.\x1b[0m\n",
        );
        process.exitCode = 1;
        return;
      }
      const status = await compareWithRelease(commit, installedCommit, fetchImpl);
      if (status === "ahead") {
        console.log(
          `\n\x1b[1;32mSecretVault CLI (${installedCommit.slice(0, 12)}…) is already ahead of the latest release (${commit.slice(0, 12)}…). Nothing was changed. Set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit.\x1b[0m\n`,
        );
        return;
      }
      if (status !== "behind" && status !== "identical") {
        console.error(
          `\n\x1b[1;31mUpdate refused: installed commit (${installedCommit.slice(0, 12)}…) is '${status}' relative to the latest release (${commit.slice(0, 12)}…); nothing was changed. Set SECRETVAULT_UPDATE_REF=<40-char-sha> to target a specific commit.\x1b[0m\n`,
        );
        process.exitCode = 1;
        return;
      }
    }

    temporaryDirectory = await mkdtemp(join(tmpdir(), "secretvault-update-"));
    const installerPath = await downloadInstaller(commit, temporaryDirectory, fetchImpl);
    console.log(`\x1b[36mUsing immutable source commit ${commit.slice(0, 12)}…\x1b[0m\n`);

    const runInstallerImpl = dependencies.runInstaller ?? runInstaller;
    const exitCode = await runInstallerImpl(installerPath, buildUpdateEnvironment(commit));
    if (exitCode === 0) {
      await writeInstalledCommit(commit, dependencies.home);
      // The installer runs non-interactively and deliberately leaves local
      // credential files (and thus the generated launcher) untouched; bring
      // an existing launcher's mcp-remote pin or legacy inline-header form up
      // to the current key-safe version.
      if (refreshMcpLauncherPin(dependencies.home)) {
        console.log("\x1b[36mRefreshed the MCP launcher (current pin, header-file form).\x1b[0m");
      }
      console.log("\n\x1b[1;32m========================================================================\x1b[0m");
      console.log("\x1b[1;32m       🎉 SECRETVAULT CLI UPDATED SUCCESSFULLY                          \x1b[0m");
      console.log("\x1b[1;32m========================================================================\x1b[0m\n");
    } else {
      console.error(`\n\x1b[1;31mUpdate failed with exit code ${exitCode}\x1b[0m\n`);
      process.exitCode = exitCode;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown update error";
    console.error(`\n\x1b[1;31mUpdate failed: ${message}\x1b[0m\n`);
    process.exitCode = 1;
  } finally {
    if (temporaryDirectory) {
      await rm(temporaryDirectory, { recursive: true, force: true }).catch(() => undefined);
    }
  }
}

export interface UpdateCliDependencies {
  fetchImpl?: typeof fetch;
  runInstaller?: (scriptPath: string, environment: NodeJS.ProcessEnv) => Promise<number>;
  home?: string;
  /** Command-line arguments after `secretvault update`. Omit for the legacy
   * programmatic (client-only) entry used by the interactive menu. */
  args?: string[];
  cwd?: string;
  isInteractive?: boolean;
  promptLine?: (question: string) => Promise<string>;
  runServerUpdater?: (scriptPath: string, args: string[], env: NodeJS.ProcessEnv) => Promise<number>;
  dockerServerDirs?: () => Promise<string[]>;
}

export async function handleUpdateCli(dependencies: UpdateCliDependencies = {}): Promise<void> {
  if (dependencies.args === undefined) {
    await runLegacyClientUpdate(dependencies);
    return;
  }

  let args: UpdateArgs;
  try {
    args = parseUpdateArgs(dependencies.args);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
    return;
  }
  if (args.help) {
    console.log(UPDATE_USAGE);
    return;
  }

  const home = dependencies.home ?? (process.env.HOME || homedir());
  const cwd = dependencies.cwd ?? process.cwd();
  const fetchImpl = dependencies.fetchImpl ?? fetch;
  const interactive = dependencies.isInteractive ?? Boolean(process.stdin.isTTY);
  const wantServer = args.component !== "client";
  const wantClient = args.component !== "server";
  const runServerUpdater = dependencies.runServerUpdater
    ?? ((scriptPath: string, scriptArgs: string[], env: NodeJS.ProcessEnv) => runScriptFile(scriptPath, scriptArgs, env));
  const runInstallerImpl = dependencies.runInstaller ?? runInstaller;

  try {
    const client: ClientInstallInfo = wantClient
      ? await detectClientInstall(home)
      : { state: "absent", commit: null };
    let servers: DetectedServers = { sources: [], dists: [], unreadable: [] };
    if (wantServer) {
      const dockerDirs = args.serverDir
        ? []
        : dependencies.dockerServerDirs
          ? await dependencies.dockerServerDirs()
          : await dockerServerDirsDefault();
      servers = await detectServers({ explicitDir: args.serverDir ?? null, cwd, home, dockerDirs });
    }

    // An install that exists but cannot be read is reported as such (with a
    // sudo hint), never as absent — and nothing runs until it is resolved.
    const unreadableProblems: string[] = [];
    if (wantClient && client.state === "unreadable") unreadableProblems.push("client install");
    if (wantServer) for (const dir of servers.unreadable) unreadableProblems.push(`server install at ${dir}`);
    if (unreadableProblems.length > 0) {
      for (const what of unreadableProblems) {
        console.error(`${what} exists but cannot be read (permission denied).`);
      }
      console.error("Re-run as the user that owns the install, or with sudo: sudo secretvault update");
      console.error("Nothing was changed.");
      process.exitCode = 1;
      return;
    }

    const doInteractive = interactive && !args.yes && !args.check && !args.dryRun;
    let target: UpdateTarget | null = null;
    let plan: UpdatePlan;

    if (doInteractive) {
      target = await resolveTarget(args, fetchImpl);
      printScreen({ target, component: args.component, client, servers });
      const rl = dependencies.promptLine
        ? null
        : readline.createInterface({ input, output });
      try {
        const promptLine = dependencies.promptLine ?? ((question: string) => rl!.question(question));
        const outcome = await promptForPlan({ component: args.component, client, servers, cwd, promptLine });
        if (outcome.action === "abort") {
          console.log("Update cancelled; nothing was changed.");
          process.exitCode = 1;
          return;
        }
        plan = outcome.plan;
      } finally {
        try { rl?.close(); } catch { /* ignore */ }
      }
      if (args.component === "both" && !(plan.runServer && plan.runClient)) {
        console.error("--component both requires a server and a client install; nothing was changed.");
        process.exitCode = 1;
        return;
      }
      if (args.component === "server" && !plan.runServer) {
        console.error("No source-checkout server install was selected; nothing was changed.");
        process.exitCode = 1;
        return;
      }
      if (args.component === "client" && !plan.runClient) {
        console.error("No client install detected; nothing was changed.");
        process.exitCode = 1;
        return;
      }
    } else {
      if (!interactive && !args.yes && !args.check && !args.dryRun) {
        console.error("No terminal available and --yes was not given; nothing was changed. Re-run with --yes (for scripts/AI), or run at a terminal.");
        process.exitCode = 1;
        return;
      }
      // --check against a lone registry-image server still succeeds as a
      // check: it reports how that install is updated instead.
      if (args.check && args.component === "auto" && servers.dists.length > 0
        && servers.sources.length === 0 && client.state !== "present") {
        for (const dir of servers.dists) {
          for (const line of distGuidanceLines(dir)) console.log(line);
        }
        console.log("Check complete; nothing was changed.");
        return;
      }
      const verdict = validatePlan({
        component: args.component,
        client,
        servers,
        explicitServerDir: args.serverDir,
      });
      if ("error" in verdict) {
        console.error(verdict.error);
        for (const dir of verdict.distDirs) {
          for (const line of distGuidanceLines(dir)) console.error(line);
        }
        console.error("Nothing was changed.");
        process.exitCode = 1;
        return;
      }
      plan = verdict.plan;
      target = await resolveTarget(args, fetchImpl);
      if (args.check) {
        process.exitCode = await printCheckPlan({ target, plan, client, servers, fetchImpl });
        return;
      }
    }

    // Server first, then client. A failed server leg stops the client leg.
    const summary: string[] = [];
    if (plan.runServer) {
      const result = await runServerLeg({
        serverDir: plan.serverDir!,
        target: target!,
        dryRun: args.dryRun,
        fetchImpl,
        runServerUpdater,
      });
      summary.push(`server: ${legSummaryLabel(result.status)}`);
      if (result.exitCode !== 0) {
        console.error(`Server update failed (exit ${result.exitCode}); the client was not attempted.`);
        for (const line of summary) console.log(line);
        process.exitCode = result.exitCode;
        return;
      }
    }
    if (plan.runClient) {
      const result = await runClientLeg({
        target: target!,
        client,
        home,
        fetchImpl,
        runInstaller: runInstallerImpl,
        dryRun: args.dryRun,
      });
      summary.push(`client: ${legSummaryLabel(result.status)}`);
      if (result.exitCode !== 0) process.exitCode = result.exitCode;
    }
    for (const line of summary) console.log(line);
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown update error";
    if (/aborted with ctrl\+d/i.test(message)) {
      console.log("Update cancelled; nothing was changed.");
    } else {
      console.error(`\nUpdate failed: ${message}\n`);
    }
    process.exitCode = 1;
  }
}


