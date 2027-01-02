import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";

const root = resolve(import.meta.dirname, "..", "..", "..");
const scriptPath = resolve(root, "upgrade-server.sh");
const script = readFileSync(scriptPath, "utf8");
const executableLines = script
  .split("\n")
  .filter((line) => !line.trim().startsWith("#"))
  .join("\n");

describe("server updater safety contract (SV-AUD-015)", () => {
  it("is a syntactically valid fail-closed shell script", () => {
    expect(script).toMatch(/^#!\/usr\/bin\/env bash/);
    expect(script).toMatch(/set -euo pipefail/);
    expect(() => execFileSync("bash", ["-n", scriptPath])).not.toThrow();
  });

  it("requires and verifies an immutable commit", () => {
    expect(script).toMatch(/SECRETVAULT_UPDATE_REF/);
    expect(script).toMatch(/COMMIT_SHA_RE/);
    expect(script).toMatch(/release ref must be an exact 40-character commit SHA/);
    expect(script).toMatch(/rev-parse FETCH_HEAD/);
    expect(script).toMatch(/fetched commit did not match the requested immutable release/);
  });

  it("takes a database, environment, and project backup before applying the release", () => {
    expect(script).toMatch(/cp -- \"\$ENV_FILE\" \"\$BACKUP_DIR\/\.env\"/);
    expect(script).toMatch(/secretvault-project\.tgz/);
    expect(script).toMatch(/pg_dump/);
    expect(script).toMatch(/pg_dumpall/);
    expect(script).toMatch(/SHA256SUMS/);
    // Ordering on the normal upgrade path: backup first, then the legacy
    // heal (the .env/checkout-mutating step), then fetch and apply/adopt.
    const backupAt = script.indexOf("backup_all\n");
    const healAt = script.indexOf("heal_legacy_bundled_init\n", backupAt);
    const fetchAt = script.indexOf("fetch_release\n", backupAt);
    expect(backupAt).toBeGreaterThan(-1);
    expect(healAt).toBeGreaterThan(backupAt);
    expect(fetchAt).toBeGreaterThan(healAt);
    expect(script.indexOf('adopt_matching_release "$RELEASE_REF"', fetchAt)).toBeGreaterThan(fetchAt);
    expect(script.indexOf("apply_release\n", fetchAt)).toBeGreaterThan(fetchAt);
  });

  it("supports the bundled and external/shared HA database topologies", () => {
    expect(script).toMatch(/docker-compose\.bundled\.yml/);
    expect(script).toMatch(/external PostgreSQL \(including shared\/HA deployments\)/);
    expect(script).toMatch(/SECRETVAULT_DATABASE_URL/);
    expect(script).toMatch(/compose exec -T postgres pg_dump/);
  });

  it("bundled-mode env fallback requires non-empty values and backs up on every real path", () => {
    // .env.example ships empty POSTGRES_PASSWORD=, so an external install
    // copied from it must not be misdetected as bundled.
    const deployCommon = readFileSync(resolve(root, "scripts/deploy-common.sh"), "utf8");
    expect(script).toMatch(/sv_env_is_bundled "\$ENV_FILE"/);
    expect(deployCommon).toMatch(/sv_env_is_bundled\(\)/);
    expect(deployCommon).toMatch(/sv_env_value "\$file" POSTGRES_PASSWORD/);
    expect(deployCommon).toMatch(/sv_env_value "\$file" PGRST_JWT_SECRET/);
    // No path may change .env, tracked files, or containers without a backup,
    // including the already-at-release re-apply path.
    expect(script).not.toMatch(/No backup was taken/);
    expect(script).not.toMatch(/already at release; no backup taken/);
    expect(script).not.toMatch(/if \[ -d "\$BACKUP_DIR" \]; then/);
    const alreadyAt = script.indexOf("deployment checkout is already at");
    const alreadyBackup = script.indexOf("backup_all\n", alreadyAt);
    const alreadyHeal = script.indexOf("heal_legacy_bundled_init\n", alreadyBackup);
    const alreadyDeploy = script.indexOf("deploy_release\n", alreadyBackup);
    expect(alreadyBackup).toBeGreaterThan(alreadyAt);
    expect(alreadyHeal).toBeGreaterThan(alreadyBackup);
    expect(alreadyDeploy).toBeGreaterThan(alreadyHeal);
  });

  it("writes no lock or backup before confirmation", () => {
    const normalizeAt = script.indexOf("confirm_plan\n");
    expect(normalizeAt).toBeGreaterThan(-1);
    // The lock is created only after confirm_plan in both branches.
    const firstLock = script.indexOf("acquire_lock\n", normalizeAt);
    expect(firstLock).toBeGreaterThan(normalizeAt);
    const secondConfirm = script.indexOf("confirm_plan\n", normalizeAt + 1);
    const secondLock = script.indexOf("acquire_lock\n", secondConfirm);
    expect(secondConfirm).toBeGreaterThan(firstLock);
    expect(secondLock).toBeGreaterThan(secondConfirm);
    const secondBackup = script.indexOf("backup_all\n", secondLock);
    expect(secondBackup).toBeGreaterThan(secondLock);
  });

  it("rejects non-matching tracked checkouts, supports safe adoption, and refuses destructive rollback commands", () => {
    expect(script).toMatch(/git -C \"\$APP_DIR\" hash-object/);
    expect(script).toMatch(/tracked checkout differs from the requested release/);
    expect(script).toMatch(/update-ref \"refs\/heads\/\$branch\"/);
    expect(script).toMatch(/read-tree \"\$target\"/);
    expect(script).toMatch(/registry-image deployments are not handled/);
    expect(executableLines).not.toMatch(/git[^\n]*reset\s+--hard/);
    expect(executableLines).not.toMatch(/docker[^\n]*compose[^\n]*down\s+-v/);
  });

  it("never sources .env or prints its credential values", () => {
    expect(script).toMatch(/never eval or source \.env/);
    expect(executableLines).not.toMatch(/(^|[;&|])\s*(?:source|\.)\s+.*\.env/);
    // Word boundaries: without them "cat" inside "authenticator" in a
    // static status message matches, though no command prints .env values.
    expect(executableLines).not.toMatch(/\b(?:cat|echo|printf)\b[^\n]*\.env/);
  });

  it("fetches the full release history so merge-commit targets can fast-forward", () => {
    // Regression: --depth 1 fetches left FETCH_HEAD parentless, so applying a
    // merge-commit release died with "unrelated histories" (and re-shallowed
    // complete checkouts). The fetch must unshallow shallow clones and never pass --depth.
    expect(script).toMatch(/git -C "\$APP_DIR" fetch "\$\{fetch_args\[@\]\}" "\$UPDATE_REPOSITORY_URL" "\$RELEASE_REF"/);
    expect(script).toMatch(/--unshallow/);
    expect(script).not.toMatch(/fetch --no-tags --depth/);
  });

  it("re-applies the release when the checkout is already at the target commit", () => {
    // A checkout can sit at the release commit while the running container
    // was built from an older tree; the already-at path must still rebuild
    // and verify readiness instead of exiting on the git state alone.
    expect(script).toMatch(/deployment checkout is already at/);
    expect(script).toMatch(/Re-applying can heal the checkout\/\.env and restart containers/);
    expect(script).toMatch(/backup_all\n    heal_legacy_bundled_init\n[\s\S]*?    render_bundled_init_sql\n    deploy_release\n(?:    sv_install_server_shim[^\n]*\n)?    ok "deployment re-applied and verified/);
  });

  it("checks host pg_dump/pg_dumpall before any work on external topologies", () => {
    // External backups run host tools against SECRETVAULT_DATABASE_URL; the
    // check must fire before backup/fetch/deploy, not halfway through a
    // backup. Bundled mode dumps in-container and must not require them.
    expect(script).toMatch(/check_backup_tools\(\) \{[\s\S]*?USE_BUNDLED.*= false[\s\S]*?require_command pg_dump[\s\S]*?require_command pg_dumpall/);
    const checkAt = script.indexOf("check_backup_tools\n");
    expect(checkAt).toBeGreaterThan(-1);
    expect(checkAt).toBeLessThan(script.indexOf("backup_all\n"));
    expect(checkAt).toBeLessThan(script.indexOf("fetch_release\n"));
  });

  it("heals legacy installer-stamped bundled init SQL without losing the authenticator password", () => {
    // Pre-fix installers stamped the per-install password into the tracked
    // bundled/postgres-init.sql, making the checkout dirty and refusing the
    // upgrade. The updater must preserve the password (from .env or the
    // stamped file), render the untracked copy, and restore the template.
    expect(script).toMatch(/heal_legacy_bundled_init\(\)/);
    expect(script).toMatch(/SV_AUTHENTICATOR_PASSWORD/);
    expect(script).toMatch(/postgres-init\.rendered\.sql/);
    expect(script).toMatch(/git -C "\$APP_DIR" checkout HEAD -- bundled\/postgres-init\.sql/);
    // Heal mutates .env and the checkout, so it must run only after the
    // main() gates (check_git_state detached/staged checks and
    // resolve_release_ref), and on the normal path after backup_all and
    // before fetch_release. It re-derives TRACKED_DIRTY afterwards, so a
    // healed sole difference still fast-forwards. The lock, confirmation,
    // and dry-run gates are covered behaviourally by
    // scripts/test-deploy-scripts.sh (s3-s8).
    const checkAt = script.indexOf("check_git_state\n");
    expect(checkAt).toBeGreaterThan(-1);
    expect(script.indexOf("heal_legacy_bundled_init\n")).toBeGreaterThan(checkAt);
    expect(script.indexOf("heal_legacy_bundled_init\n")).toBeGreaterThan(script.indexOf("resolve_release_ref\n"));
    const backupAt = script.indexOf("backup_all\n");
    const normalHealAt = script.indexOf("heal_legacy_bundled_init\n", backupAt);
    expect(normalHealAt).toBeGreaterThan(backupAt);
    expect(normalHealAt).toBeLessThan(script.indexOf("fetch_release\n", backupAt));
    // A dry run must not mutate the checkout to heal it.
    expect(script).toMatch(/DRY_RUN.*= true.*\n.*legacy installer-stamped/s);
  });

  it("keeps Compose interpolation tied to the existing environment and verifies readiness", () => {
    expect(script).toMatch(/--env-file \"\$ENV_FILE\"/);
    // Bundled upgrades must not rely on Compose re-running a completed
    // one-shot migrate service during `up`; the updater runs it explicitly
    // (idempotent, NOTIFYs PostgREST) before bringing the app up.
    expect(script).toMatch(/compose run --rm migrate/);
    expect(script).toMatch(/compose up -d --build/);
    expect(script).toMatch(/health\/ready/);
    expect(script).toMatch(/compose exec -T secretvault-mcp wget/);
  });
});
