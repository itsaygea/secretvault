import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { describe, expect, it } from "@secretvault/testing";

// #93 / #94 / #95 — Bundled PostgreSQL + PostgREST contract tests.
//
// Validates docker-compose.bundled.yml as a stable overlay contract the
// installer (#94) and verification script (#95) depend on. Asserting the file
// text keeps the test free of a YAML dependency and matches the repo's existing
// installerHardening.test.ts pattern. The merge behaviour it implies is also
// exercised at deploy time by `docker compose -f ... -f ... config`.
const repoRoot = resolve(import.meta.dirname, "..", "..", "..");
const bundled = readFileSync(
  resolve(repoRoot, "docker-compose.bundled.yml"),
  "utf8",
);

// Repo-root compose files, loaded once.
const base = readFileSync(
  resolve(repoRoot, "docker-compose.yml"),
  "utf8",
);

// The installer is parsed as text so the test asserts the static contract a
// `curl | bash` run depends on, without executing it (mirrors
// installerHardening.test.ts / installerEgress.test.ts).
const installer = readFileSync(resolve(repoRoot, "install-server.sh"), "utf8");

// Shared deploy helper sourced by both install-server.sh and
// upgrade-server.sh (bundled detection, .env reads, init-SQL rendering).
const deployCommon = readFileSync(resolve(repoRoot, "scripts/deploy-common.sh"), "utf8");

describe("#93 bundled PostgreSQL — postgres service", () => {
  it("uses postgres:16-alpine", () => {
    expect(bundled).toMatch(/image:\s*postgres:16-alpine/);
  });

  it("configures POSTGRES_DB / POSTGRES_USER / POSTGRES_PASSWORD", () => {
    expect(bundled).toMatch(/POSTGRES_DB:/);
    expect(bundled).toMatch(/POSTGRES_USER:/);
    // Password is required (no insecure baked-in default) so the bundled mode
    // cannot silently boot with a known credential.
    expect(bundled).toMatch(/POSTGRES_PASSWORD:\s*\$\{POSTGRES_PASSWORD:\?/);
  });

  it("declares a pg_isready healthcheck", () => {
    expect(bundled).toMatch(/healthcheck:/);
    expect(bundled).toMatch(/pg_isready/);
  });

  it("mounts a persistent named postgres_data volume", () => {
    expect(bundled).toMatch(/postgres_data:\/var\/lib\/postgresql\/data/);
    expect(bundled).toMatch(/^volumes:\s*$/m);
    expect(bundled).toMatch(/postgres_data:/);
  });
});

describe("#93 bundled PostgreSQL — secretvault-mcp wiring", () => {
  it("depends_on postgres with a healthy gate", () => {
    // Migrations must only run once the cluster accepts connections.
    expect(bundled).toMatch(/depends_on:/);
    expect(bundled).toMatch(/postgres:/);
    expect(bundled).toMatch(/condition:\s*service_healthy/);
  });

  it("points the migration runner at the bundled postgres", () => {
    expect(bundled).toMatch(/SECRETVAULT_DATABASE_URL:.*postgresql:\/\/.*@postgres:5432/);
  });

  it("disables database TLS for the plaintext alpine socket", () => {
    // migrate.ts defaults TLS ON with verification; the bundled container has
    // no TLS, so the overlay must explicitly opt out or connections fail.
    expect(bundled).toMatch(/SECRETVAULT_DATABASE_SSL:\s*"false"/);
  });
});

describe("#93 bundled PostgreSQL — backwards compatibility", () => {
  it("does not inject bundled env into the base compose", () => {
    // Users running external/Supabase/managed PostgreSQL use docker-compose.yml
    // alone; the base file must stay free of bundled DATABASE_URL/SSL wiring.
    expect(base).not.toMatch(/SECRETVAULT_DATABASE_SSL:\s*"false"/);
    expect(base).not.toMatch(/@postgres:5432/);
    expect(base).not.toMatch(/^  postgres:/);
  });

  it("loads .env via env_file so PORT, NODE_ENV and future settings reach the app", () => {
    // No environment allow-list: an allow-list silently dropped PORT,
    // NODE_ENV, and any setting not enumerated there.
    expect(base).toMatch(/env_file:\s*\n\s*-\s*\.env/);
    expect(base).not.toContain("environment:");
    expect(base).not.toMatch(/\bPOSTGRES_PASSWORD\b/);
    expect(base).not.toMatch(/\bSV_AUTHENTICATOR_PASSWORD\b/);
    expect(base).not.toMatch("@postgres:5432");
  });

  it("blanks superuser, authenticator and direct DB URL values for the app in the bundled overlay only", () => {
    const appBlock = bundled.split(/^  secretvault-mcp:/m).pop()!;
    expect(appBlock).toMatch(/SECRETVAULT_DATABASE_URL:\s*""/);
    expect(appBlock).toMatch(/POSTGRES_USER:\s*""/);
    expect(appBlock).toMatch(/POSTGRES_PASSWORD:\s*""/);
    expect(appBlock).toMatch(/SV_AUTHENTICATOR_PASSWORD:\s*""/);
    // The migrate one-shot still carries the real direct URL.
    expect(bundled).toMatch(/SECRETVAULT_DATABASE_URL:.*postgresql:\/\/.*@postgres:5432/);
  });
});

// #94/#95 architecture seam: bundled mode must mirror ci/docker-compose.ci.yml
// so runtime API queries (via @supabase/supabase-js /rest/v1/) flow through a
// local PostgREST sidecar, not a stubbed host. Migrations run once as a one-shot
// so PostgREST caches the schema after the tables exist.
describe("#94 bundled PostgREST sidecar — full stack", () => {
  it("runs a migrate one-shot before PostgREST starts", () => {
    expect(bundled).toMatch(/^  migrate:/m);
    expect(bundled).toMatch(/service_completed_successfully/);
    expect(bundled).toMatch(/packages\/mcp-server\/dist\/migrate\.js/);
  });

  it("ships the pinned PostgREST sidecar the CI stack uses", () => {
    expect(bundled).toMatch(/postgrest\/postgrest:v12\.2\.3/);
    expect(bundled).toMatch(/PGRST_DB_SCHEMAS:\s*"secretvault"/);
    expect(bundled).toMatch(/PGRST_DB_ANON_ROLE:\s*"anon"/);
    // Legacy GUCs ON so auth.role() / 001 RLS policies resolve the request role.
    expect(bundled).toMatch(/PGRST_DB_USE_LEGACY_GUCS:\s*"true"/);
  });

  it("requires a per-install PGRST_JWT_SECRET (no baked-in default)", () => {
    expect(bundled).toMatch(/PGRST_JWT_SECRET:\s*\$\{PGRST_JWT_SECRET:\?/);
  });

  it("fronts PostgREST with the /rest/v1/ nginx proxy supabase-js expects", () => {
    expect(bundled).toMatch(/^  postgrest-proxy:/m);
    expect(bundled).toMatch(/nginx:1\.27-alpine/);
    expect(bundled).toMatch(/bundled\/postgrest-proxy\.conf/);
    // The app's supabase-js client calls /rest/v1/<table>, so the app URL must
    // target the proxy, not raw PostgREST (which serves /<table>).
    expect(bundled).toMatch(/SECRETVAULT_SUPABASE_URL:\s*http:\/\/postgrest-proxy:8000/);
  });

  it("gates the app on schema existence + PostgREST startup", () => {
    const appBlock = bundled.split(/^  secretvault-mcp:/m).pop()!;
    expect(appBlock).toMatch(/service_completed_successfully/);
    expect(appBlock).toMatch(/postgrest:/);
    expect(appBlock).toMatch(/postgrest-proxy:/);
  });

  it("renders the authenticator password into an untracked copy instead of editing the tracked template", () => {
    const install = readFileSync(resolve(repoRoot, "install-server.sh"), "utf8");
    // Rendering lives in the shared helper both deploy scripts source.
    expect(install).toMatch(/sv_render_bundled_init/);
    expect(deployCommon).toMatch(/postgres-init\.rendered\.sql/);
    expect(deployCommon).toMatch(/__SV_AUTHENTICATOR_PASSWORD__/);
    // The tracked template must never be sed-edited in place: that made every
    // bundled checkout dirty and refused upgrades. (Regression: the old sed
    // also missed its closing slash and aborted bundled installs.)
    expect(install).not.toMatch(/sed -i[^\n]*postgres-init\.sql/);
    expect(bundled).toMatch(/bundled\/postgres-init\.rendered\.sql:\/docker-entrypoint-initdb\.d\//);
    expect(bundled).not.toMatch(/bundled\/postgres-init\.sql:\/docker-entrypoint-initdb\.d\//);
  });

  it("keeps the app off the backend network by bypassing the in-container migration entrypoint", () => {
    // docker/entrypoint.sh runs migrate.js inside the app container; the app
    // is only on `frontend` while postgres is only on `backend`, so that
    // migrate dies with ENOTFOUND postgres and the stack never gets healthy.
    // Bundled mode must skip the entrypoint (the migrate one-shot already ran)
    // rather than attach the app to the database network.
    const appBlock = bundled.split(/^  secretvault-mcp:/m).pop()!;
    expect(appBlock).toMatch(/entrypoint:\s*\["node"\]/);
    expect(appBlock).toMatch(/command:\s*\["packages\/mcp-server\/dist\/index\.js"\]/);
    expect(appBlock).not.toMatch(/^\s*- backend$/m);
    expect(appBlock).toMatch(/^\s*- frontend$/m);
    // Postgres must still publish no host port.
    const postgresBlock = bundled.split(/^  postgres:/m).pop()!.split(/^  migrate:/m).shift()!;
    expect(postgresBlock).not.toMatch(/ports:/);
  });

  it("bootstraps PostgREST roles (authenticator/anon/service_role) on first boot", () => {
    const init = readFileSync(
      resolve(repoRoot, "bundled", "postgres-init.sql"),
      "utf8",
    );
    expect(init).toMatch(/CREATE ROLE service_role NOLOGIN;/);
    expect(init).not.toMatch(/service_role NOLOGIN BYPASSRLS/);
    expect(init).toMatch(/CREATE ROLE anon NOLOGIN/);
    expect(init).toMatch(/CREATE ROLE authenticator LOGIN/);
    expect(init).toMatch(/auth\.role\(\)/);
  });

  it("ships the bundled nginx proxy config that rewrites /rest/v1/", () => {
    const conf = readFileSync(
      resolve(repoRoot, "bundled", "postgrest-proxy.conf"),
      "utf8",
    );
    expect(conf).toMatch(/location \/rest\/v1\//);
    expect(conf).toMatch(/proxy_pass http:\/\/postgrest:3000/);
  });
});

// #94 installer: 1-click bundled backend selector + auto-generated secrets.
describe("#94 installer — bundled backend selector", () => {
  it("offers the three database backends with bundled as the recommended default", () => {
    expect(installer).toMatch(/1\) Bundled Local PostgreSQL \(Recommended\)/);
    expect(installer).toMatch(/2\) Existing PostgreSQL/);
    expect(installer).toMatch(/3\) Supabase Cloud/);
    expect(installer).toMatch(/DEFAULT_BACKEND="1"/);
    expect(installer).toMatch(/BACKEND_OPTION=\$\(prompt_with_default "Select backend" "\$DEFAULT_BACKEND"\)/);
  });

  it("loads the bundled overlay only when bundled mode is chosen", () => {
    expect(installer).toMatch(/BUNDLED_MODE=true/);
    expect(installer).toMatch(/COMPOSE_FILES=\(-f docker-compose\.yml\)/);
    expect(installer).toMatch(/COMPOSE_FILES\+=\(-f docker-compose\.bundled\.yml\)/);
    // The startup command must pass the selected compose files through. The
    // compose command is an array so "docker compose" stays two words
    // (a quoted "$DOCKER_COMPOSE_CMD" single-word string is not found).
    expect(installer).toMatch(/"\$\{DOCKER_COMPOSE_CMD\[@\]\}" "\$\{COMPOSE_FILES\[@\]\}" up -d --build/);
    expect(installer).toMatch(/DOCKER_COMPOSE_CMD=\(docker compose\)/);
    expect(installer).not.toMatch(/"\$DOCKER_COMPOSE_CMD"/);
  });

  it("auto-generates the bundled stack credentials with openssl", () => {
    expect(installer).toMatch(/POSTGRES_PASSWORD=\$\(openssl rand -hex 24\)/);
    expect(installer).toMatch(/PGRST_JWT_SECRET=\$\(openssl rand -hex 32\)/);
    // The service key is a real HS256 service_role JWT minted in-process.
    expect(installer).toMatch(/mint_service_role_jwt/);
    expect(installer).toMatch(/SECRETVAULT_SUPABASE_SERVICE_KEY=\$\(mint_service_role_jwt/);
  });

  it("writes bundled credentials into .env under a bundled section", () => {
    expect(installer).toMatch(/POSTGRES_DB=%s.*POSTGRES_DB/);
    expect(installer).toMatch(/POSTGRES_PASSWORD=%s.*POSTGRES_PASSWORD/);
    expect(installer).toMatch(/PGRST_JWT_SECRET=%s.*PGRST_JWT_SECRET/);
  });

  it("mints an HS256 JWT carrying role=service_role against the JWT secret", () => {
    // The mint helper must produce the role claim PostgREST switches on.
    expect(installer).toMatch(/"role":"service_role"/);
    expect(installer).toMatch(/openssl dgst -sha256 -mac HMAC/);
  });

  it("keeps .env restricted to 0600", () => {
    expect(installer).toMatch(/umask 077/);
    expect(installer).toMatch(/chmod 600 "\$ENV_FILE"/);
  });

  it("validates ports, booleans, and URLs before writing .env", () => {
    expect(installer).toMatch(/validate_port/);
    expect(installer).toMatch(/validate_boolean/);
    expect(installer).toMatch(/validate_url/);
  });

  it("verifies post-install health on /health/live and /health/ready", () => {
    expect(installer).toMatch(/\/health\/live/);
    expect(installer).toMatch(/\/health\/ready/);
  });

  it("wires external/Supabase answers into the exact .env keys the app reads", () => {
    // Regression: the prompts set SUPABASE_SERVICE_KEY but the .env writer
    // read SECRETVAULT_SUPABASE_SERVICE_KEY, so external installs wrote an
    // empty service key. prompt_password must also keep its newline off
    // stdout, or every captured value gains a leading newline.
    expect(installer).toMatch(/SECRETVAULT_SUPABASE_SERVICE_KEY=\$\(prompt_password "Supabase Service Role Key" "\$EXISTING_SUPABASE_SERVICE_KEY"\)/);
    expect(installer).not.toMatch(/^\s*SUPABASE_SERVICE_KEY=/m);
    expect(installer).toMatch(/echo "" >&2/);
    // The app mints per-request tenant tokens with the raw JWT secret, so
    // external modes must prompt for it (defaulting to the existing value)
    // and every mode must write it.
    expect(installer.match(/SECRETVAULT_PGRST_JWT_SECRET=\$\(prompt_password "PostgREST JWT Secret" "\$EXISTING_PGRST_JWT_SECRET"\)/g)).toHaveLength(2);
    expect(installer).toMatch(/printf "SECRETVAULT_PGRST_JWT_SECRET=%s/);
  });

  it("preserves backwards compatibility: existing-config fast path detects bundled mode", () => {
    // Re-running against an existing bundled .env must reload the bundled overlay,
    // using the one shared detection rule (blank POSTGRES_PASSWORD= from
    // .env.example must NOT count as bundled).
    expect(installer).toMatch(/sv_env_is_bundled "\$ENV_FILE"/);
    expect(deployCommon).toMatch(/sv_env_is_bundled\(\)/);
    expect(deployCommon).toMatch(/sv_env_value "\$file" POSTGRES_PASSWORD/);
    expect(deployCommon).toMatch(/sv_env_value "\$file" PGRST_JWT_SECRET/);
    expect(installer).toMatch(/COMPOSE_FILES\+=\(-f docker-compose\.bundled\.yml\)/);
  });

  it("preserves existing bundled secrets when re-running to reconfigure", () => {
    // The existing Postgres volume keeps the passwords it was initialized
    // with; regenerating on reconfigure would strand the stack. Existing
    // .env values are reused and only missing ones are generated.
    expect(installer).toMatch(/POSTGRES_PASSWORD="\$\(sv_env_value "\$ENV_FILE" POSTGRES_PASSWORD \|\| true\)"/);
    expect(installer).toMatch(/PGRST_JWT_SECRET="\$\(sv_env_value "\$ENV_FILE" PGRST_JWT_SECRET \|\| true\)"/);
    expect(installer).toMatch(/SV_AUTHENTICATOR_PASSWORD="\$\(sv_authenticator_password/);
  });

  it("reconfigures an existing .env in place (backup, changed keys only, atomic rename)", () => {
    // Regenerating .env from a key list dropped unknown keys, comments,
    // TLS CA settings, and PORT. Existing files are edited in place via
    // the shared helper, and a key-file reference counts as an existing
    // master key (never generate a SECRETVAULT_MASTER_KEY next to it).
    expect(installer).toMatch(/ENV_EXISTED=true/);
    expect(installer).toMatch(/sv_env_apply "\$ENV_FILE" "\$ENV_TMP"/);
    expect(installer).toMatch(/sv_env_backup "\$ENV_FILE"/);
    expect(installer).toMatch(/EXISTING_MASTER_KEY_FILE/);
    expect(installer).toMatch(/MASTER_KEY_FILE/);
    expect(deployCommon).toMatch(/sv_env_apply\(\)/);
    expect(deployCommon).toMatch(/sv_env_backup\(\)/);
  });

  it("uses the same image for migrate as for the app and passes the migrations baseline", () => {
    const migrateBlock = bundled.split(/^  migrate:/m).pop()!.split(/^  postgrest:/m).shift()!;
    expect(migrateBlock).toMatch(/image:.*\$\{SECRETVAULT_IMAGE:-secretvault-mcp:latest\}/);
    expect(migrateBlock).toMatch(/SECRETVAULT_MIGRATIONS_BASELINE:/);
    // The runtime app must carry no usable direct database URL: the overlay
    // blanks the base environment value and keeps the app off backend.
    const appBlock = bundled.split(/^  secretvault-mcp:/m).pop()!;
    expect(appBlock).toMatch(/SECRETVAULT_DATABASE_URL:\s*""/);
  });
});

// #95 verification: the test file itself is the contract surface. Guard it.
describe("#95 bundled installer — verification surface exists", () => {
  it("the bundled assets directory exists alongside the overlay", () => {
    expect(existsSync(resolve(repoRoot, "bundled", "postgres-init.sql"))).toBe(true);
    expect(existsSync(resolve(repoRoot, "bundled", "postgrest-proxy.conf"))).toBe(true);
    expect(existsSync(resolve(repoRoot, "docker-compose.bundled.yml"))).toBe(true);
  });
});

// #95 end-to-end dry-run: render the merged Compose configuration the installer
// actually loads and assert every bundled service is present and the file set
// is mutually valid. This is `docker compose config` (no containers started),
// so it stays within the repo's "do not spin up Docker" testing convention
// while still exercising the real merge the operator gets at deploy time. The
// test is skipped when the Docker CLI is unavailable (minimal/CI-less envs).
const hasDockerCompose = (() => {
  try {
    execFileSync("docker", ["compose", "version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

describe.skipIf(!hasDockerCompose)("#95 bundled installer — docker compose config dry-run", () => {
  const envFile = resolve(repoRoot, ".env");
  const composeFiles = ["-f", "docker-compose.yml", "-f", "docker-compose.bundled.yml"];
  // Compose resolves ${...} interpolation from `.env` at config time, so a
  // throwaway `.env` must exist with the required variables.
  const requiredEnv = {
    SECRETVAULT_MASTER_KEY: "0".repeat(64),
    SECRETVAULT_SUPABASE_URL: "http://postgrest-proxy:8000",
    SECRETVAULT_SUPABASE_SERVICE_KEY: "dry-run-service-key",
    SECRETVAULT_DATABASE_URL: "postgresql://secretvault:dryrun@postgres:5432/secretvault",
    SECRETVAULT_DATABASE_SSL: "false",
    SECRETVAULT_UI_PASSWORD: "dryrun",
    SECRETVAULT_ALLOWED_ORIGINS: "http://localhost:3004",
    POSTGRES_DB: "secretvault",
    POSTGRES_USER: "secretvault",
    POSTGRES_PASSWORD: "dryrun",
    PGRST_JWT_SECRET: "dry-run-jwt-secret",
    SECRETVAULT_PGRST_JWT_SECRET: "dry-run-jwt-secret",
    SV_AUTHENTICATOR_PASSWORD: "dry-run-authenticator",
  };

  let rendered = "";

  it("renders the merged bundled configuration without error", () => {
    const hadEnv = existsSync(envFile);
    if (!hadEnv) {
      const lines = Object.entries(requiredEnv).map(([k, v]) => `${k}=${v}\n`);
      writeFileSync(envFile, lines.join(""));
    }
    try {
      rendered = execFileSync("docker", ["compose", ...composeFiles, "config"], {
        encoding: "utf8",
        cwd: repoRoot,
        env: { ...process.env, ...requiredEnv },
      });
    } finally {
      if (!hadEnv && existsSync(envFile)) {
        unlinkSync(envFile);
      }
    }
    // Non-empty rendered config means Compose accepted both overlays together.
    expect(rendered.length).toBeGreaterThan(0);
  });

  it("includes every bundled service", () => {
    // `config` re-emits services with their original keys.
    for (const svc of ["postgres:", "migrate:", "postgrest:", "postgrest-proxy:", "secretvault-mcp:"]) {
      // Match as a top-level-ish service key (two-space indent under services:).
      expect(rendered).toMatch(new RegExp(`^  ${svc}`, "m"));
    }
  });

  it("wires the app at the bundled postgrest-proxy URL", () => {
    expect(rendered).toMatch(/SECRETVAULT_SUPABASE_URL:\s*http:\/\/postgrest-proxy:8000/);
    // SV-AUD-013: the runtime app carries the raw JWT secret to mint per-request
    // tenant tokens, and the network split (frontend vs backend) is declared so
    // only PostgREST + migrate can reach postgres.
    expect(rendered).toMatch(/SECRETVAULT_PGRST_JWT_SECRET:/);
    expect(rendered).toMatch(/name:\s*secretvault_backend/);
    expect(rendered).toMatch(/name:\s*secretvault_frontend/);
  });

  it("blanks database/bootstrap credential values for the app container (bundled)", () => {
    const appBlock = rendered
      .split(/^  secretvault-mcp:\n/m)[1]
      ?.split(/\n  [a-z][a-z0-9-]*:\n/m)[0] ?? "";
    // env_file still loads .env, so the keys appear — but the bundled
    // overlay blanks their values for the app service only.
    expect(appBlock).toMatch(/POSTGRES_PASSWORD:\s*""/);
    expect(appBlock).toMatch(/POSTGRES_USER:\s*""/);
    expect(appBlock).toMatch(/SV_AUTHENTICATOR_PASSWORD:\s*""/);
    expect(appBlock).toMatch(/SECRETVAULT_DATABASE_URL:\s*""/);
  });

  const stagedEnv = [
    `SECRETVAULT_MASTER_KEY=${"0".repeat(64)}`,
    "SECRETVAULT_SUPABASE_URL=http://postgrest-proxy:8000",
    "SECRETVAULT_SUPABASE_SERVICE_KEY=svc-key",
    "SECRETVAULT_DATABASE_URL=postgresql://secretvault:pgsecret@postgres:5432/secretvault",
    "SECRETVAULT_PGRST_JWT_SECRET=jwtsecret",
    "POSTGRES_DB=secretvault",
    "POSTGRES_USER=secretvault",
    "POSTGRES_PASSWORD=pgsecret",
    "PGRST_JWT_SECRET=jwtsecret",
    "SV_AUTHENTICATOR_PASSWORD=authsecret",
    "PORT=3199",
    "NODE_ENV=staging",
    "FUTURE_APP_SETTING=keepme",
    "",
  ].join("\n");

  function stagedConfig(files: string[]): Record<string, string> {
    const dir = mkdtempSync(resolve(tmpdir(), "sv-compose-env-"));
    try {
      copyFileSync(resolve(repoRoot, "docker-compose.yml"), resolve(dir, "docker-compose.yml"));
      copyFileSync(resolve(repoRoot, "docker-compose.bundled.yml"), resolve(dir, "docker-compose.bundled.yml"));
      mkdirSync(resolve(dir, "bundled"));
      copyFileSync(resolve(repoRoot, "bundled/postgrest-proxy.conf"), resolve(dir, "bundled/postgrest-proxy.conf"));
      writeFileSync(resolve(dir, "bundled/postgres-init.rendered.sql"), "");
      writeFileSync(resolve(dir, ".env"), stagedEnv);
      const env = { ...process.env };
      delete env.PORT;
      delete env.NODE_ENV;
      const out = execFileSync(
        "docker",
        ["compose", ...files.flatMap((f) => ["-f", f]), "config", "--format", "json"],
        { cwd: dir, encoding: "utf8", env },
      );
      return JSON.parse(out).services["secretvault-mcp"].environment as Record<string, string>;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("bundled: PORT/NODE_ENV/future settings reach the app, DB credentials are blanked", () => {
    const environment = stagedConfig(["docker-compose.yml", "docker-compose.bundled.yml"]);
    expect(environment.PORT).toBe("3199");
    expect(environment.NODE_ENV).toBe("staging");
    expect(environment.FUTURE_APP_SETTING).toBe("keepme");
    expect(environment.POSTGRES_PASSWORD).toBe("");
    expect(environment.POSTGRES_USER).toBe("");
    expect(environment.SV_AUTHENTICATOR_PASSWORD).toBe("");
    expect(environment.SECRETVAULT_DATABASE_URL).toBe("");
    expect(environment.SECRETVAULT_MASTER_KEY).toBe("0".repeat(64));
    expect(environment.SECRETVAULT_SUPABASE_URL).toBe("http://postgrest-proxy:8000");
  });

  it("external: the app keeps the full .env, including the direct DB URL", () => {
    const environment = stagedConfig(["docker-compose.yml"]);
    expect(environment.PORT).toBe("3199");
    expect(environment.NODE_ENV).toBe("staging");
    expect(environment.FUTURE_APP_SETTING).toBe("keepme");
    expect(environment.SECRETVAULT_DATABASE_URL).toBe(
      "postgresql://secretvault:pgsecret@postgres:5432/secretvault",
    );
    expect(environment.POSTGRES_PASSWORD).toBe("pgsecret");
  });
});
