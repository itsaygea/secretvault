# SecretVault Upgrade Guide

This guide upgrades an existing SecretVault deployment to a newer source
revision or container image without changing the encryption master key or
deleting existing data.

## Before you upgrade

Host prerequisites for the automated updater: `git`, Docker with Compose,
`curl`, `tar`, `flock`, `awk`, and — for external, shared/HA, or Supabase
PostgreSQL only — `pg_dump` and `pg_dumpall` (prefer the same PostgreSQL major
version as the server). The updater checks for `pg_dump`/`pg_dumpall` before
doing any backup or checkout work and fails immediately if they are missing.
Bundled Compose installations dump from inside the postgres container and do
not need the host tools.

1. Schedule a short maintenance window. Database migrations run before the
   app accepts traffic: at container startup for external/dist deployments,
   and via the one-shot `migrate` service (run explicitly by the updater)
   for bundled deployments.
2. Back up both the database and the original `SECRETVAULT_MASTER_KEY`.
   Losing the master key makes encrypted secrets unrecoverable.

   ```bash
   # Run against the PostgreSQL database configured by your installation.
   pg_dump -h <db-host> -U <db-user> -d <db-name> -n secretvault \
     -F c -f secretvault_pre_upgrade_$(date +%F).dump
   cp .env .env.pre-upgrade.backup
   chmod 600 .env.pre-upgrade.backup
   ```

3. Do not generate a new master key during an application upgrade. Keep the
   existing `SECRETVAULT_MASTER_KEY` exactly as it is.

## Required configuration for the current server code

The current server code enforces tenant isolation through PostgREST. Before
starting the new container, add the raw JWT signing secret used by PostgREST:

```env
SECRETVAULT_PGRST_JWT_SECRET=<the-existing-postgrest-jwt-secret>
```

Use the existing secret; do not generate a replacement during the upgrade.

- Supabase Cloud: use the project's API JWT secret from its settings.
- Self-hosted PostgREST: use the value configured as `PGRST_JWT_SECRET`.
- Bundled Compose: use the per-install value already generated in `.env`.
- Shared or HA PostgreSQL: the database endpoint may be a LAN VIP or pooler;
  keep using the existing `SECRETVAULT_DATABASE_URL` and take the backup from
  that endpoint. The PostgREST JWT secret still comes from the Supabase/
  PostgREST configuration, not from PostgreSQL.

This is a server-side secret. Keep it in `.env` or a secret manager, never in
the repository, client configuration, browser code, or commit history.

Distribution (prebuilt-image) deployments additionally require **both** image
variables — the distribution Compose file refuses to start without them:

```env
SECRETVAULT_IMAGE=ghcr.io/itsaygea/secretvault:<published-image-tag>
SECRETVAULT_DIGEST=sha256:<digest-from-the-published-image>
```

## Source checkout upgrade

### One command everywhere: `secretvault update`

Wherever the `secretvault` command exists — a client install, a server
checkout with the built CLI, or a server-only host with the installer shim
at `~/.local/bin/secretvault` — this updates whatever is installed:
source-checkout server first (by calling `upgrade-server.sh`, which keeps
all server rules below), then the client. At a terminal with no arguments
it shows the detected server folder and client with current → target
versions and lets you confirm, pick another install, or type a server
folder. Scripts/AI use `--component auto|server|client|both`, `--version`,
`--check`, `--dry-run`, `--yes`, and `--server-dir`; with no terminal and
no `--yes` it changes nothing. An install that exists but cannot be read
is reported with a `sudo secretvault update` hint, never as absent.
Registry-image (dist) servers are detected and reported with the registry
procedure below instead of being updated here. See the
[CLI guide](cli.md#5-unified-updater-secretvault-update).

### Automated server updater

For a normal source-checkout deployment, use the checked-in updater. It resolves
the latest GitHub Release tag to an immutable 40-character commit, refuses tracked local edits, backs
up `.env`, the project tree, PostgreSQL schema data, and database globals, then
rebuilds the currently active Compose topology and verifies readiness. For
bundled deployments it runs the one-shot `migrate` service explicitly before
starting the app, rather than relying on Compose to re-run a completed one-shot:

```bash
cd /opt/secretvault
bash upgrade-server.sh --dry-run
bash upgrade-server.sh --yes
```

The updater detects bundled PostgreSQL, external PostgreSQL (including shared or
HA PostgreSQL), and the Caddy overlay. It never enables the bundled overlay for
an external database. Untracked files are preserved unless the requested Git
ref would overwrite one. Arbitrary tracked edits are refused; if a prior
rsync already placed the exact requested commit on disk, the updater adopts
the Git metadata without overwriting files. Backups (`.env`, project tree,
database, globals, and a `SHA256SUMS` manifest) are written beside the
deployment in a timestamped directory before any change on every path,
including when the deployment is already at the requested commit and is being
re-applied. The updater does not print `.env` or database values. Nothing on
disk (lock file, backup directory, `.env`, or checkout) is created before the
confirmation prompt; declining or pressing Ctrl-C leaves no trace.

For an older checkout that does not yet contain the updater, the piped form
below works directly against it. Preview first with `--dry-run` if you like:

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/upgrade-server.sh \
  | bash -s -- --dir /opt/secretvault --dry-run
```

For a fully pinned bootstrap, replace `main` in that URL with a verified
40-character commit and pass the same commit with `--ref <commit>`.

### One command for older checkouts (heal + upgrade)

An old bundled install — including one whose tracked
`bundled/postgres-init.sql` was stamped in place by a pre-render installer —
is fixed by the updater alone; there is no separate manual heal step.

Interactive (recommended at a terminal) — no arguments needed. The updater
detects real SecretVault installs in the current directory, the running
SecretVault containers' Compose working directory, and common locations such
as `/opt/secretvault` (ignoring unrelated Compose projects and reporting
unreadable locations as unreadable), shows each folder with its database mode
and current commit next to the target commit, and asks you to confirm the
preselected install, pick another by number, or type a path (re-prompting after
a mistyped or unreadable path) — then confirms the plan before changing
anything:

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/upgrade-server.sh | bash
```

Unattended (scripts, CI, AI assistants) — the same heal + upgrade in one
command with an explicit directory:

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/upgrade-server.sh \
  | bash -s -- --dir /opt/secretvault --yes
```

Either way the updater resolves the latest GitHub Release tag to its immutable
commit first (never falling back to `main` if lookup fails or is rate-limited;
installs already ahead of that release are left unchanged unless `--ref` is
given), fetches its shared helpers from that exact commit, backs everything up, preserves
the stamped authenticator password (into `.env` when missing), restores the
tracked template, renders the untracked init SQL, fast-forwards, and runs
bundled migrations explicitly. If the helper fetch fails or is incomplete,
the run stops with a clear error and changes nothing. The existing flags
(`--dir`, `--yes`, `--dry-run`, `--ref`) keep working as shown; prompts are
read from `/dev/tty` even though the script arrives on stdin, and with no
terminal and no `--yes` the updater exits clearly without changing anything.

Registry-image deployments are intentionally not handled by this source updater;
use the registry-image procedure below so the image digest remains explicit.
`secretvault update` detects them and prints that procedure instead.

On every successful install or upgrade the server installer/upgrader also
installs or refreshes the marked `secretvault update` shim at
`~/.local/bin/secretvault` (only when the file there is absent or carries
the SecretVault shim mark — a foreign command is left untouched), so
server-only hosts get the one-command updater too. An already-current
server gets the shim by re-running the upgrade (`bash upgrade-server.sh
--yes`), which re-applies the release and installs it.

From the directory containing the existing checkout:

```bash
git status --short
git fetch origin main
git pull --ff-only origin main
```

Review `.env` after the pull and confirm that the original master key,
database URL, Supabase credentials, and the new `SECRETVAULT_PGRST_JWT_SECRET`
are still present. Then rebuild and start the matching Compose mode.

Bundled local PostgreSQL (the default for new installs):

```bash
docker compose -f docker-compose.yml -f docker-compose.bundled.yml up -d --build
```

Existing external, shared, or HA PostgreSQL:

```bash
docker compose up -d --build
```

This external command is also the correct command for Supabase Cloud and
shared/HA PostgreSQL deployments. Do not use the bundled overlay unless this
installation owns the PostgreSQL container and its Compose volume.

Who runs the migrations depends on the topology. External, Supabase, and
registry-image (dist) deployments use the image entrypoint, which runs the
pending migrations before starting the server. Bundled deployments bypass
that entrypoint in the app container: the one-shot `migrate` service (same
image as the app) runs them, and PostgREST and the app gate on it via
`depends_on`. The automated updater runs that one-shot explicitly for
bundled upgrades, because Compose does not guarantee a completed one-shot
re-runs on `up`. For a manual bundled upgrade, do the same after rebuilding:

```bash
docker compose -f docker-compose.yml -f docker-compose.bundled.yml build
docker compose -f docker-compose.yml -f docker-compose.bundled.yml run --rm migrate
docker compose -f docker-compose.yml -f docker-compose.bundled.yml up -d
```

Do not run `docker compose down -v`; the `-v` option can delete the bundled
database volume.

After applying migrations the migration runner sends
`NOTIFY pgrst, 'reload schema'`, which tells PostgREST (self-hosted and
Supabase alike) to drop its cached schema. In bundled mode the explicit
`migrate` run sends the same notification, so an already-running PostgREST
picks up new tables/RPCs without a restart. Without that reload, a newly added
RPC or table returns 404 until PostgREST restarts. If you still see a 404 for
a just-migrated RPC on an external deployment, reload manually with
`SELECT pg_notify('pgrst', 'reload schema');` against the database, restart
the PostgREST service, or use the Supabase Dashboard reload button.

Bundled installs created by older installers have the per-install
authenticator password stamped into the tracked
`bundled/postgres-init.sql`. The updater preserves that password (it is also
in `.env` as `SV_AUTHENTICATOR_PASSWORD`), renders the untracked
`bundled/postgres-init.rendered.sql` the overlay actually mounts, restores the
tracked template, and then upgrades normally — no password is lost and no
manual Git cleanup is needed.

## Registry-image upgrade

If the deployment uses `docker-compose.dist.yml`, update the image reference to
the desired published image tag and preferably its immutable digest, then run:

```bash
docker compose -f docker-compose.yml -f docker-compose.dist.yml pull
docker compose -f docker-compose.yml -f docker-compose.dist.yml up -d
```

The image contains the migration files and runs them through the same startup
entrypoint (or, with the bundled overlay, through the one-shot `migrate`
service using this same pinned image). Keep the existing `.env` beside the
Compose files.

## Migration history and older installations

The current migration history includes these forward-only migrations:

- `024_reinstate_tenant_isolation.sql` removes the broad service-role policies
  restored by migration 023 and restores the database tenant boundary.
- `025_rate_limit_stable_buckets.sql` keeps account/IP rate-limit buckets and
  cooldowns stable across fixed-window boundaries.
- `026_proxy_access_tokens.sql` creates the digest-only short-lived proxy-token
  table.
- `027_atomic_session_epoch_bump.sql` adds the atomic session-revocation RPC.
- `028_pre_auth_lookup_functions.sql` keeps pre-authentication lookups narrow;
  it does not restore global table access to `client_applications` or proxy
  tokens.
- `029_revoke_residual_service_role_privileges.sql` removes residual
  non-DML privileges from `service_role` on tenant tables.
- `030_remove_proxy_service_role_policy.sql` removes the obsolete proxy-token
  bootstrap policy after direct service-role privileges are gone.
- `031_rate_limit_service_role_policy.sql` lets `service_role` use only
  `secretvault.rate_limit_buckets` (for pre-auth login rate limiting) and adds
  the atomic never-shorten `rate_limit_set_cooldown` RPC. Existing bundled
  installs pick it up from the one-shot `migrate` service on upgrade; the
  first-boot `postgres-init.sql` roles are unchanged.

If the installation already has `secretvault.schema_migrations`, leave
`SECRETVAULT_MIGRATIONS_BASELINE` unset. The runner will apply only migrations
that are missing and will stop on checksum drift.

If an old installation applied SQL manually and has no migration-history table,
set the baseline once to the last migration that was actually applied. For an
installation known to contain migrations 001 through 023:

```env
SECRETVAULT_MIGRATIONS_BASELINE=023_restore_service_role_grants
```

Remove the baseline setting after the first successful migration run (app
startup for external/dist deployments; the bundled overlay passes the `.env`
value through to the `migrate` one-shot). Do not use
`023_restore_service_role_grants` unless migrations 001–023 are already present
in the database; otherwise use the actual last applied migration. When unsure,
stop before starting the new container and verify the schema from a database
backup or with the database administrator.

## Verify the upgrade

Check that migrations completed and the readiness endpoint is healthy:

```bash
docker logs secretvault-mcp --tail 100
# Bundled mode: migrations run in the one-shot service, not the app container
docker compose -f docker-compose.yml -f docker-compose.bundled.yml logs migrate --tail 100
curl -fsS http://127.0.0.1:3004/health/ready
```

The logs should show the pending migrations being applied and the schema being
up to date (in bundled mode, in the `migrate` service logs). Confirm that the Web UI loads, an existing user can sign in, and a
known secret remains available. For a proxy client, issue a token through
`POST /v1/client/token` or use the current `@secretvault/client`; it will
exchange the linking key for short-lived proxy access tokens automatically.

Existing linking keys remain valid. Existing proxy integrations that still send
a linking key continue to work during the compatibility window, but new client
code should use the short-lived token exchange. No master-key rotation or
ciphertext re-encryption is required for this upgrade.

## Rollback caution

The migrations are forward-only. After `024` is applied, an old application
image that does not mint the internal tenant JWT may not be able to use the
database safely. If the new image fails after migrations begin, keep the
database backup, inspect the migration error, and prefer fixing forward. A
rollback to the old image should be paired with restoring the pre-upgrade
database backup rather than deleting migration history or editing applied SQL.
