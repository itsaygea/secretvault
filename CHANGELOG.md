# Changelog

## 0.3.0 - 2027-01-02

- Unify `secretvault update` into one command that updates whatever is
  installed: it detects a client install and/or a source-checkout server,
  updates the server first via the existing `upgrade-server.sh` (keeping
  the latest-release and no-downgrade rules), then the client. With no
  arguments at a terminal it shows detected installs with from/to versions
  and lets you confirm, pick another install, or type a server folder;
  scripts/AI use `--component auto|server|client|both`, `--version`,
  `--check`, `--dry-run`, `--yes`, and `--server-dir`, and a non-TTY run
  without `--yes` changes nothing. Server-only hosts get a small marked
  `secretvault update` shim from the server installer/upgrader (never
  overwriting a foreign command); unreadable installs are reported with a
  sudo hint instead of as absent, and registry-image (dist) servers are
  detected and pointed at the registry-image procedure.
  ([PR #33](https://github.com/itsaygea/secretvault/pull/33))

## 0.2.1 - 2027-01-02

- Fix shared rate limiting with atomic PostgreSQL-backed counters and
  cooldowns. Migration `031_rate_limit_service_role_policy.sql` adds the narrow
  service-role policy for the rate-limit table and the atomic cooldown update
  RPC. ([PR #27](https://github.com/itsaygea/secretvault/pull/27))
- Improve server install and upgrade flows with one-command curl upgrades and
  interactive install discovery; reconfigure `.env` with a timestamped backup
  while preserving comments and unknown settings; add `secretvault secret`
  list, create, rotate, and delete subcommands. ([PR #28](https://github.com/itsaygea/secretvault/pull/28))
- Default the server and client installers, the server upgrader, and the
  `secretvault update` auto-updater to the latest GitHub Release (resolved to
  its immutable commit) instead of `main`, failing closed when the installed
  commit is ahead of, diverged from, or cannot be compared with the release.
  ([PR #31](https://github.com/itsaygea/secretvault/pull/31))
