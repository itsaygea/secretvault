# Changelog

## Unreleased

- Fix shared rate limiting with atomic PostgreSQL-backed counters and
  cooldowns. Migration `031_rate_limit_service_role_policy.sql` adds the narrow
  service-role policy for the rate-limit table and the atomic cooldown update
  RPC. ([PR #27](https://github.com/itsaygea/secretvault/pull/27))
- Improve server install and upgrade flows with one-command curl upgrades and
  interactive install discovery; reconfigure `.env` with a timestamped backup
  while preserving comments and unknown settings; add `secretvault secret`
  list, create, rotate, and delete subcommands. ([PR #28](https://github.com/itsaygea/secretvault/pull/28))
