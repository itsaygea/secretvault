# Shared helpers for install-server.sh and upgrade-server.sh.
#
# Sourced by both scripts (see load_deploy_common in each). This file must
# stay free of top-level side effects: no `set` changes, no output, no exit.
# Functions never source/eval the env file (it holds credential material).

# Print the value of the last KEY= line of an env file, stripping one
# matching pair of surrounding single/double quotes and a trailing CR.
# Returns 1 when the file or key is absent. An empty value prints empty.
sv_env_value() {
  local file="$1" key="$2" line="" value=""
  [ -f "$file" ] || return 1
  line="$(awk -v wanted="${key}=" 'index($0, wanted) == 1 { line = $0 } END { print line }' "$file")"
  [ -n "$line" ] || return 1
  value="${line#*=}"
  value="${value%$'\r'}"
  if [ "${#value}" -ge 2 ]; then
    if [[ "$value" == \'*\' ]] || [[ "$value" == \"*\" ]]; then
      value="${value:1:${#value}-2}"
    fi
  fi
  printf '%s' "$value"
}

# The one bundled-mode detection rule: BOTH bundled credentials are present
# and non-empty. .env.example ships a blank POSTGRES_PASSWORD= line (and no
# PGRST_JWT_SECRET), which must not count as bundled.
sv_env_is_bundled() {
  local file="$1" pg_pw="" jwt_secret=""
  pg_pw="$(sv_env_value "$file" POSTGRES_PASSWORD || true)"
  jwt_secret="$(sv_env_value "$file" PGRST_JWT_SECRET || true)"
  [ -n "$pg_pw" ] && [ -n "$jwt_secret" ]
}

# Password stamped into the tracked template by pre-.env installers.
# Prints empty for a pristine placeholder template.
sv_stamped_authenticator_password() {
  local dir="$1" pw=""
  [ -f "$dir/bundled/postgres-init.sql" ] || return 0
  pw="$(sed -n "s/.*CREATE ROLE authenticator LOGIN PASSWORD '\([^']*\)'.*/\1/p" "$dir/bundled/postgres-init.sql" | head -n 1)"
  [ "$pw" = "__SV_AUTHENTICATOR_PASSWORD__" ] && pw=""
  printf '%s' "$pw"
}

# Authenticator password precedence: .env value first (written by every
# installer version), then the legacy stamped template. Prints empty when
# neither yields a real password.
sv_authenticator_password() {
  local dir="$1" env_file="${2:-$1/.env}" pw=""
  pw="$(sv_env_value "$env_file" SV_AUTHENTICATOR_PASSWORD || true)"
  if [ -z "$pw" ] || [ "$pw" = "__SV_AUTHENTICATOR_PASSWORD__" ]; then
    pw="$(sv_stamped_authenticator_password "$dir")"
  fi
  printf '%s' "$pw"
}

# Render <dir>/bundled/postgres-init.rendered.sql (untracked; the postgres
# container bind-mounts it on first boot) from the tracked template plus the
# authenticator password. Optional second arg supplies the password
# explicitly (fresh install); when empty/omitted it is recovered via
# sv_authenticator_password. Returns 1, writing nothing, when the template
# is missing or no real password is available; callers decide whether that
# is fatal (installer fast path) or a warning (updater).
sv_render_bundled_init() {
  local dir="$1" pw="${2:-}" content=""
  [ -f "$dir/bundled/postgres-init.sql" ] || return 1
  if [ -z "$pw" ]; then
    pw="$(sv_authenticator_password "$dir")"
  fi
  if [ -z "$pw" ] || [ "$pw" = "__SV_AUTHENTICATOR_PASSWORD__" ]; then
    return 1
  fi
  content="$(cat "$dir/bundled/postgres-init.sql")"
  content="${content//__SV_AUTHENTICATOR_PASSWORD__/$pw}"
  printf '%s' "$content" > "$dir/bundled/postgres-init.rendered.sql"
  # 0644: the postgres container user must read the bind mount (0600 made
  # first boot fail with "Permission denied").
  chmod 644 "$dir/bundled/postgres-init.rendered.sql"
}
