# Shared helpers for install-server.sh and upgrade-server.sh.
#
# Sourced by both scripts (see load_deploy_common in each). This file must
# stay free of top-level side effects: no `set` changes, no output, no exit.
# Functions never source/eval the env file (it holds credential material).

# Print the value of the last KEY= line of an env file, stripping one
# matching pair of surrounding single/double quotes and a trailing CR.
# Returns 1 when the file or key is absent. An empty value prints empty.
# Key matching is the one rule shared by read/write/bundled/discovery:
# optional leading whitespace, optional `export `, then KEY=.
sv_env_value() {
  local file="$1" key="$2" line="" value="" found=false
  [ -f "$file" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)= ]] && [ "${BASH_REMATCH[2]}" = "$key" ]; then
      value="${line#*=}"
      value="${value%$'\r'}"
      if [ "${#value}" -ge 2 ]; then
        if [[ "$value" == \'*\' ]] || [[ "$value" == \"*\" ]]; then
          value="${value:1:${#value}-2}"
        fi
      fi
      found=true
    fi
  done < "$file"
  [ "$found" = true ] || return 1
  printf '%s' "$value"
}

# True when the last KEY= line's value opens a quote that never closes on
# the same line (a multiline quoted value): rewriting that line alone
# would orphan its continuation lines, so callers must refuse the change.
sv_env_value_is_multiline() {
  local file="$1" key="$2" line="" raw=""
  [ -f "$file" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)= ]] && [ "${BASH_REMATCH[2]}" = "$key" ]; then
      raw="${line#*=}"
      raw="${raw%$'\r'}"
    fi
  done < "$file"
  case "$raw" in
    \"*\")
      if [ "${#raw}" -ge 2 ] && [ "${raw: -1}" = '"' ] && [ "${raw: -2:1}" != '\' ]; then return 1; fi
      ;;
    \'*\')
      if [ "${#raw}" -ge 2 ] && [ "${raw: -1}" = "'" ]; then return 1; fi
      ;;
  esac
  case "$raw" in
    \"*|\'*) return 0 ;;
  esac
  return 1
}

# Literal replace of every $2 in $1 with $3, printed to stdout. Bash 5.2+
# pattern substitution (${x//pat/$rep}) treats '&' and '\' in the
# replacement specially, which corrupts passwords; this never interprets
# either needle or replacement.
sv_literal_replace() {
  local hay="$1" needle="$2" repl="$3" out="" pre=""
  [ -n "$needle" ] || { printf '%s' "$hay"; return 0; }
  while [[ "$hay" == *"$needle"* ]]; do
    pre="${hay%%"$needle"*}"
    out+="$pre$repl"
    hay="${hay#*"$needle"}"
  done
  printf '%s' "$out$hay"
}

# Quote a value for a single-quoted .env entry (same escaping the installer
# has always used); sv_env_apply uses it for rewritten/appended keys only.
sv_env_quote() {
  local val="$1" escaped=""
  escaped="${val//\'/\'\\\'\'}"
  printf "'%s'" "$escaped"
}

# Print a file's mode (e.g. 600), GNU or BSD stat. A symlink is refused:
# stat would report the link's own 0777 mode, which must never be copied
# onto the regular file that replaces the link.
sv_file_mode() {
  [ ! -L "$1" ] || return 1
  stat -c %a -- "$1" 2>/dev/null || stat -f %Lp -- "$1"
}

# Timestamped 0600 copy of an env file next to it; prints the backup path.
# Created under umask 077 so it is never world-readable, even briefly.
sv_env_backup() {
  local file="$1" backup=""
  backup="${file}.backup-$(date +%Y%m%dT%H%M%S)"
  [ -e "$backup" ] && backup="${backup}-$$"
  (umask 077; cp -- "$file" "$backup") || return 1
  chmod 600 "$backup" || { rm -f -- "$backup"; return 1; }
  printf '%s' "$backup"
}

# Rewrite $2 (a temp file in the same directory as $1) from $1, applying only
# the KEY=value pairs (raw values) whose value differs from the current one
# (or that are missing and non-empty). Every other line — comments, unknown
# keys, unchanged quoting — is copied verbatim; a missing changed key is
# appended. Callers rename $2 over $1 atomically (same directory), so a
# failure leaves $1 untouched.
sv_env_apply() {
  local file="$1" tmp="$2"
  shift 2
  local -a changed_keys=() changed_vals=()
  local pair="" key="" val="" cur="" present=false line="" lkey="" replaced=false
  local i=0
  local -A seen=()
  for pair in "$@"; do
    key="${pair%%=*}"
    val="${pair#*=}"
    present=false
    cur=""
    if cur="$(sv_env_value "$file" "$key")"; then present=true; fi
    if [ "$present" = true ] && [ "$cur" = "$val" ]; then continue; fi
    if [ "$present" = false ] && [ -z "$val" ]; then continue; fi
    if [ "$present" = true ] && sv_env_value_is_multiline "$file" "$key"; then
      echo "sv_env_apply: refusing to change $key: its existing value is multiline; shorten it to one line in .env, then re-run." >&2
      return 1
    fi
    case "$val" in
      *\'*|*\\|*$'\n'*)
        echo "sv_env_apply: refusing to write $key: values containing a single quote, ending in a backslash, or spanning lines cannot be quoted for Docker Compose; choose a different value." >&2
        return 1
        ;;
    esac
    changed_keys+=("$key")
    changed_vals+=("$val")
  done
  while IFS= read -r line || [ -n "$line" ]; do
    lkey=""
    replaced=false
    if [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)= ]]; then
      lkey="${BASH_REMATCH[2]}"
    fi
    if [ -n "$lkey" ]; then
      for ((i = 0; i < ${#changed_keys[@]}; i++)); do
        if [ "${changed_keys[$i]}" = "$lkey" ]; then
          printf '%s=%s\n' "$lkey" "$(sv_env_quote "${changed_vals[$i]}")" >> "$tmp" || return 1
          seen["$lkey"]=true
          replaced=true
          break
        fi
      done
    fi
    if [ "$replaced" = false ]; then
      printf '%s\n' "$line" >> "$tmp" || return 1
    fi
  done < "$file"
  for ((i = 0; i < ${#changed_keys[@]}; i++)); do
    if [ -z "${seen[${changed_keys[$i]}]:-}" ]; then
      printf '%s=%s\n' "${changed_keys[$i]}" "$(sv_env_quote "${changed_vals[$i]}")" >> "$tmp" || return 1
    fi
  done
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
  content="$(sv_literal_replace "$content" "__SV_AUTHENTICATOR_PASSWORD__" "$pw")"
  printf '%s' "$content" > "$dir/bundled/postgres-init.rendered.sql"
  # 0644: the postgres container user must read the bind mount (0600 made
  # first boot fail with "Permission denied").
  chmod 644 "$dir/bundled/postgres-init.rendered.sql"
}

# Print the server-only `secretvault` shim for the checkout at $1. The shim
# carries the `secretvault-server-shim:` marker line; installers/upgraders
# replace only files bearing that mark and never overwrite a foreign command.
# It translates the unified `secretvault update` flags onto this checkout's
# upgrade-server.sh (--component/--check/--version/--server-dir), defaulting
# --dir to the install for scripted runs and leaving interactive runs to the
# upgrader's own install picker.
sv_server_shim_content() {
  local dir="$1" quoted=""
  quoted="$(printf '%q' "$dir")"
  cat <<EOF
#!/usr/bin/env bash
# secretvault-server-shim:1
# Auto-generated by the SecretVault server installer/upgrader. SecretVault
# updaters may replace this file; removing the mark above protects your own.
set -eu
SERVER_DIR=$quoted
_check_component() {
  case "\$1" in
    server|auto|both) ;;
    client) echo "Error: no client install on this server-only host; install it with install-client.sh." >&2; exit 1 ;;
    *) echo "Error: --component must be auto, server, client, or both." >&2; exit 1 ;;
  esac
}
_version_ref() {
  local v="\$1" ls_out="" sha=""
  case "\$v" in *[!A-Za-z0-9._-]*|'') echo "Error: invalid --version '\$v'." >&2; exit 1 ;; esac
  if [[ "\$v" =~ ^[0-9a-fA-F]{40}\$ ]]; then
    printf '%s' "\$v" | tr '[:upper:]' '[:lower:]'; return 0
  fi
  ls_out="\$(GIT_TERMINAL_PROMPT=0 git ls-remote https://github.com/itsaygea/secretvault.git "refs/tags/\$v" "refs/tags/\$v^{}" 2>/dev/null || true)"
  sha="\$(printf '%s\\n' "\$ls_out" | awk -v ref="refs/tags/\$v^{}" '\$2 == ref { print \$1; exit }')"
  [ -n "\$sha" ] || sha="\$(printf '%s\\n' "\$ls_out" | awk -v ref="refs/tags/\$v" '\$2 == ref { print \$1; exit }')"
  [[ "\$sha" =~ ^[0-9a-fA-F]{40}\$ ]] || { echo "Error: could not resolve release tag '\$v' to a commit SHA." >&2; exit 1; }
  printf '%s' "\$sha" | tr '[:upper:]' '[:lower:]'
}
case "\${1:-}" in
  update|upgrade) shift ;;
  --help|-h)
    echo "SecretVault server install at \$SERVER_DIR"
    echo "Run 'secretvault update' to update the server."
    echo "Install the client with install-client.sh for developer commands."
    exit 0 ;;
  --version|-v)
    git -C "\$SERVER_DIR" rev-parse --short HEAD 2>/dev/null || echo "unknown"
    exit 0 ;;
  *)
    echo "SecretVault server-only install: run 'secretvault update' to update the server." >&2
    echo "For client commands, install the client with install-client.sh." >&2
    exit 1 ;;
esac
out_args=()
need_default_dir=false
dir_given=false
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --component) [ "\$#" -ge 2 ] || { echo "Error: --component requires auto|server|client|both." >&2; exit 1; }; _check_component "\$2"; shift 2 ;;
    --component=*) _check_component "\${1#*=}"; shift ;;
    --check) out_args+=(--dry-run); need_default_dir=true; shift ;;
    --dry-run) out_args+=(--dry-run); need_default_dir=true; shift ;;
    --yes) out_args+=(--yes); need_default_dir=true; shift ;;
    --server-dir) [ "\$#" -ge 2 ] || { echo "Error: --server-dir requires a path." >&2; exit 1; }; out_args+=(--dir "\$2"); dir_given=true; shift 2 ;;
    --server-dir=*) out_args+=(--dir "\${1#*=}"); dir_given=true; shift ;;
    --version) [ "\$#" -ge 2 ] || { echo "Error: --version requires a commit SHA or release tag." >&2; exit 1; }; out_args+=(--ref "\$(_version_ref "\$2")"); shift 2 ;;
    --version=*) out_args+=(--ref "\$(_version_ref "\${1#*=}")"); shift ;;
    --help|-h) exec bash "\$SERVER_DIR/upgrade-server.sh" --help ;;
    *) out_args+=("\$1"); shift ;;
  esac
done
if [ "\$need_default_dir" = true ] && [ "\$dir_given" = false ]; then
  out_args+=(--dir "\$SERVER_DIR")
fi
if [ "\${#out_args[@]}" -gt 0 ]; then
  exec bash "\$SERVER_DIR/upgrade-server.sh" "\${out_args[@]}"
else
  exec bash "\$SERVER_DIR/upgrade-server.sh"
fi
EOF
}

# Install/update the marked shim at ~/.local/bin/secretvault for the server
# checkout at $1, unless a command we did not write is already there.
# Returns 0 when installed or deliberately skipped (a note is printed);
# returns 1 only when writing failed, so callers can warn without failing
# an otherwise successful install/upgrade.
sv_install_server_shim() {
  local server_dir="$1" canon="" bin_dir="" target="" tmp="" existing="" home_owner=""
  [ -n "${HOME:-}" ] || { echo "Note: HOME is not set; skipping the 'secretvault update' shim." >&2; return 0; }
  # As root against another user's existing HOME, mkdir below would create a
  # root-owned ~/.local (0700 under a strict umask) and lock that user out.
  if [ "$(id -u 2>/dev/null)" = "0" ] && [ -e "$HOME" ]; then
    home_owner="$(stat -c %u -- "$HOME" 2>/dev/null || stat -f %u -- "$HOME" 2>/dev/null || true)"
    if [ -n "$home_owner" ] && [ "$home_owner" != "0" ]; then
      echo "Note: running as root but HOME ($HOME) is owned by another user; skipping the 'secretvault update' shim." >&2
      return 0
    fi
  fi
  canon="$(cd -- "$server_dir" 2>/dev/null && pwd -P || printf '%s' "$server_dir")"
  bin_dir="$HOME/.local/bin"
  target="$bin_dir/secretvault"
  # Never shadow a client CLI installed outside ~/.local/bin: when any other
  # 'secretvault' is already on PATH, do not create the shim at all.
  existing="$(command -v secretvault 2>/dev/null || true)"
  if [ -n "$existing" ] && [ "$existing" != "$target" ] && ! { [ -e "$target" ] && [ "$existing" -ef "$target" ]; }; then
    echo "Note: an existing 'secretvault' command was found at $existing; skipping the server shim so it is not shadowed."
    return 0
  fi
  if [ -e "$target" ] || [ -L "$target" ]; then
    if ! grep -q '^# secretvault-server-shim:' "$target" 2>/dev/null; then
      echo "Note: existing command '$target' was not written by SecretVault; leaving it untouched."
      return 0
    fi
  fi
  mkdir -p "$bin_dir" || return 1
  tmp="$(mktemp "$bin_dir/.secretvault-shim.XXXXXX")" || return 1
  sv_server_shim_content "$canon" > "$tmp" || { rm -f "$tmp"; return 1; }
  chmod 755 "$tmp" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$target" || { rm -f "$tmp"; return 1; }
  echo "✓ 'secretvault update' shim installed at $target (server: $canon)"
}
