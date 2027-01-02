#!/usr/bin/env bash

# ==============================================================================
# SecretVault Server Installer & Deployment Setup Script
# Supports 1-line execution:
# curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-server.sh | bash
#
# Supply-chain hardening (SV-AUD-012): without --ref or SECRETVAULT_RELEASE_TAG,
# this resolves the latest GitHub Release tag to its 40-char commit SHA and
# refuses to fall back to `main` if lookup fails or is rate-limited.
# For an explicit commit, pass --ref <40-char commit SHA> or export
# SECRETVAULT_RELEASE_TAG=<40-char commit SHA>. Requires git.
#
# Offers a 1-click bundled backend (local postgres:16-alpine + PostgREST, zero
# external infrastructure) alongside the existing external-PostgreSQL and
# Supabase Cloud options.
# ==============================================================================

set -euo pipefail

# Locate this script for helper lookup. Empty when piped (curl | bash), where
# BASH_SOURCE does not name a real file.
SV_SCRIPT_PATH="${BASH_SOURCE[0]:-}"
case "$SV_SCRIPT_PATH" in
  /*) ;;
  */*)
    _sv_dir="$(cd -- "$(dirname -- "$SV_SCRIPT_PATH")" 2>/dev/null && pwd)" || _sv_dir=""
    if [ -n "${_sv_dir:-}" ]; then SV_SCRIPT_PATH="$_sv_dir/$(basename -- "$SV_SCRIPT_PATH")"; else SV_SCRIPT_PATH=""; fi
    ;;
  *)
    if [ -n "$SV_SCRIPT_PATH" ] && [ -f "$PWD/$SV_SCRIPT_PATH" ]; then SV_SCRIPT_PATH="$PWD/$SV_SCRIPT_PATH"; else SV_SCRIPT_PATH=""; fi
    ;;
esac
unset _sv_dir

# Load scripts/deploy-common.sh, shared with upgrade-server.sh. A local copy
# is trusted only when this script is a file in its own clean Git checkout and
# the helper is tracked, unmodified, in that same checkout. Piped runs and
# copied scripts always fetch the helper from the resolved commit ($2), never
# from the caller's current directory or a mutable branch. Callers pass the
# checkout's actual commit (or the pinned release ref), so helper and installer
# agree. A failed or partial fetch returns 1 before anything is sourced.
# SECRETVAULT_RAW_BASE_URL overrides the raw-content base (mirrors/tests).
load_deploy_common() {
  local checkout_dir="${1:-$PWD}" ref="${2:-main}" dir="" tmp="" top="" top_real="" dir_real=""
  local raw_base="${SECRETVAULT_RAW_BASE_URL:-https://raw.githubusercontent.com/itsaygea/secretvault}"
  # A local helper is trusted only when this script is a real file inside its
  # own clean Git checkout and the helper is tracked, unmodified, in that same
  # checkout. Piped runs (and copied scripts) always fetch the helper from the
  # resolved release commit.
  if [ -n "$SV_SCRIPT_PATH" ] && [ -f "$SV_SCRIPT_PATH" ] && [ ! -L "$SV_SCRIPT_PATH" ]; then
    dir="$(dirname -- "$SV_SCRIPT_PATH")"
    if [ -f "$dir/scripts/deploy-common.sh" ] && [ ! -L "$dir/scripts/deploy-common.sh" ]; then
      top="$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null || true)"
      if [ -n "$top" ] && [ -d "$top" ]; then
        top_real="$(cd -- "$top" 2>/dev/null && pwd -P || true)"
        dir_real="$(cd -- "$dir" 2>/dev/null && pwd -P || true)"
        local script_name=""
        script_name="$(basename -- "$SV_SCRIPT_PATH")"
        if [ -n "$top_real" ] && [ "$top_real" = "$dir_real" ] && \
           git -C "$dir" rev-parse --verify HEAD >/dev/null 2>&1 && \
           git -C "$dir" ls-files --error-unmatch -- "$script_name" scripts/deploy-common.sh >/dev/null 2>&1 && \
           git -C "$dir" diff --quiet HEAD -- "$script_name" scripts/deploy-common.sh 2>/dev/null; then
          . "$dir/scripts/deploy-common.sh"
          return 0
        fi
      fi
    fi
  fi
  case "$ref" in *[!A-Za-z0-9._/-]*|*..*|/*|-*) return 1 ;; esac
  command -v curl >/dev/null 2>&1 || return 1
  tmp="$(mktemp)" || return 1
  curl -fsSL "${raw_base}/${ref}/scripts/deploy-common.sh" -o "$tmp" || { rm -f "$tmp"; return 1; }
  if ! bash -n "$tmp" 2>/dev/null || [ ! -s "$tmp" ] || \
     ! grep -q '^sv_env_value()' "$tmp" || ! grep -q '^sv_env_is_bundled()' "$tmp" || \
     ! grep -q '^sv_render_bundled_init()' "$tmp"; then
    echo -e "${RED}Error: fetched scripts/deploy-common.sh at ref '${ref}' is missing or incomplete; refusing to continue.${RESET}" >&2
    rm -f "$tmp"
    return 1
  fi
  . "$tmp"
  rm -f "$tmp"
  return 0
}

main() {
  # NOTE: never `exec < /dev/tty` here. Under `curl | bash`, stdin is the
  # script pipe and bash may not have buffered it all yet; replacing fd 0
  # would discard/hang on the unread remainder. Every prompt below reads
  # /dev/tty explicitly instead, which is safe in both invocation forms.

  # ANSI Color Definitions
  BOLD="\033[1m"
  GREEN="\033[1;32m"
  CYAN="\033[1;36m"
  YELLOW="\033[1;33m"
  RED="\033[1;31m"
  RESET="\033[0m"

  VERSION="v0.2.1"

  # Print Section Banner
  banner() {
    echo -e "${CYAN}"
    echo "════════════════════════════════════════════════════════════════════════"
    echo "       🔒 SecretVault Server Installer & Deployment Wizard (${VERSION})  "
    echo "════════════════════════════════════════════════════════════════════════"
    echo -e "${RESET}"
  }

  if [ -n "${SECRETVAULT_TARBALL_SHA256+x}" ]; then
    echo -e "${RED}Error: SECRETVAULT_TARBALL_SHA256 is not supported (tarball installs were removed); use --ref <40-char-commit-sha> with git instead.${RESET}" >&2
    exit 1
  fi

  CLI_REF=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --ref)
        [ "$#" -ge 2 ] || { echo -e "${RED}Error: --ref requires a 40-character commit SHA.${RESET}" >&2; exit 1; }
        CLI_REF="$2"
        shift 2
        ;;
      --ref=*)
        CLI_REF="${1#--ref=}"
        [ -n "$CLI_REF" ] || { echo -e "${RED}Error: --ref requires a 40-character commit SHA.${RESET}" >&2; exit 1; }
        shift
        ;;
      --help|-h)
        echo "Usage: install-server.sh [--ref <40-char-commit-sha>]"
        exit 0
        ;;
      *)
        echo -e "${RED}Error: unknown option '$1' (use --help).${RESET}" >&2
        exit 1
        ;;
    esac
  done
  if [ -n "$CLI_REF" ]; then
    if [[ ! "$CLI_REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
      echo -e "${RED}Error: --ref must be an exact 40-character commit SHA; mutable refs are refused.${RESET}" >&2
      exit 1
    fi
    CLI_REF="$(printf '%s' "$CLI_REF" | tr '[:upper:]' '[:lower:]')"
  fi

# A value containing a single quote or ending in a backslash cannot be
# written to .env in a form Docker Compose can parse (verified against
# real docker compose), so refuse it at the prompt before anything is
# written. Helpers run under $() callers with set -e, so exit 1 aborts.
reject_unquotable_value() {
  case "$1" in
    *\'*|*\\)
      echo -e "${RED}Error: values containing a single quote (') or ending in a backslash cannot be written to .env safely for Docker Compose. Choose a different value. Aborting; no configuration was changed.${RESET}" >&2
      exit 1
      ;;
  esac
}

# Helper to read with default value (prints result to stdout, no eval).
# Optional third arg "0" skips the unquotable check for values that are
# URL-encoded before writing (DB user/password/name).
prompt_with_default() {
  local prompt="$1"
  local default_val="$2"
  local check_changed="${3:-1}"
  local input
  if [ -n "$default_val" ]; then
    read -rp "$(echo -e "${BOLD}${prompt}${RESET} [${YELLOW}${default_val}${RESET}]: ")" input < /dev/tty
  else
    read -rp "$(echo -e "${BOLD}${prompt}${RESET}: ")" input < /dev/tty
  fi
  input="${input:-$default_val}"
  # A kept (unchanged) value is never rejected: sv_env_apply leaves its
  # .env line verbatim, so a quote already there stays as-is.
  if [ "$check_changed" != "0" ] && [ "$input" != "$default_val" ]; then
    reject_unquotable_value "$input"
  fi
  echo "$input"
}

# Helper to read silent/hidden input (prints result to stdout, no eval).
# Optional second arg is the existing value kept when the user presses Enter.
# Optional third arg "0" skips the unquotable check (URL-encoded values).
prompt_password() {
  local prompt="$1"
  local default_val="${2:-}"
  local check_changed="${3:-1}"
  local input
  if [ -n "$default_val" ]; then
    read -srp "$(echo -e "${BOLD}${prompt}${RESET} [${YELLOW}keep current${RESET}]: ")" input < /dev/tty
  else
    read -srp "$(echo -e "${BOLD}${prompt}${RESET}: ")" input < /dev/tty
  fi
  # Newline goes to stderr: this function's stdout is captured by callers, so
  # an stdout newline here would become a leading newline in every value.
  echo "" >&2
  if [ -z "$input" ] && [ -n "$default_val" ]; then
    input="$default_val"
  fi
  if [ "$check_changed" != "0" ] && [ "$input" != "$default_val" ]; then
    reject_unquotable_value "$input"
  fi
  echo "$input"
}

# Percent-encode a string for safe use in URI components
url_encode() {
  local string="$1"
  local strlen=${#string}
  local encoded=""
  local pos c
  for ((pos = 0; pos < strlen; pos++)); do
    c="${string:$pos:1}"
    case "$c" in
      [-_.~a-zA-Z0-9]) encoded+="$c" ;;
      *) printf -v encoded '%s%%%02x' "$encoded" "'$c" ;;
    esac
  done
  printf '%s' "$encoded"
}

# Percent-decode a URI component (inverse of url_encode).
url_decode_component() {
  local encoded="$1"
  local decoded=""
  local index=0
  local char="" hex="" byte=""
  while [ "$index" -lt "${#encoded}" ]; do
    char="${encoded:index:1}"
    if [ "$char" = '%' ] && [ "$((index + 2))" -lt "${#encoded}" ]; then
      hex="${encoded:index+1:2}"
      if [[ "$hex" =~ ^[0-9a-fA-F]{2}$ ]]; then
        printf -v byte '%b' "\\x${hex}"
        decoded+="$byte"
        index=$((index + 3))
        continue
      fi
    fi
    decoded+="$char"
    index=$((index + 1))
  done
  printf '%s' "$decoded"
}

# Parse an existing postgres:// URL into EXISTING_DB_* defaults for reconfigure.
parse_existing_database_url() {
  local url="$1" rest="" authority="" path="" userinfo="" hostport=""
  EXISTING_DB_USER=""
  EXISTING_DB_PASS=""
  EXISTING_DB_HOST=""
  EXISTING_DB_PORT=""
  EXISTING_DB_NAME=""
  [[ "$url" =~ ^postgres(ql)?:// ]] || return 0
  rest="${url#*://}"
  rest="${rest%%\?*}"
  authority="${rest%%/*}"
  if [ "$authority" != "$rest" ]; then
    path="${rest#*/}"
    path="${path%%/*}"
  fi
  if [[ "$authority" == *@* ]]; then
    userinfo="${authority%@*}"
    hostport="${authority##*@}"
  else
    hostport="$authority"
  fi
  if [ -n "$userinfo" ]; then
    if [[ "$userinfo" == *:* ]]; then
      EXISTING_DB_USER="$(url_decode_component "${userinfo%%:*}")"
      EXISTING_DB_PASS="$(url_decode_component "${userinfo#*:}")"
    else
      EXISTING_DB_USER="$(url_decode_component "$userinfo")"
    fi
  fi
  if [[ "$hostport" == \[*\]:* ]]; then
    EXISTING_DB_HOST="${hostport%:*}"
    EXISTING_DB_PORT="${hostport##*:}"
  elif [[ "$hostport" == *:* ]]; then
    EXISTING_DB_HOST="${hostport%:*}"
    EXISTING_DB_PORT="${hostport##*:}"
  else
    EXISTING_DB_HOST="$hostport"
  fi
  EXISTING_DB_NAME="$(url_decode_component "$path")"
}

# Validate a numeric port is within 1-65535
validate_port() {
  local port="$1"
  case "$port" in
    ''|*[!0-9]*) return 1 ;;
    *) [ "$port" -ge 1 ] && [ "$port" -le 65535 ] ;;
  esac
}

# Validate a value is "true" or "false" (case-insensitive)
validate_boolean() {
  local val
  val=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  [ "$val" = "true" ] || [ "$val" = "false" ]
}

# Validate an HTTP(S) URL has a plausible scheme + host.
validate_url() {
  local url="$1"
  [[ "$url" =~ ^https?://[a-zA-Z0-9._-]+ ]]
}

# Generate a strong random alphanumeric secret (URL-safe, no padding).
# Uses openssl when available; falls back to /dev/urandom + base64.
generate_secret() {
  local bytes="${1:-24}"
  if command -v openssl &>/dev/null; then
    openssl rand -base64 "$bytes" | tr -d '=+/' | head -c "$((bytes * 2))"
  else
    head -c "$bytes" /dev/urandom | base64 | tr -d '=+/' | head -c "$((bytes * 2))"
  fi
}

# Mint an HS256 JWT carrying role=service_role, signed with the given secret.
# PostgREST accepts this as the SecretVault service key in bundled mode (the
# same convention ci/mint-jwt.mjs uses deterministically). Prints the JWT.
mint_service_role_jwt() {
  local secret="$1"
  local now exp iat
  # Fixed iat (2025-01-01) + far-future exp (2099-01-01) so the committed token
  # never expires during the install's lifetime, mirroring ci/mint-jwt.mjs.
  iat=1735689600
  exp=4070908800

  b64url() {
    # Strip padding, use URL-safe alphabet. Reads JSON from stdin.
    openssl base64 -A 2>/dev/null | tr '/+' '_-' | tr -d '='
  }

  local header payload signing_input sig
  header=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
  payload=$(printf '{"role":"service_role","iss":"secretvault-bundled","iat":%s,"exp":%s,"ref":"bundled"}' "$iat" "$exp" | b64url)
  signing_input="${header}.${payload}"
  sig=$(printf '%s' "$signing_input" | openssl dgst -sha256 -mac HMAC -macopt "key:${secret}" -binary 2>/dev/null | b64url)
  printf '%s.%s' "$signing_input" "$sig"
}

banner

# ------------------------------------------------------------------------------
# 1. Prerequisite Checks
# ------------------------------------------------------------------------------
echo -e "${BOLD}Checking system prerequisites...${RESET}"

if ! command -v docker &>/dev/null; then
  echo -e "${RED}Error: Docker is not installed or not in PATH.${RESET}" >&2
  exit 1
fi

# Array, not a string: "docker compose" must stay two words when expanded
# as "${DOCKER_COMPOSE_CMD[@]}"; a quoted single-word string is not found.
DOCKER_COMPOSE_CMD=()
if docker compose version &>/dev/null; then
  DOCKER_COMPOSE_CMD=(docker compose)
elif command -v docker-compose &>/dev/null; then
  DOCKER_COMPOSE_CMD=(docker-compose)
else
  echo -e "${RED}Error: Docker Compose (docker compose or docker-compose) is not installed.${RESET}" >&2
  exit 1
fi

if ! command -v openssl &>/dev/null; then
  echo -e "${RED}Error: OpenSSL is required for cryptographic key generation.${RESET}" >&2
  exit 1
fi

if ! command -v curl &>/dev/null; then
  echo -e "${RED}Error: curl is required for health check verification.${RESET}" >&2
  exit 1
fi

if ! command -v git &>/dev/null; then
  echo -e "${RED}Error: git is required to install SecretVault. Install git and re-run.${RESET}" >&2
  exit 1
fi

echo -e "${GREEN}✓ All prerequisites met (Docker, Docker Compose, OpenSSL, curl, git).${RESET}\n"

# ------------------------------------------------------------------------------
# 2. Repo Directory & Files Setup
# ------------------------------------------------------------------------------
REPO_URL="https://github.com/itsaygea/secretvault.git"
# Resolve the latest GitHub Release tag to its exact 40-character commit SHA.
# Uses git ls-remote (with ^{} peeling) so annotated tags resolve to commits.
resolve_latest_release() {
  local api_url="${SECRETVAULT_UPDATE_API_URL:-https://api.github.com/repos/itsaygea/secretvault/releases/latest}"
  local repo_url="$1"
  local proto='=https'
  case "$api_url" in
    https://*) ;;
    http://*) proto='=http' ;;
    *)
      echo -e "${RED}Error: unsupported release API URL '${api_url}'.${RESET}" >&2
      return 1
      ;;
  esac
  local resp="" code="" body="" tag="" ls_out="" sha="" err_file=""
  err_file="$(mktemp)" || return 1
  if ! resp="$(curl --silent --show-error --location --proto "$proto" --tlsv1.2 \
    --max-time 30 -H 'Accept: application/vnd.github+json' \
    -H 'User-Agent: secretvault-server-installer' -w $'\n%{http_code}' "$api_url" 2>"$err_file")"; then
    echo -e "${RED}Error: failed to look up the latest GitHub Release from ${api_url}: $(cat "$err_file" 2>/dev/null || true)${RESET}" >&2
    rm -f -- "$err_file"
    return 1
  fi
  rm -f -- "$err_file"
  code="${resp##*$'\n'}"
  body="${resp%$'\n'*}"
  if [ "$code" = "403" ] || [ "$code" = "429" ]; then
    echo -e "${RED}Error: GitHub API rate limit exceeded (HTTP ${code}) while looking up the latest release. Pass --ref <40-char-commit-sha> or retry later.${RESET}" >&2
    return 1
  fi
  if [ "$code" != "200" ]; then
    echo -e "${RED}Error: latest GitHub Release lookup failed (HTTP ${code}) from ${api_url}. Pass --ref <40-char-commit-sha> or retry later.${RESET}" >&2
    return 1
  fi
  tag="$(printf '%s' "$body" | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | head -n 1 | sed -E 's/.*"([^"]+)"$/\1/' || true)"
  if [ -z "$tag" ] || [[ ! "$tag" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo -e "${RED}Error: latest GitHub Release response did not contain a valid tag_name.${RESET}" >&2
    return 1
  fi
  ls_out="$(GIT_TERMINAL_PROMPT=0 git ls-remote --tags "$repo_url" "refs/tags/${tag}" "refs/tags/${tag}^{}" 2>/dev/null || true)"
  sha="$(printf '%s\n' "$ls_out" | awk -v ref="refs/tags/${tag}^{}" '$2 == ref { print $1; exit }')"
  [ -n "$sha" ] || sha="$(printf '%s\n' "$ls_out" | awk -v ref="refs/tags/${tag}" '$2 == ref { print $1; exit }')"
  if [[ ! "$sha" =~ ^[0-9a-fA-F]{40}$ ]]; then
    echo -e "${RED}Error: could not resolve release tag '${tag}' to a 40-character commit SHA.${RESET}" >&2
    return 1
  fi
  printf '%s' "$sha" | tr '[:upper:]' '[:lower:]'
}

# SV-AUD-012: resolve an immutable 40-char commit SHA from --ref,
# SECRETVAULT_RELEASE_TAG, or the latest GitHub Release. Never falls back to main.
RELEASE_REF="${CLI_REF:-${SECRETVAULT_RELEASE_TAG:-}}"
if [ -n "$RELEASE_REF" ]; then
  if [[ ! "$RELEASE_REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
    echo -e "${RED}Error: release ref '${RELEASE_REF}' must be an exact 40-character commit SHA; mutable refs are refused.${RESET}" >&2
    exit 1
  fi
  RELEASE_REF="$(printf '%s' "$RELEASE_REF" | tr '[:upper:]' '[:lower:]')"
fi

if [ ! -f "docker-compose.yml" ]; then
  echo -e "${YELLOW}Notice: docker-compose.yml not found in current directory (${PWD}).${RESET}"
  INSTALL_DIR=$(prompt_with_default "Directory to install SecretVault" "secretvault")

  if [ ! -d "$INSTALL_DIR" ]; then
    if [ -z "$RELEASE_REF" ]; then
      RELEASE_REF="$(resolve_latest_release "$REPO_URL")" || exit 1
    fi
    echo "Creating directory '$INSTALL_DIR' and fetching SecretVault repository..."
    echo -e "${GREEN}Fetching immutable release ref '${RELEASE_REF}'.${RESET}"
    git init -b main "$INSTALL_DIR"
    git -C "$INSTALL_DIR" remote add origin "$REPO_URL"
    git -C "$INSTALL_DIR" fetch --depth 1 origin "$RELEASE_REF"
    # Attach to branch 'main' without clobbering an existing branch so upgrade-server.sh works.
    git -C "$INSTALL_DIR" checkout -b main "$RELEASE_REF"
  fi
  cd "$INSTALL_DIR"
  echo -e "${GREEN}✓ Working directory set to ${PWD}.${RESET}\n"
fi

# Shared deploy helpers (bundled detection, .env reads, init-SQL render), also
# used by upgrade-server.sh. Loaded here, after the clone/cd above. The fetch
# ref is the checkout's actual commit when it has .git, so a piped installer
# and its helper come from the same commit; a failed/partial fetch aborts
# before any configuration is written.
HELPER_REF="$RELEASE_REF"
if [ -d .git ]; then
  _helper_head="$(git -C "$PWD" rev-parse HEAD 2>/dev/null || true)"
  [ -n "$_helper_head" ] && HELPER_REF="$_helper_head"
fi
if [ -z "$HELPER_REF" ]; then
  if [ -n "$SV_SCRIPT_PATH" ] && [ -f "$SV_SCRIPT_PATH" ] && [ ! -L "$SV_SCRIPT_PATH" ] && [ -f "$(dirname -- "$SV_SCRIPT_PATH")/scripts/deploy-common.sh" ]; then
    HELPER_REF="local"
  else
    RELEASE_REF="$(resolve_latest_release "$REPO_URL")" || exit 1
    HELPER_REF="$RELEASE_REF"
  fi
fi
load_deploy_common "$PWD" "$HELPER_REF" || {
  echo -e "${RED}Error: could not load scripts/deploy-common.sh at ref '${HELPER_REF}' (fetch failed or incomplete). Aborting; no configuration was changed.${RESET}" >&2
  exit 1
}

# ------------------------------------------------------------------------------
# 3. Check Existing Configuration (.env)
# ------------------------------------------------------------------------------
ENV_FILE=".env"
# Same refusal as upgrade-server.sh: atomically renaming over a symlinked
# .env would replace the link with a regular file (and stat would report
# the link's 0777 mode). Refuse before reading or writing anything.
if [ -L "$ENV_FILE" ]; then
  echo -e "${RED}Error: .env must not be a symbolic link. Replace it with a regular file and re-run. Aborting; no configuration was changed.${RESET}" >&2
  exit 1
fi
ENV_EXISTED=false
PRESERVE_MASTER_KEY=""
EXISTING_MASTER_KEY_FILE=""
EXISTING_ADMIN_PASS=""
EXISTING_SUPABASE_URL=""
EXISTING_SUPABASE_SERVICE_KEY=""
EXISTING_DATABASE_URL=""
EXISTING_DB_SSL=""
EXISTING_PGRST_JWT_SECRET=""
EXISTING_ALLOWED_ORIGINS=""
EXISTING_EGRESS_ALLOWLIST=""
EXISTING_PUBLISH_HOST=""
EXISTING_DB_USER=""
EXISTING_DB_PASS=""
EXISTING_DB_HOST=""
EXISTING_DB_PORT=""
EXISTING_DB_NAME=""

if [ -f "$ENV_FILE" ]; then
  ENV_EXISTED=true
  echo -e "${YELLOW}Notice: Existing .env configuration file detected.${RESET}"

  EXISTING_KEY="$(sv_env_value "$ENV_FILE" SECRETVAULT_MASTER_KEY || true)"
  if [ -n "$EXISTING_KEY" ]; then
    PRESERVE_MASTER_KEY="$EXISTING_KEY"
    echo -e "${GREEN}✓ Preserving existing master key from .env file.${RESET}"
  fi
  # A key-file reference is an existing master key too: never generate one
  # (or write a SECRETVAULT_MASTER_KEY line next to it — the app fails
  # closed on both being set).
  EXISTING_MASTER_KEY_FILE="$(sv_env_value "$ENV_FILE" SECRETVAULT_MASTER_KEY_FILE || true)"
  if [ -z "$EXISTING_MASTER_KEY_FILE" ]; then
    EXISTING_MASTER_KEY_FILE="$(sv_env_value "$ENV_FILE" MASTER_KEY_FILE || true)"
  fi
  if [ -n "$EXISTING_MASTER_KEY_FILE" ]; then
    echo -e "${GREEN}✓ Preserving existing master key file reference from .env file.${RESET}"
  fi

  EXISTING_ADMIN_PASS="$(sv_env_value "$ENV_FILE" SECRETVAULT_UI_PASSWORD || true)"
  EXISTING_SUPABASE_URL="$(sv_env_value "$ENV_FILE" SECRETVAULT_SUPABASE_URL || true)"
  EXISTING_SUPABASE_SERVICE_KEY="$(sv_env_value "$ENV_FILE" SECRETVAULT_SUPABASE_SERVICE_KEY || true)"
  EXISTING_DATABASE_URL="$(sv_env_value "$ENV_FILE" SECRETVAULT_DATABASE_URL || true)"
  EXISTING_DB_SSL="$(sv_env_value "$ENV_FILE" SECRETVAULT_DATABASE_SSL || true)"
  EXISTING_PGRST_JWT_SECRET="$(sv_env_value "$ENV_FILE" SECRETVAULT_PGRST_JWT_SECRET || true)"
  EXISTING_ALLOWED_ORIGINS="$(sv_env_value "$ENV_FILE" SECRETVAULT_ALLOWED_ORIGINS || true)"
  EXISTING_EGRESS_ALLOWLIST="$(sv_env_value "$ENV_FILE" SECRETVAULT_EGRESS_ALLOWLIST || true)"
  EXISTING_PUBLISH_HOST="$(sv_env_value "$ENV_FILE" SECRETVAULT_PUBLISH_HOST || true)"
  parse_existing_database_url "$EXISTING_DATABASE_URL"

  read -rp "$(echo -e "${BOLD}Do you want to update configuration settings? [y/N]${RESET}: ")" UPDATE_CFG < /dev/tty
  if [[ ! "$UPDATE_CFG" =~ ^[Yy]$ ]]; then
    echo -e "${GREEN}Proceeding directly to container startup...${RESET}"
    echo "Starting containers..."
    # Detect bundled mode from existing config so the right compose files load.
    # One shared rule (sv_env_is_bundled): a blank POSTGRES_PASSWORD= from
    # .env.example does not count as bundled.
    COMPOSE_FILES=(-f docker-compose.yml)
    if sv_env_is_bundled "$ENV_FILE"; then
      COMPOSE_FILES+=(-f docker-compose.bundled.yml)
      # Render the untracked init SQL bundled postgres bind-mounts on first
      # boot. A hand-pulled old install has .env but no rendered copy (it is
      # untracked), and Docker would mount a directory in its place. The
      # password comes from .env, falling back to a legacy stamped template.
      if ! sv_render_bundled_init "$PWD"; then
        echo -e "${RED}Error: bundled mode detected but no SV_AUTHENTICATOR_PASSWORD found in .env or bundled/postgres-init.sql; cannot render bundled/postgres-init.rendered.sql. Aborting.${RESET}" >&2
        exit 1
      fi
    fi
    "${DOCKER_COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" up -d

    echo -e "${BOLD}Waiting for SecretVault server health check...${RESET}"
    HEALTHY=false
    for i in {1..15}; do
      if curl -s http://localhost:3004/health/ready | grep -q '"status":"ok"'; then
        HEALTHY=true
        break
      fi
      sleep 2
    done

    if [ "$HEALTHY" = true ]; then
      echo -e "${GREEN}✓ SecretVault server is HEALTHY!${RESET}"
      exit 0
    else
      echo -e "${YELLOW}Warning: Container started but /health/ready endpoint did not respond OK within 30 seconds.${RESET}"
      exit 1
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 4. Master Key Setup
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}--- Step 1: Master Encryption Key Setup ---${RESET}"
MASTER_KEY="$PRESERVE_MASTER_KEY"
NEWLY_GENERATED_MASTER_KEY=false

if [ -z "$MASTER_KEY" ] && [ -z "$EXISTING_MASTER_KEY_FILE" ]; then
  echo "The Master Key encrypts all stored secrets using AES-256-GCM."
  echo "1) Automatically generate a random 32-byte key (Recommended)"
  echo "2) Manually enter an existing 64-character hex master key"
  KEY_OPTION=$(prompt_with_default "Select option" "1")

  if [ "$KEY_OPTION" = "1" ]; then
    MASTER_KEY=$(openssl rand -hex 32)
    NEWLY_GENERATED_MASTER_KEY=true
  else
    MASTER_KEY=$(prompt_password "Enter 64-char hex Master Key")
    if [ ${#MASTER_KEY} -ne 64 ]; then
      echo -e "${RED}Error: Master Key must be exactly 64 hex characters (32 bytes).${RESET}" >&2
      exit 1
    fi
  fi
fi

if [ "$NEWLY_GENERATED_MASTER_KEY" = true ]; then
  echo -e "\n${RED}╔════════════════════════════════════════════════════════════════════════╗${RESET}"
  echo -e "${RED}║  CRITICAL WARNING: MASTER ENCRYPTION KEY GENERATED                     ║${RESET}"
  echo -e "${RED}║  Copy and safely store this key in a secure password manager NOW:      ║${RESET}"
  echo -e "${RED}║                                                                        ║${RESET}"
  echo -e "${BOLD}   ${MASTER_KEY}${RESET}"
  echo -e "${RED}║                                                                        ║${RESET}"
  echo -e "${RED}║  WARNING: If lost, all encrypted secrets are PERMANENTLY lost!        ║${RESET}"
  echo -e "${RED}╚════════════════════════════════════════════════════════════════════════╝${RESET}\n"
fi

# ------------------------------------------------------------------------------
# 5. Database Backend Selection (Bundled / External Postgres / Supabase Cloud)
# ------------------------------------------------------------------------------
echo -e "${CYAN}--- Step 2: Database Backend ---${RESET}"
echo "Choose where SecretVault stores its data."
echo -e "  ${BOLD}1) Bundled Local PostgreSQL (Recommended)${RESET} — zero-dependency 1-click self-hosted"
echo "     (local postgres:16-alpine + PostgREST, runs entirely in Docker Compose)"
echo "  2) Existing PostgreSQL — Homelab, Neon, RDS, ElephantSQL, etc."
echo "  3) Supabase Cloud — Project URL + service_role key + direct connection URI"
# Existing installs keep their backend when the operator presses Enter.
DEFAULT_BACKEND="1"
if [ -f "$ENV_FILE" ] && ! sv_env_is_bundled "$ENV_FILE"; then
  DEFAULT_BACKEND="2"
  case "$EXISTING_SUPABASE_URL" in
    *supabase.co*|*supabase.*) DEFAULT_BACKEND="3" ;;
  esac
fi
BACKEND_OPTION=$(prompt_with_default "Select backend" "$DEFAULT_BACKEND")

# Mode flag drives .env contents + which compose files load later.
BUNDLED_MODE=false
COMPOSE_FILES=(-f docker-compose.yml)

case "$BACKEND_OPTION" in
  1)
    BUNDLED_MODE=true
    COMPOSE_FILES+=(-f docker-compose.bundled.yml)
    echo -e "${GREEN}✓ Bundled mode selected. Local PostgreSQL + PostgREST will be provisioned.${RESET}"

    # Bundled credentials: preserve any already in .env. Re-running the
    # installer to reconfigure must not rotate them — the existing Postgres
    # volume keeps the passwords it was initialized with, so regenerating
    # would strand the stack. Only missing values are generated.
    echo -e "${BOLD}Preparing bundled stack credentials...${RESET}"
    POSTGRES_DB="$(sv_env_value "$ENV_FILE" POSTGRES_DB || true)"
    POSTGRES_DB="${POSTGRES_DB:-secretvault}"
    POSTGRES_USER="$(sv_env_value "$ENV_FILE" POSTGRES_USER || true)"
    POSTGRES_USER="${POSTGRES_USER:-secretvault}"
    POSTGRES_PASSWORD="$(sv_env_value "$ENV_FILE" POSTGRES_PASSWORD || true)"
    if [ -z "$POSTGRES_PASSWORD" ]; then
      POSTGRES_PASSWORD=$(openssl rand -hex 24)
    else
      echo -e "${GREEN}✓ Preserving existing bundled Postgres password from .env.${RESET}"
    fi
    # 32-byte JWT secret governs PostgREST API access; the app's service key is
    # an HS256 service_role JWT minted against this secret.
    PGRST_JWT_SECRET="$(sv_env_value "$ENV_FILE" PGRST_JWT_SECRET || true)"
    if [ -z "$PGRST_JWT_SECRET" ]; then
      PGRST_JWT_SECRET=$(openssl rand -hex 32)
    else
      echo -e "${GREEN}✓ Preserving existing PostgREST JWT secret from .env.${RESET}"
    fi
    SECRETVAULT_SUPABASE_SERVICE_KEY=$(mint_service_role_jwt "$PGRST_JWT_SECRET")
    # SV-AUD-013: per-install authenticator password (PostgREST↔Postgres) and the
    # raw JWT secret the app uses to mint short-lived per-request tenant tokens.
    # Legacy installs may only have it stamped in the tracked template.
    SV_AUTHENTICATOR_PASSWORD="$(sv_authenticator_password "$PWD" "$ENV_FILE")"
    if [ -z "$SV_AUTHENTICATOR_PASSWORD" ]; then
      SV_AUTHENTICATOR_PASSWORD=$(openssl rand -hex 24)
    else
      echo -e "${GREEN}✓ Preserving existing authenticator password.${RESET}"
    fi
    SECRETVAULT_PGRST_JWT_SECRET="$PGRST_JWT_SECRET"
    SUPABASE_URL="http://postgrest-proxy:8000"
    SECRETVAULT_SUPABASE_URL="http://postgrest-proxy:8000"
    DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB}"
    DB_SSL="false"
    echo -e "${GREEN}✓ Bundled credentials ready (existing values preserved, missing ones generated).${RESET}"
    # SV-AUD-013: the init SQL render happens after .env is written, below:
    # later prompts (egress confirmation, plaintext acknowledgement) can
    # still abort, and an aborted run must write nothing.
    ;;
  2)
    echo -e "${CYAN}--- Step 3: PostgreSQL Database URL ---${RESET}"
    echo "Direct PostgreSQL connection string used for schema migrations on startup."
    echo "1) Guided setup (Enter Host, Port, User, Password, DB Name)"
    echo "2) Enter full PostgreSQL connection URL"
    DB_OPTION=$(prompt_with_default "Select option" "1")
    DB_HOST_DEFAULT="${EXISTING_DB_HOST:-db.example.com}"
    DB_PORT_DEFAULT="${EXISTING_DB_PORT:-5432}"
    DB_USER_DEFAULT="${EXISTING_DB_USER:-supabase_admin}"
    DB_NAME_DEFAULT="${EXISTING_DB_NAME:-postgres}"
    DB_SSL_DEFAULT="${EXISTING_DB_SSL:-true}"

    if [ "$DB_OPTION" = "1" ]; then
      DB_HOST=$(prompt_with_default "PostgreSQL Host" "$DB_HOST_DEFAULT")
      DB_PORT=$(prompt_with_default "PostgreSQL Port" "$DB_PORT_DEFAULT")
      while ! validate_port "$DB_PORT"; do
        echo -e "${RED}Error: Port must be a number between 1 and 65535.${RESET}" >&2
        DB_PORT=$(prompt_with_default "PostgreSQL Port" "$DB_PORT_DEFAULT")
      done
      DB_USER=$(prompt_with_default "PostgreSQL User" "$DB_USER_DEFAULT" "0")
      DB_PASS=$(prompt_password     "PostgreSQL Password" "$EXISTING_DB_PASS" "0")
      DB_NAME=$(prompt_with_default "PostgreSQL Database Name" "$DB_NAME_DEFAULT" "0")
      DB_SSL=$(prompt_with_default "Require SSL with certificate verification (true/false)" "$DB_SSL_DEFAULT")
      while ! validate_boolean "$DB_SSL"; do
        echo -e "${RED}Error: Must be 'true' or 'false'.${RESET}" >&2
        DB_SSL=$(prompt_with_default "Require SSL with certificate verification (true/false)" "$DB_SSL_DEFAULT")
      done

      if [ -n "$EXISTING_DATABASE_URL" ] && \
         [ "$DB_HOST" = "$DB_HOST_DEFAULT" ] && [ "$DB_PORT" = "$DB_PORT_DEFAULT" ] && \
         [ "$DB_USER" = "$DB_USER_DEFAULT" ] && [ "$DB_PASS" = "$EXISTING_DB_PASS" ] && \
         [ "$DB_NAME" = "$DB_NAME_DEFAULT" ]; then
        DATABASE_URL="$EXISTING_DATABASE_URL"
      else
        encoded_user=$(url_encode "$DB_USER")
        encoded_pass=$(url_encode "$DB_PASS")
        encoded_db=$(url_encode "$DB_NAME")
        DATABASE_URL="postgresql://${encoded_user}:${encoded_pass}@${DB_HOST}:${DB_PORT}/${encoded_db}"
      fi
    else
      DATABASE_URL=$(prompt_password "Enter full PostgreSQL URL" "$EXISTING_DATABASE_URL")
      DB_SSL=$(prompt_with_default "Require SSL with certificate verification (true/false)" "$DB_SSL_DEFAULT")
      while ! validate_boolean "$DB_SSL"; do
        echo -e "${RED}Error: Must be 'true' or 'false'.${RESET}" >&2
        DB_SSL=$(prompt_with_default "Require SSL with certificate verification (true/false)" "$DB_SSL_DEFAULT")
      done
    fi

    # External PostgreSQL still needs a PostgREST/Supabase REST endpoint for
    # runtime API queries (the app uses @supabase/supabase-js). If the operator
    # is pointing at a standalone PostgREST or a Supabase project behind the
    # same Postgres, capture it; otherwise default to the database host.
    echo -e "${CYAN}--- Step 4: PostgREST / Supabase REST endpoint ---${RESET}"
    echo "SECRETVAULT_SUPABASE_URL is the HTTPS Web / REST API endpoint (PostgREST)."
    echo "(For Supabase Cloud: https://your-project.supabase.co ; for self-hosted"
    echo " PostgREST pointing at the database above, enter its URL.)"
    SUPABASE_URL_DEFAULT="${EXISTING_SUPABASE_URL:-https://supabase.example.com}"
    SUPABASE_URL=$(prompt_with_default "PostgREST / Supabase REST URL" "$SUPABASE_URL_DEFAULT")
    while ! validate_url "$SUPABASE_URL"; do
      echo -e "${RED}Error: Must be a valid http(s) URL.${RESET}" >&2
      SUPABASE_URL=$(prompt_with_default "PostgREST / Supabase REST URL" "$SUPABASE_URL_DEFAULT")
    done
    echo -e "\nSECRETVAULT_SUPABASE_SERVICE_KEY is the administrative service_role JWT key."
    SECRETVAULT_SUPABASE_SERVICE_KEY=$(prompt_password "Supabase Service Role Key" "$EXISTING_SUPABASE_SERVICE_KEY")
    if [ -z "$SECRETVAULT_SUPABASE_SERVICE_KEY" ]; then
      echo -e "${RED}Error: Supabase Service Role Key cannot be empty.${RESET}" >&2
      exit 1
    fi
    echo -e "\nSECRETVAULT_PGRST_JWT_SECRET is the PostgREST JWT secret the app uses to mint per-request tenant tokens."
    echo "(Self-hosted PostgREST: its PGRST_JWT_SECRET; Supabase project: the API JWT secret.)"
    SECRETVAULT_PGRST_JWT_SECRET=$(prompt_password "PostgREST JWT Secret" "$EXISTING_PGRST_JWT_SECRET")
    if [ -z "$SECRETVAULT_PGRST_JWT_SECRET" ]; then
      echo -e "${RED}Error: PostgREST JWT Secret cannot be empty.${RESET}" >&2
      exit 1
    fi
    ;;
  3)
    echo -e "${CYAN}--- Step 3: Supabase Cloud Connectivity ---${RESET}"
    echo "SECRETVAULT_SUPABASE_URL is the HTTPS Web / REST API endpoint for your Supabase project."
    echo "(e.g., https://supabase.example.com or https://your-project.supabase.co)"
    SUPABASE_URL_DEFAULT="${EXISTING_SUPABASE_URL:-https://supabase.example.com}"
    SUPABASE_URL=$(prompt_with_default "Supabase API URL" "$SUPABASE_URL_DEFAULT")
    while ! validate_url "$SUPABASE_URL"; do
      echo -e "${RED}Error: Must be a valid http(s) URL.${RESET}" >&2
      SUPABASE_URL=$(prompt_with_default "Supabase API URL" "$SUPABASE_URL_DEFAULT")
    done

    echo -e "\nSECRETVAULT_SUPABASE_SERVICE_KEY is the administrative service_role JWT key."
    echo "(Found in Supabase Dashboard > Settings > API > service_role key)"
    SECRETVAULT_SUPABASE_SERVICE_KEY=$(prompt_password "Supabase Service Role Key" "$EXISTING_SUPABASE_SERVICE_KEY")
    if [ -z "$SECRETVAULT_SUPABASE_SERVICE_KEY" ]; then
      echo -e "${RED}Error: Supabase Service Role Key cannot be empty.${RESET}" >&2
      exit 1
    fi
    echo -e "\nSECRETVAULT_PGRST_JWT_SECRET is the raw JWT secret the app uses to mint per-request tenant tokens."
    echo "(Found in Supabase Dashboard > Settings > API > JWT secret.)"
    SECRETVAULT_PGRST_JWT_SECRET=$(prompt_password "PostgREST JWT Secret" "$EXISTING_PGRST_JWT_SECRET")
    if [ -z "$SECRETVAULT_PGRST_JWT_SECRET" ]; then
      echo -e "${RED}Error: PostgREST JWT Secret cannot be empty.${RESET}" >&2
      exit 1
    fi

    echo -e "\n${CYAN}--- Step 4: Supabase Direct PostgreSQL Connection ---${RESET}"
    echo "Direct connection string for startup schema migrations (Supabase Dashboard"
    echo "> Settings > Database > Connection string, URI mode)."
    DATABASE_URL=$(prompt_password "Enter Supabase direct PostgreSQL URL" "$EXISTING_DATABASE_URL")
    if [ -z "$DATABASE_URL" ]; then
      echo -e "${RED}Error: Database URL cannot be empty.${RESET}" >&2
      exit 1
    fi
    DB_SSL_DEFAULT="${EXISTING_DB_SSL:-true}"
    DB_SSL=$(prompt_with_default "Require SSL with certificate verification (true/false)" "$DB_SSL_DEFAULT")
    while ! validate_boolean "$DB_SSL"; do
      echo -e "${RED}Error: Must be 'true' or 'false'.${RESET}" >&2
      DB_SSL=$(prompt_with_default "Require SSL with certificate verification (true/false)" "$DB_SSL_DEFAULT")
    done
    ;;
  *)
    echo -e "${RED}Error: Invalid backend option '${BACKEND_OPTION}'. Choose 1, 2, or 3.${RESET}" >&2
    exit 1
    ;;
esac

# ------------------------------------------------------------------------------
# 6. Admin Bootstrap Password
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}--- Step 5: Admin Bootstrap Password ---${RESET}"
echo "Initial admin password used on first startup to log into Web UI and API."
NEWLY_GENERATED_ADMIN_PASS=false

if [ -n "$EXISTING_ADMIN_PASS" ]; then
  ADMIN_PASS="$EXISTING_ADMIN_PASS"
  echo -e "${GREEN}✓ Keeping current admin password setting.${RESET}"
else
  echo "1) Automatically generate a strong random password (Recommended)"
  echo "2) Manually enter custom admin password"
  ADMIN_PASS_OPTION=$(prompt_with_default "Select option" "1")

  if [ "$ADMIN_PASS_OPTION" = "1" ]; then
    ADMIN_PASS=$(generate_secret 16)
    NEWLY_GENERATED_ADMIN_PASS=true
  else
    ADMIN_PASS=$(prompt_password "Enter Admin Password")
    if [ -z "$ADMIN_PASS" ]; then
      echo -e "${RED}Error: Admin Password cannot be empty.${RESET}" >&2
      exit 1
    fi
  fi
fi

if [ "$NEWLY_GENERATED_ADMIN_PASS" = true ]; then
  echo -e "\n${GREEN}╔════════════════════════════════════════════════════════════════════════╗${RESET}"
  echo -e "${GREEN}║  INITIAL ADMIN PASSWORD GENERATED                                      ║${RESET}"
  echo -e "${GREEN}║  Copy this password for initial login to the Web UI / REST API:         ║${RESET}"
  echo -e "${GREEN}║                                                                        ║${RESET}"
  echo -e "${BOLD}   ${ADMIN_PASS}${RESET}"
  echo -e "${GREEN}║                                                                        ║${RESET}"
  echo -e "${GREEN}╚════════════════════════════════════════════════════════════════════════╝${RESET}\n"
fi

# ------------------------------------------------------------------------------
# 7. Optional Settings
# ------------------------------------------------------------------------------
echo -e "${CYAN}--- Step 6: Web UI & Proxy Options ---${RESET}"
echo -e "${CYAN}Allowed Origins (CORS): the final HTTPS URL(s) users reach the Web UI through"
echo -e "(e.g. behind Caddy / Nginx). Plaintext http://localhost is fine for local-only testing.${RESET}"
ALLOWED_ORIGINS=$(prompt_with_default "Allowed Origins (CORS)" "${EXISTING_ALLOWED_ORIGINS:-https://vault.example.com}")

# ── Egress allowlist (SV-058) ──────────────────────────────────────────────
# The previous prompt implied an empty value meant unrestricted access, which
# is misleading: an empty allowlist means NON-admin users cannot create any
# proxy destination (every destination is rejected because no origin is
# permitted). Only administrators can override this and create any destination
# — including private-network destinations with a separate opt-in. Make the
# effective semantics explicit, recommend a default-deny (empty) choice, and
# confirm the resulting boundary.
echo ""
echo -e "${BOLD}Egress Proxy Allowlist${RESET}"
echo -e "${CYAN}SecretVault's reverse proxy sends credentials to upstream APIs. By default it"
echo -e "is default-deny: non-admin users can only create proxy destinations whose exact"
echo -e "HTTPS origin is listed here. An empty allowlist therefore means non-admin users"
echo -e "cannot create any destination until you (or an admin) adds one."
echo -e ""
echo -e "Administrators can ALWAYS create a destination regardless of this list, and can"
echo -e "additionally opt a destination into private-network mode (RFC1918 / loopback) —"
echo -e "treat admin-created destinations as an explicit override of this boundary.${RESET}"
echo -e "${BOLD}Enter a comma-separated list of exact HTTPS origins to permit for non-admins.${RESET}"
echo -e "${CYAN}Recommended: leave empty for a strict default-deny, then add origins as needed.${RESET}"
EGRESS_ALLOWLIST=$(prompt_with_default "Permitted non-admin origins (empty = default-deny)" "${EXISTING_EGRESS_ALLOWLIST:-}")

echo ""
echo -e "${BOLD}Resulting egress boundary:${RESET}"
if [ -n "$EGRESS_ALLOWLIST" ]; then
  echo -e "  ${GREEN}Non-admin users${RESET} may create destinations to: ${YELLOW}${EGRESS_ALLOWLIST}${RESET}"
else
  echo -e "  ${YELLOW}Default-deny:${RESET} non-admin users cannot create any proxy destination until an origin is added."
fi
echo -e "  ${GREEN}Administrators${RESET} may create any destination (override), incl. private-network with a per-profile opt-in."
read -rp "$(echo -e "${BOLD}Proceed with this egress boundary? [Y/n]${RESET}: ")" confirm_egress < /dev/tty
if [ "${confirm_egress:-Y}" != "Y" ] && [ "${confirm_egress:-Y}" != "y" ]; then
  echo -e "${YELLOW}Egress configuration aborted by operator. Re-run the installer to try again.${RESET}"
  exit 1
fi

# ── Transport / TLS boundary (SV-AUD-001) ──────────────────────────────────
# The container always binds 0.0.0.0 internally (so a TLS-terminating reverse
# proxy on the Compose network can reach it). What makes plaintext EXTERNALLY
# reachable is the host-side publish address (SECRETVAULT_PUBLISH_HOST), which
# defaults to 127.0.0.1 (loopback). Make the actual topology explicit and refuse
# to bake an externally-published plaintext config unless the operator types the
# literal acknowledgement phrase. The runtime guard (transportSecurity.ts)
# enforces the same fail-closed check again at boot — this is defence in depth.
echo ""
echo -e "${BOLD}Transport / TLS boundary${RESET}"
echo -e "${CYAN}By default port 3004 is published on 127.0.0.1 (loopback) only. External access"
echo -e "must go through a TLS-terminating reverse proxy (Caddy / Nginx / Tailscale Serve)"
echo -e "— see docker-compose.caddy.yml and docs/install.md. Exposing plaintext HTTP on a"
echo -e "non-loopback interface would leak passwords, session tokens, setup codes, and"
echo -e "step-up data over the network.${RESET}"
PUBLISH_HOST=$(prompt_with_default "Host-side publish address for port 3004" "${EXISTING_PUBLISH_HOST:-127.0.0.1}")

EXTERNAL_PLAINTEXT="false"
if [ "$PUBLISH_HOST" != "127.0.0.1" ] && [ "$PUBLISH_HOST" != "::1" ] && [ "$PUBLISH_HOST" != "localhost" ]; then
  echo -e "${RED}WARNING: a non-loopback publish address (${PUBLISH_HOST}) makes the listener externally reachable.${RESET}"
  echo -e "${RED}SecretVault refuses to start plaintext in production on a non-loopback interface unless${RESET}"
  echo -e "${RED}you explicitly acknowledge the risk. This is only safe behind a TLS-terminating reverse${RESET}"
  echo -e "${RED}proxy on a trusted private network.${RESET}"
  echo -e "${BOLD}To allow externally-exposed plaintext, type exactly:${RESET} ${YELLOW}I-know-this-is-insecure${RESET}"
  echo -e "${CYAN}(Leave blank to keep the safe loopback-only publish and terminate TLS with a proxy instead.)${RESET}"
  PLAINTEXT_CONFIRM=$(prompt_with_default "Acknowledgement phrase (blank = abort external plaintext)" "")
  if [ "$PLAINTEXT_CONFIRM" != "I-know-this-is-insecure" ]; then
    echo -e "${YELLOW}External plaintext not confirmed. Reverting to the safe loopback-only publish.${RESET}"
    echo -e "${YELLOW}Terminate TLS with a reverse proxy to expose the service externally.${RESET}"
    PUBLISH_HOST="127.0.0.1"
  else
    EXTERNAL_PLAINTEXT="true"
  fi
fi


# ------------------------------------------------------------------------------
# 8. Write .env File & Restrict Permissions (safe encoding, no shell expansion)
# ------------------------------------------------------------------------------
echo -e "\n${BOLD}Writing .env configuration file...${RESET}"

ENV_TMP=""

# Clean up temp file on exit. Until the atomic rename below, the original
# .env is never touched: a failure or Ctrl-C leaves it byte-identical.
cleanup_env_tmp() {
  if [ -n "$ENV_TMP" ]; then rm -f "$ENV_TMP"; fi
}
trap cleanup_env_tmp EXIT

# Quote a value for safe .env insertion (single-quote, escape embedded quotes)
env_quote() {
  local val="$1"
  local escaped
  escaped="${val//\'/\'\\\'\'}"
  printf "'%s'" "$escaped"
}

# Set restrictive umask so temp file is created with 600-equivalent perms
umask 077

if [ "$ENV_EXISTED" = true ]; then
  # Reconfigure an existing .env in place — never regenerate it from a key
  # list (that dropped unknown keys, comments, and TLS/PORT settings).
  # Copy it first (timestamped, 0600), edit only the settings whose value
  # actually changed in a temp file in the same directory, preserve the
  # original mode, then atomically rename over the original. Enter at a
  # prompt keeps the current value, so unchanged keys are not rewritten.
  ENV_BACKUP="$(sv_env_backup "$ENV_FILE")" || {
    echo -e "${RED}Error: could not back up existing .env; aborting without changes.${RESET}" >&2
    exit 1
  }
  echo -e "${GREEN}✓ Existing .env backed up to ${ENV_BACKUP}${RESET}"
  ENV_UPDATES=()
  if [ -z "$EXISTING_MASTER_KEY_FILE" ]; then
    ENV_UPDATES+=("SECRETVAULT_MASTER_KEY=$MASTER_KEY")
  fi
  ENV_UPDATES+=(
    "SECRETVAULT_SUPABASE_URL=$SUPABASE_URL"
    "SECRETVAULT_SUPABASE_SERVICE_KEY=$SECRETVAULT_SUPABASE_SERVICE_KEY"
    "SECRETVAULT_DATABASE_URL=$DATABASE_URL"
    "SECRETVAULT_DATABASE_SSL=${DB_SSL:-true}"
    "SECRETVAULT_PGRST_JWT_SECRET=$SECRETVAULT_PGRST_JWT_SECRET"
    "SECRETVAULT_UI_PASSWORD=$ADMIN_PASS"
    "SECRETVAULT_ALLOWED_ORIGINS=$ALLOWED_ORIGINS"
    "SECRETVAULT_EGRESS_ALLOWLIST=$EGRESS_ALLOWLIST"
    "SECRETVAULT_PUBLISH_HOST=$PUBLISH_HOST"
  )
  if [ "$EXTERNAL_PLAINTEXT" = true ]; then
    ENV_UPDATES+=(
      "SECRETVAULT_ALLOW_PLAINTEXT_EXTERNAL=1"
      "SECRETVAULT_ALLOW_PLAINTEXT_EXTERNAL_CONFIRM=I-know-this-is-insecure"
    )
  else
    # Blank stale flags a previous run confirmed (no-op when absent).
    ENV_UPDATES+=(
      "SECRETVAULT_ALLOW_PLAINTEXT_EXTERNAL="
      "SECRETVAULT_ALLOW_PLAINTEXT_EXTERNAL_CONFIRM="
    )
  fi
  if [ "$BUNDLED_MODE" = true ]; then
    ENV_UPDATES+=(
      "POSTGRES_DB=$POSTGRES_DB"
      "POSTGRES_USER=$POSTGRES_USER"
      "POSTGRES_PASSWORD=$POSTGRES_PASSWORD"
      "PGRST_JWT_SECRET=$PGRST_JWT_SECRET"
      "SV_AUTHENTICATOR_PASSWORD=$SV_AUTHENTICATOR_PASSWORD"
    )
  fi
  ENV_TMP="$(mktemp ./.env.tmp.XXXXXX)"
  sv_env_apply "$ENV_FILE" "$ENV_TMP" "${ENV_UPDATES[@]}"
  chmod "$(sv_file_mode "$ENV_FILE")" "$ENV_TMP"
  mv "$ENV_TMP" "$ENV_FILE"
  echo -e "${GREEN}✓ .env updated in place (only changed settings rewritten — comments and unknown keys preserved).${RESET}"
else
ENV_TMP="$(mktemp ./.env.tmp.XXXXXX)"
{
  printf '# ── SecretVault Master Encryption Key ─────────────────────────────────\n'
  printf "SECRETVAULT_MASTER_KEY=%s\n" "$(env_quote "$MASTER_KEY")"

  printf '\n'
  printf '# ── Supabase / PostgREST Connectivity ─────────────────────────────────\n'
  printf "SECRETVAULT_SUPABASE_URL=%s\n" "$(env_quote "$SUPABASE_URL")"
  printf "SECRETVAULT_SUPABASE_SERVICE_KEY=%s\n" "$(env_quote "$SECRETVAULT_SUPABASE_SERVICE_KEY")"
  printf "SECRETVAULT_DATABASE_URL=%s\n" "$(env_quote "$DATABASE_URL")"
  printf "SECRETVAULT_DATABASE_SSL=%s\n" "${DB_SSL:-true}"
  # Always written: bundled mode sets it from the generated secret above;
  # external/Supabase modes prompt for it (the app mints tenant JWTs with it).
  printf "SECRETVAULT_PGRST_JWT_SECRET=%s\n" "$(env_quote "$SECRETVAULT_PGRST_JWT_SECRET")"

  printf '\n'
  printf '# ── Admin Bootstrap Password ──────────────────────────────────────────\n'
  printf "SECRETVAULT_UI_PASSWORD=%s\n" "$(env_quote "$ADMIN_PASS")"

  printf '\n'
  printf '# ── CORS & Egress Allowlist ───────────────────────────────────────────\n'
  printf "SECRETVAULT_ALLOWED_ORIGINS=%s\n" "$(env_quote "$ALLOWED_ORIGINS")"
  printf "SECRETVAULT_EGRESS_ALLOWLIST=%s\n" "$(env_quote "$EGRESS_ALLOWLIST")"
  printf 'SECRETVAULT_PROXY_TIMEOUT_MS=30000\n'

  printf '\n'
  printf '# ── Transport / TLS boundary (SV-AUD-001) ────────────────────────────\n'
  printf "# Host-side publish address for port 3004. Loopback by default; external\n"
  printf "# exposure must go through a TLS-terminating reverse proxy.\n"
  printf "SECRETVAULT_PUBLISH_HOST=%s\n" "$(env_quote "$PUBLISH_HOST")"
  if [ "$EXTERNAL_PLAINTEXT" = "true" ]; then
    printf "# Operator explicitly acknowledged external plaintext exposure.\n"
    printf "SECRETVAULT_ALLOW_PLAINTEXT_EXTERNAL=1\n"
    printf "SECRETVAULT_ALLOW_PLAINTEXT_EXTERNAL_CONFIRM=I-know-this-is-insecure\n"
  fi

  # Bundled-mode credentials. Present only when the operator chose the bundled
  # backend so docker-compose.bundled.yml can resolve its required variables.
  if [ "$BUNDLED_MODE" = true ]; then
    printf '\n'
    printf '# ── Bundled PostgreSQL + PostgREST (docker-compose.bundled.yml) ───────\n'
    printf "POSTGRES_DB=%s\n" "$(env_quote "$POSTGRES_DB")"
    printf "POSTGRES_USER=%s\n" "$(env_quote "$POSTGRES_USER")"
    printf "POSTGRES_PASSWORD=%s\n" "$(env_quote "$POSTGRES_PASSWORD")"
    printf "PGRST_JWT_SECRET=%s\n" "$(env_quote "$PGRST_JWT_SECRET")"
    # SV-AUD-013: per-install authenticator password (consumed by the
    # rendered postgres-init.sql). SECRETVAULT_PGRST_JWT_SECRET is written
    # unconditionally above.
    printf "SV_AUTHENTICATOR_PASSWORD=%s\n" "$(env_quote "$SV_AUTHENTICATOR_PASSWORD")"
  fi
} > "$ENV_TMP"

# Atomic replace (temp file is in the same directory)
mv "$ENV_TMP" "$ENV_FILE"
chmod 600 "$ENV_FILE"
echo -e "${GREEN}✓ .env file created with restricted permissions and safe encoding.${RESET}"
fi

# SV-AUD-013: render the per-install authenticator password into an
# UNTRACKED copy of the bundled postgres init SQL (the tracked template
# keeps its placeholder so the checkout stays clean). Only here, after
# .env is written and every confirmation above has passed.
if [ "$BUNDLED_MODE" = true ]; then
  sv_render_bundled_init "$PWD" "$SV_AUTHENTICATOR_PASSWORD" || true
fi

# ------------------------------------------------------------------------------
# 9. Start Container Service & Health Verification
# ------------------------------------------------------------------------------
echo -e "\n${BOLD}Starting SecretVault Docker stack...${RESET}"
if [ "$BUNDLED_MODE" = true ]; then
  echo -e "${CYAN}(bundled mode: docker compose -f docker-compose.yml -f docker-compose.bundled.yml)${RESET}"
fi
"${DOCKER_COMPOSE_CMD[@]}" "${COMPOSE_FILES[@]}" up -d --build

echo -e "\n${BOLD}Verifying SecretVault health checks (/health/live then /health/ready)...${RESET}"
# Bundled mode boots postgres -> migrate -> postgrest -> proxy -> app, so the
# app can take meaningfully longer than the external-DB path to become ready.
# Poll /health/live first (process up), then /health/ready (DB reachable).
MAX_ATTEMPTS=40
HEALTHY=false
for i in $(seq 1 "$MAX_ATTEMPTS"); do
  if curl -fsS http://localhost:3004/health/ready 2>/dev/null | grep -q '"status":"ok"'; then
    HEALTHY=true
    break
  fi
  # Liveness is a cheap signal the container is at least serving HTTP.
  curl -fsS http://localhost:3004/health/live >/dev/null 2>&1 && \
    echo -e "  ${YELLOW}liveness OK, waiting for readiness (attempt ${i}/${MAX_ATTEMPTS})...${RESET}" || \
    echo -e "  ${YELLOW}waiting for container to start (attempt ${i}/${MAX_ATTEMPTS})...${RESET}"
  sleep 2
done

if [ "$HEALTHY" = true ]; then
  echo -e "\n${GREEN}========================================================================${RESET}"
  echo -e "${GREEN}       🎉 SECRETVAULT SERVER DEPLOYMENT COMPLETE & HEALTHY             ${RESET}"
  echo -e "${GREEN}========================================================================${RESET}"
  echo -e "  Server Status:  ${GREEN}HEALTHY (HTTP 200 OK)${RESET}"
  if [ "$BUNDLED_MODE" = true ]; then
    echo -e "  Backend:        ${GREEN}Bundled local PostgreSQL + PostgREST${RESET}"
  fi
  echo -e "  Server URL:     ${ALLOWED_ORIGINS%%,*}"
  echo -e "  Web UI:         ${ALLOWED_ORIGINS%%,*}/ui"
  echo -e "  REST API:       ${ALLOWED_ORIGINS%%,*}/api"
  echo -e "  (loopback: http://localhost:3004)"
  echo -e "------------------------------------------------------------------------"
  echo -e "${YELLOW}⚠  TRANSPORT / TLS BOUNDARY (SV-020 / SV-AUD-001):${RESET}"
  echo -e "  Port 3004 is published on host address: ${BOLD}${PUBLISH_HOST}${RESET}"
  if [ "$EXTERNAL_PLAINTEXT" = "true" ]; then
    echo -e "  ${RED}External plaintext exposure acknowledged by operator.${RESET}"
    echo -e "  ${RED}Terminate TLS with a reverse proxy before relying on this boundary.${RESET}"
  else
    echo -e "  The listener is published on loopback only. Put a TLS-terminating reverse"
    echo -e "  proxy (Caddy / Nginx / Tailscale Serve) in front before exposing it on the"
    echo -e "  network — see docs/install.md. Never send passwords or setup codes over"
    echo -e "  externally reachable plaintext HTTP."
  fi
  echo -e "${YELLOW}IMPORTANT CREDENTIALS (SAVE/BACK UP THESE VALUES NOW):${RESET}"
  if [ -n "$MASTER_KEY" ]; then
    echo -e "  Master Encryption Key: ${BOLD}${MASTER_KEY}${RESET}"
  else
    echo -e "  Master Encryption Key: ${CYAN}(supplied via the existing key-file setting in .env)${RESET}"
  fi
  echo -e "  Initial Admin Password: ${BOLD}${ADMIN_PASS}${RESET}"
  echo -e "------------------------------------------------------------------------"
  echo -e "  ${CYAN}Next Step:${RESET} Run 'secretvault-mcp setup' on developer machines to"
  echo -e "             connect AI tools (Antigravity IDE, Claude Code, OpenCode)."
  echo -e "${GREEN}========================================================================${RESET}\n"
  # Server-only hosts get `secretvault update` via a marked shim (never
  # overwriting a foreign command); a shim failure must not fail the install.
  sv_install_server_shim "$PWD" || echo -e "${YELLOW}Warning: could not install the 'secretvault update' shim; run 'bash upgrade-server.sh --yes' later to add it.${RESET}" >&2
else
  echo -e "\n${RED}Error: SecretVault container started, but /health/ready check failed after $((MAX_ATTEMPTS * 2))s.${RESET}"
  echo "Check container logs using: ${DOCKER_COMPOSE_CMD[*]} ${COMPOSE_FILES[*]} logs secretvault-mcp"
  exit 1
fi
}

main "$@"

