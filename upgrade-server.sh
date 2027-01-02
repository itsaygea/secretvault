#!/usr/bin/env bash

# ==============================================================================
# SecretVault Server Safe Updater
#
# Updates an existing source-checkout deployment to an immutable GitHub commit.
# The updater:
#   - resolves the latest GitHub Release tag to a 40-character commit SHA when no ref is supplied;
#   - refuses tracked local changes and never uses reset --hard or down -v;
#   - backs up .env, the project tree, the secretvault schema, and PostgreSQL
#     globals before changing the checkout;
#   - detects bundled, external/shared/HA PostgreSQL, and Caddy Compose modes;
#   - runs the existing Compose stack's migrations and verifies readiness.
#
# Usage from an existing checkout:
#   bash upgrade-server.sh
#   bash upgrade-server.sh --yes --dir /opt/secretvault
#   SECRETVAULT_UPDATE_REF=<40-char-commit> bash upgrade-server.sh --yes
# One command against an older checkout (heals legacy installs in-place):
#   curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/upgrade-server.sh \
#     | bash -s -- --dir /opt/secretvault --yes
# (Omit --yes to confirm at the terminal prompt; the release commit is
# resolved first and the shared helper is fetched from that same commit.)
#
# Registry-image deployments are intentionally refused. Use the registry-image
# procedure in docs/upgrade.md because an application commit cannot safely be
# inferred from an arbitrary image digest.
# ==============================================================================

set -euo pipefail
umask 077

# Locate this script for helper lookup. Empty when piped (curl | bash -s),
# where BASH_SOURCE does not name a real file.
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

# Load scripts/deploy-common.sh, shared with install-server.sh. A local copy
# is trusted only when this script is a file in its own clean Git checkout and
# the helper is tracked, unmodified, in that same checkout. Piped runs and
# copied scripts always fetch the helper from the resolved release commit ($2),
# never from the caller's current directory or a mutable branch. A failed or
# partial fetch returns 1 before anything is sourced; callers die before
# changing files. SECRETVAULT_RAW_BASE_URL overrides the raw-content base
# (mirrors/tests). The helper reads .env by parsing, never eval or source .env.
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
    echo "Error: fetched scripts/deploy-common.sh at ref '${ref}' is missing or incomplete; refusing to continue." >&2
    rm -f "$tmp"
    return 1
  fi
  . "$tmp"
  rm -f "$tmp"
  return 0
}

readonly UPDATE_REPOSITORY="itsaygea/secretvault"
readonly UPDATE_REPOSITORY_URL="https://github.com/${UPDATE_REPOSITORY}.git"
UPDATE_API_URL="${SECRETVAULT_UPDATE_API_URL:-https://api.github.com/repos/${UPDATE_REPOSITORY}/releases/latest}"
readonly COMMIT_SHA_RE='^[0-9a-fA-F]{40}$'

APP_DIR="${SECRETVAULT_SERVER_DIR:-${SECRETVAULT_DEPLOY_DIR:-$PWD}}"
DIR_EXPLICIT=false
if [ -n "${SECRETVAULT_SERVER_DIR:-}${SECRETVAULT_DEPLOY_DIR:-}" ]; then DIR_EXPLICIT=true; fi
RELEASE_REF="${SECRETVAULT_UPDATE_REF:-${SECRETVAULT_RELEASE_TAG:-}}"
EXPLICIT_REF=false
if [ -n "$RELEASE_REF" ]; then EXPLICIT_REF=true; fi
BACKUP_ROOT="${SECRETVAULT_BACKUP_DIR:-}"
COMPOSE_MODE="${SECRETVAULT_COMPOSE_MODE:-auto}"
DRY_RUN=false
ASSUME_YES=false

RED="\033[1;31m"
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
CYAN="\033[1;36m"
RESET="\033[0m"

WORK_DIR=""
BACKUP_DIR=""
ENV_FILE=""
COMPOSE_BIN=()
COMPOSE_FILES=()
USE_BUNDLED=false
USE_CADDY=false
USE_DIST=false
TRACKED_DIRTY=false

die() {
  echo -e "${RED}Error: $*${RESET}" >&2
  exit 1
}

notice() {
  echo -e "${CYAN}$*${RESET}"
}

ok() {
  echo -e "${GREEN}✓ $*${RESET}"
}

warn() {
  echo -e "${YELLOW}Warning: $*${RESET}" >&2
}

usage() {
  cat <<'USAGE'
SecretVault server updater

Usage:
  upgrade-server.sh [options]

Options:
  --dir <path>       Existing SecretVault source checkout (default: current dir)
  --ref <sha>        Exact 40-character release commit; otherwise latest release is resolved
  --backup-dir <dir> Backup root (default: sibling <dir>-backups)
  --yes              Skip the final confirmation prompt
  --dry-run          Resolve and validate the update plan without changing files
  --help             Show this help

Environment:
  SECRETVAULT_UPDATE_REF       Exact 40-character commit SHA
  SECRETVAULT_COMPOSE_MODE     auto, external, bundled, caddy, bundled-caddy, or dist
  SECRETVAULT_BACKUP_DIR       Backup root override
  SECRETVAULT_RAW_BASE_URL     Raw-content base for the helper fetch (mirrors)

The updater requires a Git checkout and never prints .env or database values.
Registry-image deployments must use the registry upgrade procedure instead.
Run with no --dir at a terminal (e.g. curl … | bash) to pick the install
interactively; unattended runs pass --dir and --yes.
USAGE
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dir)
        [ "$#" -ge 2 ] || die "--dir requires a path"
        APP_DIR="$2"
        DIR_EXPLICIT=true
        shift 2
        ;;
      --ref)
        [ "$#" -ge 2 ] || die "--ref requires a 40-character commit SHA"
        RELEASE_REF="$2"
        EXPLICIT_REF=true
        shift 2
        ;;
      --backup-dir)
        [ "$#" -ge 2 ] || die "--backup-dir requires a path"
        BACKUP_ROOT="$2"
        shift 2
        ;;
      --yes)
        ASSUME_YES=true
        shift
        ;;
      --dry-run)
        DRY_RUN=true
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        die "unknown option '$1' (use --help)"
        ;;
    esac
  done
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command '$1' was not found"
}

canonicalize_path() {
  local path="$1"
  if command -v realpath >/dev/null 2>&1 && realpath -m / >/dev/null 2>&1; then
    realpath -m -- "$path"
    return 0
  fi
  case "$path" in /*) ;; *) path="$PWD/$path" ;; esac
  local part="" out="" old_ifs="$IFS"
  local -a stack=()
  IFS='/'
  for part in $path; do
    case "$part" in
      ''|.) ;;
      ..) [ "${#stack[@]}" -gt 0 ] && unset 'stack[${#stack[@]}-1]' ;;
      *) stack+=("$part") ;;
    esac
  done
  IFS="$old_ifs"
  for part in "${stack[@]}"; do out="$out/$part"; done
  printf '%s' "${out:-/}"
}

validate_app_dir() {
  [ -n "$APP_DIR" ] || die "deployment directory cannot be empty"
  case "$APP_DIR" in
    /|/root|/home|/var|/opt|/tmp)
      die "refusing to use a broad directory as the deployment root: $APP_DIR"
      ;;
  esac
  [ -d "$APP_DIR" ] || die "deployment directory does not exist: $APP_DIR"
  if [ ! -r "$APP_DIR" ] || [ ! -x "$APP_DIR" ]; then
    die "deployment directory is unreadable (permission denied): $APP_DIR"
  fi
  APP_DIR="$(cd -- "$APP_DIR" && pwd -P)"
  ENV_FILE="$APP_DIR/.env"
  [ -f "$APP_DIR/docker-compose.yml" ] || die "docker-compose.yml was not found in $APP_DIR"
  [ -f "$ENV_FILE" ] || die ".env was not found in $APP_DIR"
  if [ ! -r "$APP_DIR/docker-compose.yml" ] || [ ! -r "$ENV_FILE" ]; then
    die "deployment directory is unreadable (permission denied): $APP_DIR"
  fi
  [ ! -L "$ENV_FILE" ] || die ".env must not be a symbolic link"

  if [ -z "$BACKUP_ROOT" ]; then
    BACKUP_ROOT="${APP_DIR}-backups"
  fi
  BACKUP_ROOT="$(canonicalize_path "$BACKUP_ROOT")" || \
    die "could not resolve backup directory: $BACKUP_ROOT"
  BACKUP_ROOT="${BACKUP_ROOT%/}"
  [ -n "$BACKUP_ROOT" ] || BACKUP_ROOT="/"
  case "$BACKUP_ROOT" in
    /|/root|/home|/var|/opt|/tmp)
      die "refusing to use a broad directory as the backup root: $BACKUP_ROOT"
      ;;
  esac
  case "$BACKUP_ROOT" in
    "$APP_DIR"|"$APP_DIR"/*)
      die "backup directory must be outside the deployment directory"
      ;;
  esac
}

# --- interactive install discovery (plain `curl … | bash`, no --dir) -------
# Reads only /dev/tty; never writes. Candidates: current directory, the
# working dir of the running secretvault-mcp/postgres containers (Compose
# labels), then common install locations. A candidate must be a readable
# directory holding both docker-compose.yml and .env, with a SecretVault
# service and settings (not an unrelated Compose project). Never guesses
# between several installs: a default is offered only for the current
# directory or a sole candidate.

tty_available() { (exec < /dev/tty) 2>/dev/null; }

install_dir_issue() {
  local d="$1" env_name=".env"
  [ -e "$d" ] || { printf '%s' "does not exist"; return 0; }
  [ -d "$d" ] || { printf '%s' "is not a directory"; return 0; }
  if [ ! -r "$d" ] || [ ! -x "$d" ]; then
    printf '%s' "is unreadable (permission denied)"; return 0
  fi
  [ -f "$d/docker-compose.yml" ] || { printf '%s' "docker-compose.yml was not found"; return 0; }
  [ -f "$d/$env_name" ] || { printf '%s' "$env_name was not found"; return 0; }
  if [ ! -r "$d/docker-compose.yml" ] || [ ! -r "$d/$env_name" ]; then
    printf '%s' "is unreadable (permission denied)"; return 0
  fi
  if ! grep -Eq '^[[:space:]]+secretvault-mcp:[[:space:]]*$' "$d/docker-compose.yml"; then
    printf '%s' "is not a SecretVault install"; return 0
  fi
  # Require a non-empty master key value: a checkout whose .env has only
  # empty key lines (SECRETVAULT_MASTER_KEY= or ='') is not an install.
  if ! grep -Eq "^[[:space:]]*(export[[:space:]]+)?SECRETVAULT_(MASTER_KEY|MASTER_KEY_FILE)=([^[:space:]'\"]|'[^']|\"[^\"])" "$d/$env_name"; then
    printf '%s' "is not a SecretVault install"; return 0
  fi
}

discover_candidates() {
  CANDIDATES=()
  UNREADABLE_CANDIDATES=()
  local d="" known=""
  _add_candidate() {
    d="$1"
    [ -n "$d" ] && [ -d "$d" ] || return 0
    local canon="" issue=""
    canon="$(cd -- "$d" 2>/dev/null && pwd -P || true)"
    [ -n "$canon" ] || canon="$d"
    issue="$(install_dir_issue "$canon")"
    if [ -z "$issue" ]; then
      for known in "${CANDIDATES[@]:-}"; do [ "$known" = "$canon" ] && return 0; done
      CANDIDATES+=("$canon")
    elif [ "$issue" = "is unreadable (permission denied)" ]; then
      for known in "${UNREADABLE_CANDIDATES[@]:-}"; do [ "$known" = "$canon" ] && return 0; done
      UNREADABLE_CANDIDATES+=("$canon")
    fi
  }
  _add_candidate "$PWD"
  _add_candidate "$PWD/secretvault"
  if command -v docker >/dev/null 2>&1; then
    for _c in secretvault-mcp secretvault-postgres; do
      d="$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' "$_c" 2>/dev/null || true)"
      _add_candidate "$d"
    done
  fi
  _add_candidate "/opt/secretvault"
  _add_candidate "/srv/secretvault"
  [ -n "${HOME:-}" ] && _add_candidate "$HOME/secretvault"
}

resolve_picked_path() {
  local input="$1" canon="" issue=""
  [ -n "$input" ] || return 1
  if [ -d "$input" ]; then
    canon="$(cd -- "$input" 2>/dev/null && pwd -P || true)"
    [ -n "$canon" ] || canon="$input"
  else
    canon="$input"
  fi
  issue="$(install_dir_issue "$canon")"
  if [ -n "$issue" ]; then
    echo "Cannot use '$input': $issue. Please try another path." >&2
    return 1
  fi
  APP_DIR="$canon"
  return 0
}

pick_interactive_dir() {
  local default_idx="" answer="" i=1
  notice "SecretVault server updater"
  discover_candidates
  if [ "${#UNREADABLE_CANDIDATES[@]}" -gt 0 ]; then
    echo "Unreadable SecretVault install location(s) detected:"
    for d in "${UNREADABLE_CANDIDATES[@]}"; do
      printf '  %s — unreadable (permission denied)\n' "$d"
    done
    echo "Re-run as the user that owns the install (or with sufficient permissions) to upgrade it."
  fi
  if [ "${#CANDIDATES[@]}" -eq 0 ]; then
    echo "No existing SecretVault install was detected (looked in the current directory, running containers, and common locations)."
    while true; do
      read -r -p "Enter the path to your SecretVault install (or q to quit): " answer < /dev/tty || die "update cancelled; nothing was changed"
      case "$answer" in ""|q|Q) die "update cancelled; nothing was changed" ;; esac
      if resolve_picked_path "$answer"; then return 0; fi
    done
  fi
  echo "Existing SecretVault install(s) found:"
  for d in "${CANDIDATES[@]}"; do
    local mode="external PostgreSQL" cur=""
    sv_env_is_bundled "$d/.env" && mode="bundled PostgreSQL"
    cur="$(git -C "$d" rev-parse --short HEAD 2>/dev/null || echo 'not a git checkout')"
    printf '  %s) %s\n     database: %s | current: %s\n' "$i" "$d" "$mode" "$cur"
    i=$((i + 1))
  done
  echo "     target release: ${RELEASE_REF:0:12}…"
  if [ "${CANDIDATES[0]}" = "$PWD" ] || [ "${#CANDIDATES[@]}" -eq 1 ]; then default_idx=1; fi
  while true; do
    if [ -n "$default_idx" ]; then
      read -r -p "Select an install [1-${#CANDIDATES[@]}] (default $default_idx), type a path, or q to quit: " answer < /dev/tty || die "update cancelled; nothing was changed"
    else
      read -r -p "Select an install [1-${#CANDIDATES[@]}], type a path, or q to quit: " answer < /dev/tty || die "update cancelled; nothing was changed"
    fi
    case "$answer" in
      q|Q) die "update cancelled; nothing was changed" ;;
      "")
        [ -n "$default_idx" ] || { echo "Please pick a number or type a path — several installs exist, so nothing is preselected."; continue; }
        APP_DIR="${CANDIDATES[$((default_idx - 1))]}"; return 0 ;;
      *)
        if [[ "$answer" =~ ^[0-9]+$ ]]; then
          if [ "$answer" -ge 1 ] && [ "$answer" -le "${#CANDIDATES[@]}" ]; then
            APP_DIR="${CANDIDATES[$((answer - 1))]}"; return 0
          fi
          echo "Please enter a number between 1 and ${#CANDIDATES[@]}, a path, or q."
        else
          if resolve_picked_path "$answer"; then return 0; fi
        fi
        ;;
    esac
  done
}

validate_commit() {
  [[ "$1" =~ $COMMIT_SHA_RE ]]
}

curl_get() {
  local url="$1" proto='=https' err_file="" resp=""
  case "$url" in
    https://*) ;;
    http://*) proto='=http' ;;
    *) die "unsupported release API URL '${url}'" ;;
  esac
  err_file="$(mktemp)" || die "could not create temporary file for curl stderr"
  CURL_BODY=""
  CURL_CODE=""
  if ! resp="$(curl --silent --show-error --location --proto "$proto" --tlsv1.2 \
    --max-time 30 -H 'Accept: application/vnd.github+json' \
    -H 'User-Agent: secretvault-server-updater' \
    -w $'\n%{http_code}' "$url" 2>"$err_file")"; then
    CURL_BODY="$(cat "$err_file" 2>/dev/null || true)"
    rm -f -- "$err_file"
    return 1
  fi
  rm -f -- "$err_file"
  CURL_CODE="${resp##*$'\n'}"
  CURL_BODY="${resp%$'\n'*}"
}

check_release_relation() {
  local current_commit="$1" is_shallow=""
  [ "$EXPLICIT_REF" = false ] || return 0
  if [ "$current_commit" = "$RELEASE_REF" ]; then
    return 0
  fi
  is_shallow="$(git -C "$APP_DIR" rev-parse --is-shallow-repository 2>/dev/null || echo true)"
  if [ "$is_shallow" != "true" ] && git -C "$APP_DIR" cat-file -e "${RELEASE_REF}^{commit}" 2>/dev/null; then
    if git -C "$APP_DIR" merge-base --is-ancestor "$RELEASE_REF" "$current_commit" 2>/dev/null; then
      ok "deployment checkout (${current_commit:0:12}…) is already ahead of the latest release (${RELEASE_REF:0:12}…); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
      exit 0
    fi
    if git -C "$APP_DIR" merge-base --is-ancestor "$current_commit" "$RELEASE_REF" 2>/dev/null; then
      return 0
    fi
    die "deployment checkout (${current_commit:0:12}…) has diverged from the latest release (${RELEASE_REF:0:12}…); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
  fi
  # Shallow clone (e.g. install-server.sh --depth 1) or release commit not yet
  # local: ask the compare API without mutating or unshallowing the checkout.
  local compare_url="${UPDATE_API_URL%/releases/latest}/compare/${RELEASE_REF}...${current_commit}" status=""
  curl_get "$compare_url" \
    || die "could not compare installed commit '${current_commit:0:12}…' with latest release '${RELEASE_REF:0:12}…'; nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
  if [ "$CURL_CODE" = "403" ] || [ "$CURL_CODE" = "429" ]; then
    die "GitHub API rate limit exceeded (HTTP ${CURL_CODE}) while checking installed version; nothing was changed. Pass --ref <40-char-commit-sha> or retry later"
  fi
  [ "$CURL_CODE" = "200" ] \
    || die "could not compare installed commit '${current_commit:0:12}…' with latest release '${RELEASE_REF:0:12}…' (HTTP ${CURL_CODE}); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
  status="$(printf '%s' "$CURL_BODY" \
    | grep -oE '"status"[[:space:]]*:[[:space:]]*"[^"]+"' \
    | head -n 1 \
    | sed -E 's/.*"([^"]+)"$/\1/' || true)"
  if [ "$status" = "ahead" ]; then
    ok "deployment checkout (${current_commit:0:12}…) is already ahead of the latest release (${RELEASE_REF:0:12}…); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
    exit 0
  fi
  if [ "$status" != "behind" ] && [ "$status" != "identical" ]; then
    die "could not prove installed commit '${current_commit:0:12}…' is behind or identical to latest release '${RELEASE_REF:0:12}…' (status: '${status:-missing}'); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
  fi
}

resolve_release_ref() {
  if [ -z "$RELEASE_REF" ]; then
    require_command curl
    require_command git
    local tag="" ls_out=""
    curl_get "$UPDATE_API_URL" \
      || die "failed to look up the latest GitHub Release from ${UPDATE_API_URL}: ${CURL_BODY}"
    if [ "$CURL_CODE" = "403" ] || [ "$CURL_CODE" = "429" ]; then
      die "GitHub API rate limit exceeded (HTTP ${CURL_CODE}) while looking up the latest release; pass --ref <40-char-commit-sha> or retry later"
    fi
    [ "$CURL_CODE" = "200" ] || die "latest GitHub Release lookup failed (HTTP ${CURL_CODE}) from ${UPDATE_API_URL}; pass --ref <40-char-commit-sha> or retry later"
    tag="$(printf '%s' "$CURL_BODY" \
      | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' \
      | head -n 1 \
      | sed -E 's/.*"([^"]+)"$/\1/' || true)"
    [ -n "$tag" ] && [[ "$tag" =~ ^[A-Za-z0-9._-]+$ ]] \
      || die "latest GitHub Release response did not contain a valid tag_name"
    ls_out="$(GIT_TERMINAL_PROMPT=0 git ls-remote --tags "$UPDATE_REPOSITORY_URL" "refs/tags/${tag}" "refs/tags/${tag}^{}" 2>/dev/null || true)"
    RELEASE_REF="$(printf '%s\n' "$ls_out" | awk -v ref="refs/tags/${tag}^{}" '$2 == ref { print $1; exit }')"
    [ -n "$RELEASE_REF" ] || RELEASE_REF="$(printf '%s\n' "$ls_out" | awk -v ref="refs/tags/${tag}" '$2 == ref { print $1; exit }')"
    validate_commit "$RELEASE_REF" \
      || die "could not resolve release tag '${tag}' to a 40-character commit SHA"
  fi
  validate_commit "$RELEASE_REF" || die "release ref must be an exact 40-character commit SHA; mutable tags are refused"
  RELEASE_REF="$(printf '%s' "$RELEASE_REF" | tr '[:upper:]' '[:lower:]')"
}

select_compose_binary() {
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_BIN=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_BIN=(docker-compose)
  else
    die "Docker Compose was not found"
  fi
}

compose() {
  "${COMPOSE_BIN[@]}" --env-file "$ENV_FILE" "${COMPOSE_FILES[@]}" "$@"
}

detect_compose_mode() {
  local labels="" label_dir="" label_dir_real=""
  # Ignore containers named secretvault-mcp from another Compose project:
  # only trust Compose labels whose working_dir is the selected install.
  label_dir="$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' \
    secretvault-mcp 2>/dev/null || true)"
  if [ -n "$label_dir" ]; then
    label_dir_real="$(cd -- "$label_dir" 2>/dev/null && pwd -P || printf '%s' "$label_dir")"
    if [ "$label_dir_real" = "$APP_DIR" ]; then
      labels="$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.config_files" }}' \
        secretvault-mcp 2>/dev/null || true)"
    fi
  fi

  if [ "$COMPOSE_MODE" = "auto" ]; then
    USE_BUNDLED=false
    USE_CADDY=false
    USE_DIST=false
    if [[ "$labels" == *docker-compose.bundled.yml* ]] || \
       { [ -z "$labels" ] && sv_env_is_bundled "$ENV_FILE"; }; then
      USE_BUNDLED=true
    fi
    [[ "$labels" == *docker-compose.caddy.yml* ]] && USE_CADDY=true
    [[ "$labels" == *docker-compose.dist.yml* ]] && USE_DIST=true
  else
    case "$COMPOSE_MODE" in
      external) ;;
      bundled) USE_BUNDLED=true ;;
      caddy) USE_CADDY=true ;;
      bundled-caddy) USE_BUNDLED=true; USE_CADDY=true ;;
      dist) USE_DIST=true ;;
      *) die "unsupported SECRETVAULT_COMPOSE_MODE '$COMPOSE_MODE'" ;;
    esac
  fi

  [ "$USE_DIST" = false ] || die "registry-image deployments are not handled by this source updater; use the registry-image procedure in docs/upgrade.md"

  COMPOSE_FILES=(-f "$APP_DIR/docker-compose.yml")
  if [ "$USE_BUNDLED" = true ]; then
    [ -f "$APP_DIR/docker-compose.bundled.yml" ] || die "bundled Compose overlay is missing"
    COMPOSE_FILES+=(-f "$APP_DIR/docker-compose.bundled.yml")
  fi
  if [ "$USE_CADDY" = true ]; then
    [ -f "$APP_DIR/docker-compose.caddy.yml" ] || die "Caddy Compose overlay is missing"
    COMPOSE_FILES+=(-f "$APP_DIR/docker-compose.caddy.yml")
  fi
}

check_backup_tools() {
  # External/shared/HA backups run host pg_dump/pg_dumpall against
  # SECRETVAULT_DATABASE_URL. Check before any backup, fetch, or deploy work
  # so a missing tool fails fast instead of mid-upgrade. Bundled mode dumps
  # inside the postgres container, so host tools are not required there.
  if [ "$USE_BUNDLED" = false ]; then
    require_command pg_dump
    require_command pg_dumpall
  fi
}

render_bundled_init_sql() {
  # Render the untracked init SQL the bundled postgres container mounts on
  # first boot, from the tracked template + the preserved password (shared
  # helper). A missing password warns instead of failing the upgrade: an
  # existing volume already has its roles, so the render only matters for a
  # fresh volume, where Compose will surface the problem loudly.
  [ "$USE_BUNDLED" = true ] || return 0
  [ -f "$APP_DIR/bundled/postgres-init.sql" ] || return 0
  if ! sv_render_bundled_init "$APP_DIR"; then
    warn "no SV_AUTHENTICATOR_PASSWORD found; leaving bundled/postgres-init.rendered.sql untouched"
  fi
}

heal_legacy_bundled_init() {
  # Installs made before the installer stopped editing tracked files have a
  # stamped password in bundled/postgres-init.sql, which makes the checkout
  # look dirty and blocks the update. main() calls this only after ref
  # validation, detached/staged checks, the lock, and confirmation. It
  # restores the tracked template only when the stamped password line is
  # the sole difference from HEAD; any other local change stops the update.
  [ "$USE_BUNDLED" = true ] || return 0
  [ -f "$APP_DIR/bundled/postgres-init.sql" ] || return 0
  git -C "$APP_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0
  if git -C "$APP_DIR" diff --quiet HEAD -- bundled/postgres-init.sql 2>/dev/null; then
    return 0
  fi
  if [ "$DRY_RUN" = true ]; then
    notice "legacy installer-stamped bundled/postgres-init.sql detected; a real run would preserve its password and restore the tracked template"
    return 0
  fi

  local stamped=""
  local head_content=""
  local work_content=""
  local expected=""
  stamped="$(sv_stamped_authenticator_password "$APP_DIR")"
  head_content="$(git -C "$APP_DIR" show HEAD:bundled/postgres-init.sql)" || \
    die "cannot read bundled/postgres-init.sql from HEAD; refusing to discard local changes"
  work_content="$(cat "$APP_DIR/bundled/postgres-init.sql")"
  if [ -z "$stamped" ] || [ "$stamped" = "__SV_AUTHENTICATOR_PASSWORD__" ]; then
    die "bundled/postgres-init.sql differs from HEAD without a stamped authenticator password; refusing to discard local changes — inspect, commit, or revert it manually, then re-run"
  fi
  expected="$(sv_literal_replace "$head_content" "__SV_AUTHENTICATOR_PASSWORD__" "$stamped")"
  if [ "$expected" != "$work_content" ]; then
    die "bundled/postgres-init.sql has local changes beyond the legacy stamped authenticator password; refusing to discard them — inspect, commit, or revert it manually, then re-run"
  fi

  # Persist the recovered password to .env when .env has none, so later
  # renders keep using it after the tracked template is restored (and do
  # not warn that no password was found).
  local env_pw=""
  env_pw="$(sv_env_value "$ENV_FILE" SV_AUTHENTICATOR_PASSWORD || true)"
  if [ -z "$env_pw" ] || [ "$env_pw" = "__SV_AUTHENTICATOR_PASSWORD__" ]; then
    # Edit only this key in a same-directory temp file (every other line,
    # comment, and unknown key preserved), keep the original mode, then
    # atomically rename over .env.
    local env_tmp=""
    env_tmp="$(mktemp "$APP_DIR/.env.tmp.XXXXXX")"
    sv_env_apply "$ENV_FILE" "$env_tmp" "SV_AUTHENTICATOR_PASSWORD=$stamped" || \
      { rm -f "$env_tmp"; die "could not update .env in place; original left untouched"; }
    chmod "$(sv_file_mode "$ENV_FILE")" "$env_tmp"
    mv "$env_tmp" "$ENV_FILE"
  fi

  git -C "$APP_DIR" checkout HEAD -- bundled/postgres-init.sql
  render_bundled_init_sql
  # The heal may have been the only tracked difference check_git_state saw.
  if git -C "$APP_DIR" diff --quiet; then
    TRACKED_DIRTY=false
  else
    TRACKED_DIRTY=true
  fi
  ok "restored legacy installer-stamped bundled/postgres-init.sql (authenticator password preserved in .env)"
}

check_git_state() {
  git -C "$APP_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || \
    die "$APP_DIR is not a Git checkout; the safe updater will not overwrite a non-Git deployment"
  require_command git
  [ -n "$(git -C "$APP_DIR" branch --show-current)" ] || \
    die "deployment checkout is detached; no changes were made. Create branch 'main' at the current commit with: git -C \"$APP_DIR\" checkout -b main"

  if ! git -C "$APP_DIR" diff --cached --quiet; then
    die "tracked changes are present in $APP_DIR; commit or stash them before upgrading"
  fi
  if ! git -C "$APP_DIR" diff --quiet; then
    TRACKED_DIRTY=true
    warn "tracked files differ from the current Git commit; the updater will only adopt them if they exactly match the requested release"
  fi

  local untracked_count=""
  untracked_count="$(git -C "$APP_DIR" status --porcelain --untracked-files=all | awk 'substr($0, 1, 2) == "??" { count++ } END { print count + 0 }')"
  if [ "$untracked_count" -gt 0 ]; then
    warn "$untracked_count untracked file(s) will be preserved; the Git update will stop if a release would overwrite one"
  fi
}

acquire_lock() {
  mkdir -p "$BACKUP_ROOT"
  chmod 700 "$BACKUP_ROOT"
  local lock_file="$BACKUP_ROOT/.server-upgrade.lock"
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$lock_file"
    flock -n 9 || die "another SecretVault server update is already running"
  else
    die "flock is required to prevent concurrent server updates"
  fi
}

confirm_plan() {
  notice "SecretVault server update plan"
  echo "  Deployment: $APP_DIR"
  echo "  Release:    ${RELEASE_REF:0:12}…"
  if [ "$USE_BUNDLED" = true ]; then
    echo "  Database:   bundled PostgreSQL Compose service"
  else
    echo "  Database:   external PostgreSQL (including shared/HA deployments)"
  fi
  if [ "$USE_CADDY" = true ]; then
    echo "  TLS:        Caddy Compose overlay"
  fi
  echo "  Backup:     $BACKUP_ROOT"

  [ "$DRY_RUN" = true ] && return 0
  [ "$ASSUME_YES" = true ] && return 0

  if (exec < /dev/tty) 2>/dev/null; then
    local answer=""
    read -r -p "Continue with the update? A backup will be created first. [y/N] " answer < /dev/tty || \
      die "non-interactive update requires --yes"
    [[ "$answer" =~ ^[Yy]$ ]] || die "update cancelled"
  else
    die "non-interactive update requires --yes"
  fi
}

prepare_backup_dir() {
  local timestamp=""
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  BACKUP_DIR="$BACKUP_ROOT/$timestamp"
  if [ -e "$BACKUP_DIR" ]; then
    BACKUP_DIR="${BACKUP_DIR}-$$"
  fi
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
}

backup_project() {
  notice "Creating deployment backup"
  cp -- "$ENV_FILE" "$BACKUP_DIR/.env"
  chmod 600 "$BACKUP_DIR/.env"

  tar -czf "$BACKUP_DIR/secretvault-project.tgz" \
    --exclude='./.git' \
    --exclude='./.env' \
    --exclude='./.env.*' \
    --exclude='./node_modules' \
    --exclude='./dist' \
    --exclude='*.key' \
    --exclude='*.dump' \
    --exclude='*.log' \
    -C "$APP_DIR" .
}

prepare_password_safe_dsn() {
  local url="$1"
  local user_prefix=""
  local encoded_password=""
  local authority=""
  PG_DSN="$url"
  unset PGPASSWORD

  # Remove the password from the process argument while passing it through the
  # environment accepted by libpq. URL-escaped @ characters remain safe here;
  # the first unescaped @ terminates the user-info component.
  if [[ "$url" =~ ^(postgres(ql)?://[^:/@]+):([^@]*)@(.*)$ ]]; then
    user_prefix="${BASH_REMATCH[1]}"
    encoded_password="${BASH_REMATCH[3]}"
    authority="${BASH_REMATCH[4]}"
    PGPASSWORD="$(url_decode_component "$encoded_password")"
    PG_DSN="${user_prefix}@${authority}"
    export PGPASSWORD
  fi
}

url_decode_component() {
  local encoded="$1"
  local decoded=""
  local index=0
  local char=""
  local hex=""
  local byte=""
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

backup_database() {
  notice "Creating database backup"
  if [ "$USE_BUNDLED" = true ]; then
    local postgres_user="secretvault"
    local postgres_db="secretvault"
    postgres_user="$(sv_env_value "$ENV_FILE" POSTGRES_USER || printf '%s' 'secretvault')"
    postgres_db="$(sv_env_value "$ENV_FILE" POSTGRES_DB || printf '%s' 'secretvault')"
    [ -n "$postgres_user" ] || postgres_user="secretvault"
    [ -n "$postgres_db" ] || postgres_db="secretvault"
    compose ps -q postgres | grep -q . || die "bundled postgres service is not running; start the stack before upgrading"
    compose exec -T postgres pg_dump -U "$postgres_user" -d "$postgres_db" \
      --schema=secretvault --format=custom > "$BACKUP_DIR/secretvault.pg_dump"
    compose exec -T postgres pg_dumpall -U "$postgres_user" --globals-only > "$BACKUP_DIR/postgres-globals.sql"
  else
    require_command pg_dump
    require_command pg_dumpall
    local database_url=""
    database_url="$(sv_env_value "$ENV_FILE" SECRETVAULT_DATABASE_URL || true)"
    [ -n "$database_url" ] || die "SECRETVAULT_DATABASE_URL is missing from .env"
    local PG_DSN=""
    prepare_password_safe_dsn "$database_url"
    pg_dump --dbname="$PG_DSN" --schema=secretvault --format=custom \
      --file="$BACKUP_DIR/secretvault.pg_dump"
    pg_dumpall --dbname="$PG_DSN" --globals-only > "$BACKUP_DIR/postgres-globals.sql"
    unset PGPASSWORD PG_DSN
  fi
}

write_backup_manifest() {
  printf 'created_utc=%s\nrelease=%s\ncompose_mode=%s\nbundled_postgres=%s\ncaddy_overlay=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$RELEASE_REF" "$COMPOSE_MODE" \
    "$USE_BUNDLED" "$USE_CADDY" > "$BACKUP_DIR/metadata.txt"

  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$BACKUP_DIR" && sha256sum .env secretvault-project.tgz secretvault.pg_dump postgres-globals.sql metadata.txt > SHA256SUMS)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$BACKUP_DIR" && shasum -a 256 .env secretvault-project.tgz secretvault.pg_dump postgres-globals.sql metadata.txt > SHA256SUMS)
  else
    die "sha256sum or shasum is required to manifest the backup"
  fi
  chmod 600 "$BACKUP_DIR/SHA256SUMS" "$BACKUP_DIR/metadata.txt"
  ok "Backup complete: $BACKUP_DIR"
}

backup_all() {
  prepare_backup_dir
  backup_project
  backup_database
  write_backup_manifest
}

fetch_release() {
  notice "Fetching immutable release ${RELEASE_REF:0:12}…"
  # Unshallow older shallow clones so grafted commits do not break merge-base / --ff-only.
  local -a fetch_args=(--no-tags)
  if [ "$(git -C "$APP_DIR" rev-parse --is-shallow-repository 2>/dev/null || echo false)" = "true" ]; then
    fetch_args+=(--unshallow)
  fi
  GIT_TERMINAL_PROMPT=0 git -C "$APP_DIR" fetch "${fetch_args[@]}" "$UPDATE_REPOSITORY_URL" "$RELEASE_REF"
  local fetched=""
  fetched="$(git -C "$APP_DIR" rev-parse FETCH_HEAD)"
  [ "$fetched" = "$RELEASE_REF" ] || die "fetched commit did not match the requested immutable release"
}

apply_release() {
  local branch=""
  branch="$(git -C "$APP_DIR" branch --show-current)"
  [ -n "$branch" ] || die "deployment checkout is detached; check it out on a release branch before upgrading"
  git -C "$APP_DIR" merge --ff-only --no-edit FETCH_HEAD
  local applied=""
  applied="$(git -C "$APP_DIR" rev-parse HEAD)"
  [ "$applied" = "$RELEASE_REF" ] || die "checkout did not advance to the requested release"
}

adopt_matching_release() {
  local target="$1"
  local branch=""
  local current=""
  branch="$(git -C "$APP_DIR" branch --show-current)"
  current="$(git -C "$APP_DIR" rev-parse HEAD)"

  # Compare every file in the target tree to the bytes already on disk. This
  # handles files introduced by the target release that are currently
  # untracked because a previous deployment copied them with rsync.
  while IFS= read -r -d '' path; do
    [ -e "$APP_DIR/$path" ] || [ -L "$APP_DIR/$path" ] || \
      die "requested release file is missing from the deployment: $path"
    local expected=""
    local actual=""
    expected="$(git -C "$APP_DIR" rev-parse "$target:$path")"
    actual="$(git -C "$APP_DIR" hash-object -- "$path")"
    [ "$actual" = "$expected" ] || \
      die "tracked checkout differs from the requested release; refusing to overwrite local changes"
  done < <(git -C "$APP_DIR" ls-tree -r -z --name-only "$target")

  # Also reject stale files that are tracked by the current checkout but were
  # removed by the target release. They would otherwise survive adoption.
  while IFS= read -r -d '' path; do
    if ! git -C "$APP_DIR" cat-file -e "$target:$path" 2>/dev/null && \
       { [ -e "$APP_DIR/$path" ] || [ -L "$APP_DIR/$path" ]; }; then
      die "tracked file would be removed by the requested release: $path"
    fi
  done < <(git -C "$APP_DIR" ls-files -z)

  # The working tree already contains the requested release (for example,
  # after a prior rsync deployment). Move only the branch ref and index; do not
  # rewrite any application file or remove any operator-owned untracked file.
  git -C "$APP_DIR" update-ref "refs/heads/$branch" "$target" "$current"
  git -C "$APP_DIR" read-tree "$target"
  git -C "$APP_DIR" diff --quiet "$target" -- || die "release adoption changed the tracked working tree unexpectedly"
  git -C "$APP_DIR" diff --cached --quiet || die "release adoption left staged changes unexpectedly"
  ok "adopted the already-deployed tracked files into the immutable Git release"
}

verify_compose_config() {
  compose config --quiet
}

wait_for_readiness() {
  notice "Waiting for SecretVault readiness"
  local attempts=60
  local attempt
  for attempt in $(seq 1 "$attempts"); do
    if compose exec -T secretvault-mcp wget -qO- http://127.0.0.1:3004/health/ready 2>/dev/null \
      | grep -q '"status":"ok"'; then
      ok "SecretVault is ready"
      return 0
    fi
    sleep 2
  done
  return 1
}

deploy_release() {
  notice "Applying the release with the existing Compose topology"
  verify_compose_config || die "updated Compose configuration is invalid; no container restart was attempted"
  if [ "$USE_BUNDLED" = true ]; then
    # Do not rely on Compose re-running a completed one-shot `migrate`
    # service during `up`: with the service container already exited 0,
    # `up` may skip it even when the new image carries a new migration, and
    # the app would start against the old schema. Build the new image, make
    # sure Postgres is up, then run migrations explicitly. The runner is
    # idempotent (history table) and NOTIFYs PostgREST to reload its schema
    # cache, so an already-running PostgREST picks up new tables/RPCs. A
    # migration failure aborts before any app container is touched.
    compose build || die "bundled image build failed; no container restart was attempted"
    compose up -d postgres || die "could not start the bundled postgres service"
    if ! compose run --rm migrate; then
      die "bundled database migrations failed (see migrate output above); the app was not restarted. Database backup is at: $BACKUP_DIR"
    fi
    ok "bundled migrations applied (migrate one-shot)"
  fi
  compose up -d --build
  if ! wait_for_readiness; then
    echo -e "${RED}SecretVault did not become ready after 120 seconds.${RESET}" >&2
    echo "The database backup is at: $BACKUP_DIR" >&2
    echo "Do not restore an older application image across forward-only migrations without also restoring the database backup." >&2
    echo "Inspect with: docker compose ${COMPOSE_FILES[*]} logs secretvault-mcp" >&2
    return 1
  fi
}

cleanup() {
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf -- "$WORK_DIR"
  fi
}

main() {
  # NOTE: never `exec < /dev/tty` here. Under `curl | bash -s`, stdin is the
  # script pipe and bash may not have buffered it all yet; replacing fd 0
  # would discard/hang on the unread remainder. The picker and the
  # confirmation prompt read /dev/tty explicitly instead.
  parse_args "$@"
  trap cleanup EXIT

  require_command awk
  require_command date
  require_command docker
  require_command grep
  require_command sed
  require_command tar
  require_command tr

  # No directory, no --yes, no terminal: there is nobody to ask, so fail
  # clearly before any fetch or file change.
  if [ "$DIR_EXPLICIT" = false ] && [ "$ASSUME_YES" = false ] && [ "$DRY_RUN" = false ] && ! tty_available; then
    die "no deployment directory given and no terminal available; re-run with --dir <path> --yes"
  fi
  # Resolve first (no helper needed): the release commit is pinned before the
  # helper is loaded, so a piped run fetches the helper from that exact commit.
  resolve_release_ref
  # Shared helpers (bundled detection, .env reads, init-SQL render). On any
  # fetch failure this dies here, before lock, backup, or checkout changes.
  # Loaded before discovery so the picker can report each install's mode.
  load_deploy_common "$PWD" "$RELEASE_REF" || \
    die "could not load scripts/deploy-common.sh at release ${RELEASE_REF:0:12}…; no changes were made"
  # Plain interactive run (no --dir, terminal present): show what was found
  # and let the user confirm, pick another install, or type a path. Scripted
  # runs pass --dir (and --yes unattended) and skip this entirely.
  if [ "$DIR_EXPLICIT" = false ] && [ "$ASSUME_YES" = false ] && tty_available; then
    pick_interactive_dir
  fi
  validate_app_dir
  select_compose_binary
  detect_compose_mode
  check_backup_tools
  check_git_state

  local current_commit=""
  current_commit="$(git -C "$APP_DIR" rev-parse HEAD)"
  if [ "$current_commit" = "$RELEASE_REF" ]; then
    ok "deployment checkout is already at ${RELEASE_REF:0:12}…"
    verify_compose_config || die "current Compose configuration is invalid; no update was attempted"
    confirm_plan
    if [ "$DRY_RUN" = true ]; then
      heal_legacy_bundled_init
      ok "dry run complete; no files or containers were changed"
      exit 0
    fi
    # Re-applying can heal the checkout/.env and restart containers, so back
    # up first just like the normal path. Nothing is written before confirm.
    acquire_lock
    backup_all
    heal_legacy_bundled_init
    render_bundled_init_sql
    deploy_release
    sv_install_server_shim "$APP_DIR" || warn "could not install the 'secretvault update' shim; re-run the upgrade later to add it"
    ok "deployment re-applied and verified at ${RELEASE_REF:0:12}…"
    exit 0
  fi

  check_release_relation "$current_commit"

  verify_compose_config || die "current Compose configuration is invalid; no update was attempted"
  confirm_plan
  if [ "$DRY_RUN" = true ]; then
    heal_legacy_bundled_init
    ok "dry run complete; no files or containers were changed"
    exit 0
  fi
  # Lock and backup only after confirmation, so declining (or Ctrl-C at the
  # prompt) leaves no lock file, backup directory, or other trace on disk.
  acquire_lock
  backup_all
  # After backup + lock + confirmation: restore a legacy stamped template
  # (sole-difference validated) so the fast-forward below can apply.
  heal_legacy_bundled_init
  fetch_release
  if [ "$EXPLICIT_REF" = false ]; then
    if git -C "$APP_DIR" merge-base --is-ancestor "$RELEASE_REF" "$current_commit" 2>/dev/null; then
      ok "deployment checkout (${current_commit:0:12}…) is already ahead of the latest release (${RELEASE_REF:0:12}…); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
      exit 0
    fi
    if ! git -C "$APP_DIR" merge-base --is-ancestor "$current_commit" "$RELEASE_REF" 2>/dev/null; then
      die "deployment checkout (${current_commit:0:12}…) has diverged from the latest release (${RELEASE_REF:0:12}…); nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit."
    fi
  fi
  if [ "$TRACKED_DIRTY" = true ]; then
    adopt_matching_release "$RELEASE_REF"
  else
    apply_release
  fi
  render_bundled_init_sql
  deploy_release
  sv_install_server_shim "$APP_DIR" || warn "could not install the 'secretvault update' shim; re-run the upgrade later to add it"

  echo -e "${GREEN}========================================================================${RESET}"
  echo -e "${GREEN}       SecretVault server update completed successfully                 ${RESET}"
  echo -e "${GREEN}========================================================================${RESET}"
  echo "  Release: ${RELEASE_REF}"
  echo "  Backup:  $BACKUP_DIR"
}

main "$@"
