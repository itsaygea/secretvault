#!/usr/bin/env bash

# ==============================================================================
# SecretVault Client Setup Wizard 1-Liner Script
# Supports:
# curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-client.sh | bash
#
# Supply-chain hardening (SV-AUD-012): without --ref or SECRETVAULT_RELEASE_TAG,
# this resolves the latest GitHub Release tag to its 40-char commit SHA and
# refuses to fall back to `main` if lookup fails or is rate-limited.
# For an explicit commit, pass --ref <40-char commit SHA> or export
# SECRETVAULT_RELEASE_TAG=<40-char commit SHA>. Requires git.
# ==============================================================================

set -euo pipefail

main() {
  # ANSI Colors
  CYAN="\033[1;36m"
  GREEN="\033[1;32m"
  YELLOW="\033[1;33m"
  RED="\033[1;31m"
  RESET="\033[0m"

  VERSION="v0.2.1"

  if [ -n "${SECRETVAULT_TARBALL_SHA256+x}" ]; then
    echo -e "${RED}Error: SECRETVAULT_TARBALL_SHA256 is not supported (tarball installs were removed); use --ref <40-char-commit-sha> with git instead.${RESET}" >&2
    exit 1
  fi

  CLI_REF=""
  SETUP_ARGS=()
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
      *)
        SETUP_ARGS+=("$1")
        shift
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

  echo -e "${CYAN}"
  echo "════════════════════════════════════════════════════════════════════════"
  echo "       ⚡ SecretVault Client Setup & Tool Configurator (${VERSION})      "
  echo "════════════════════════════════════════════════════════════════════════"
  echo -e "${RESET}"

  # 1. Verify Node.js & npx
  if ! command -v node &>/dev/null; then
    echo -e "${RED}Error: Node.js (version 22+) is required to run SecretVault Client Setup.${RESET}" >&2
    echo "Please install Node.js from https://nodejs.org or using your system package manager."
    exit 1
  fi

  if ! command -v npx &>/dev/null; then
    echo -e "${RED}Error: npx is required to launch SecretVault Client Setup.${RESET}" >&2
    exit 1
  fi

  if ! command -v git &>/dev/null; then
    echo -e "${RED}Error: git is required to install SecretVault CLI. Install git and re-run.${RESET}" >&2
    exit 1
  fi

  echo -e "${GREEN}✓ Node.js $(node -v) detected.${RESET}\n"

  # 2. Launch Client Setup Wizard
  echo -e "${CYAN}Fetching SecretVault setup wizard...${RESET}\n"

  TMP_DIR=$(mktemp -d)
  cleanup() {
    rm -rf "$TMP_DIR"
  }
  trap cleanup EXIT

  json_field() {
    node -e 'const d = JSON.parse(require("node:fs").readFileSync(0, "utf8")); const v = d && typeof d === "object" && !Array.isArray(d) ? d[process.argv[1]] : undefined; if (typeof v === "string") process.stdout.write(v);' "$1" 2>/dev/null || true
  }

  curl_get() {
    local url="$1" proto='=https' err_file="$TMP_DIR/curl-err.$$" resp=""
    case "$url" in
      https://*) ;;
      http://*) proto='=http' ;;
      *)
        echo -e "${RED}Error: unsupported release API URL '${url}'.${RESET}" >&2
        return 1
        ;;
    esac
    CURL_BODY=""
    CURL_CODE=""
    if ! resp="$(curl --silent --show-error --location --proto "$proto" --tlsv1.2 \
      --max-time 30 -H 'Accept: application/vnd.github+json' \
      -H 'User-Agent: secretvault-client-installer' \
      -w $'\n%{http_code}' "$url" 2>"$err_file")"; then
      CURL_BODY="$(cat "$err_file" 2>/dev/null || true)"
      rm -f "$err_file"
      return 1
    fi
    rm -f "$err_file"
    CURL_CODE="${resp##*$'\n'}"
    CURL_BODY="${resp%$'\n'*}"
  }

  detect_installed_commit() {
    local marker="$HOME/.local/share/secretvault-cli/current-commit"
    if [ -f "$marker" ]; then
      local val=""
      val="$(tr -d '[:space:]' < "$marker" | tr '[:upper:]' '[:lower:]')"
      if [[ "$val" =~ ^[0-9a-f]{40}$ ]]; then
        printf '%s' "$val"
        return 0
      fi
      return 2
    fi
    # Older installers did not write current-commit; inspect the linked runtime
    # path (matching update.ts) before falling back to unknown.
    local bin_path="$HOME/.local/bin/secretvault"
    if [ -e "$bin_path" ] || [ -L "$bin_path" ]; then
      # Our marked server-only shim is no client; the install below replaces
      # it (rm -f on the same path) instead of aborting as an unknown install.
      if grep -q '^# secretvault-server-shim:' "$bin_path" 2>/dev/null; then
        return 1
      fi
      local real=""
      real="$(node -e 'try { process.stdout.write(require("node:fs").realpathSync(process.argv[1])); } catch {}' "$bin_path")"
      if [[ "$real" =~ (^|/)secretvault-cli/([0-9a-fA-F]{40})/packages/mcp-server/dist/index\.js$ ]]; then
        printf '%s' "${BASH_REMATCH[2]}" | tr '[:upper:]' '[:lower:]'
        return 0
      fi
      return 2
    fi
    if [ -d "$HOME/.local/share/secretvault-cli" ]; then
      return 2
    fi
    return 1
  }

  # SV-AUD-012: resolve an immutable 40-char commit SHA from --ref,
  # SECRETVAULT_RELEASE_TAG, or the latest GitHub Release. Never falls back to main.
  REPO_URL="https://github.com/itsaygea/secretvault.git"
  RELEASE_REF="${CLI_REF:-${SECRETVAULT_RELEASE_TAG:-}}"
  EXPLICIT_REF=true
  if [ -z "$RELEASE_REF" ]; then
    EXPLICIT_REF=false
    if ! command -v curl &>/dev/null; then
      echo -e "${RED}Error: curl is required to resolve the latest SecretVault release. Install curl or pass --ref <40-char-commit-sha>.${RESET}" >&2
      exit 1
    fi
    API_URL="${SECRETVAULT_UPDATE_API_URL:-https://api.github.com/repos/itsaygea/secretvault/releases/latest}"
    curl_get "$API_URL" || {
      echo -e "${RED}Error: failed to look up the latest GitHub Release from ${API_URL}: ${CURL_BODY}${RESET}" >&2
      exit 1
    }
    if [ "$CURL_CODE" = "403" ] || [ "$CURL_CODE" = "429" ]; then
      echo -e "${RED}Error: GitHub API rate limit exceeded (HTTP ${CURL_CODE}) while looking up the latest release. Pass --ref <40-char-commit-sha> or retry later.${RESET}" >&2
      exit 1
    fi
    if [ "$CURL_CODE" != "200" ]; then
      echo -e "${RED}Error: latest GitHub Release lookup failed (HTTP ${CURL_CODE}) from ${API_URL}. Pass --ref <40-char-commit-sha> or retry later.${RESET}" >&2
      exit 1
    fi
    REL_TAG="$(printf '%s' "$CURL_BODY" | json_field tag_name)"
    if [ -z "$REL_TAG" ] || [[ ! "$REL_TAG" =~ ^[A-Za-z0-9._-]+$ ]]; then
      echo -e "${RED}Error: latest GitHub Release response did not contain a valid tag_name.${RESET}" >&2
      exit 1
    fi
    LS_OUT="$(GIT_TERMINAL_PROMPT=0 git ls-remote --tags "$REPO_URL" "refs/tags/${REL_TAG}" "refs/tags/${REL_TAG}^{}" 2>/dev/null || true)"
    RELEASE_REF="$(printf '%s\n' "$LS_OUT" | awk -v ref="refs/tags/${REL_TAG}^{}" '$2 == ref { print $1; exit }')"
    [ -n "$RELEASE_REF" ] || RELEASE_REF="$(printf '%s\n' "$LS_OUT" | awk -v ref="refs/tags/${REL_TAG}" '$2 == ref { print $1; exit }')"
    if [[ ! "$RELEASE_REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
      echo -e "${RED}Error: could not resolve release tag '${REL_TAG}' to a 40-character commit SHA.${RESET}" >&2
      exit 1
    fi
    RELEASE_REF="$(printf '%s' "$RELEASE_REF" | tr '[:upper:]' '[:lower:]')"
  elif [[ ! "$RELEASE_REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
    echo -e "${RED}Error: release ref '${RELEASE_REF}' must be an exact 40-character commit SHA; mutable refs are refused.${RESET}" >&2
    exit 1
  else
    RELEASE_REF="$(printf '%s' "$RELEASE_REF" | tr '[:upper:]' '[:lower:]')"
  fi

  if [ "$EXPLICIT_REF" = false ]; then
    INSTALLED_COMMIT=""
    DETECT_RC=0
    INSTALLED_COMMIT="$(detect_installed_commit)" || DETECT_RC=$?
    if [ "$DETECT_RC" -eq 2 ]; then
      echo -e "${RED}Error: an existing SecretVault CLI install was found, but its commit could not be determined; no changes were made. Pass --ref <40-char-commit-sha> to target a specific commit.${RESET}" >&2
      exit 1
    fi
    if [ "$DETECT_RC" -eq 0 ]; then
      if [ "$INSTALLED_COMMIT" = "$RELEASE_REF" ]; then
        echo -e "${GREEN}Installed SecretVault CLI (${INSTALLED_COMMIT:0:12}…) is already at the latest release (${RELEASE_REF:0:12}…). Nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit.${RESET}"
        exit 0
      fi
      API_URL="${SECRETVAULT_UPDATE_API_URL:-https://api.github.com/repos/itsaygea/secretvault/releases/latest}"
      COMPARE_URL="${API_URL%/releases/latest}/compare/${RELEASE_REF}...${INSTALLED_COMMIT}"
      curl_get "$COMPARE_URL" || {
        echo -e "${RED}Error: could not compare installed commit '${INSTALLED_COMMIT:0:12}…' with latest release '${RELEASE_REF:0:12}…'; no changes were made. Pass --ref <40-char-commit-sha> to target a specific commit.${RESET}" >&2
        exit 1
      }
      if [ "$CURL_CODE" = "403" ] || [ "$CURL_CODE" = "429" ]; then
        echo -e "${RED}Error: GitHub API rate limit exceeded (HTTP ${CURL_CODE}) while checking installed version. Pass --ref <40-char-commit-sha> or retry later.${RESET}" >&2
        exit 1
      fi
      if [ "$CURL_CODE" != "200" ]; then
        echo -e "${RED}Error: could not compare installed commit '${INSTALLED_COMMIT:0:12}…' with latest release '${RELEASE_REF:0:12}…' (HTTP ${CURL_CODE}); no changes were made. Pass --ref <40-char-commit-sha> to target a specific commit.${RESET}" >&2
        exit 1
      fi
      CMP_STATUS="$(printf '%s' "$CURL_BODY" | json_field status)"
      if [ "$CMP_STATUS" = "ahead" ]; then
        echo -e "${GREEN}Installed SecretVault CLI (${INSTALLED_COMMIT:0:12}…) is already ahead of the latest release (${RELEASE_REF:0:12}…). Nothing was changed. Pass --ref <40-char-commit-sha> to target a specific commit.${RESET}"
        exit 0
      fi
      if [ "$CMP_STATUS" != "behind" ] && [ "$CMP_STATUS" != "identical" ]; then
        echo -e "${RED}Error: could not prove installed commit '${INSTALLED_COMMIT:0:12}…' is behind or identical to latest release '${RELEASE_REF:0:12}…' (status: '${CMP_STATUS:-missing}'); no changes were made. Pass --ref <40-char-commit-sha> to target a specific commit.${RESET}" >&2
        exit 1
      fi
    fi
  fi

  echo -e "${CYAN}Cloning repository...${RESET}"
  echo -e "${GREEN}Fetching immutable release ref '${RELEASE_REF}'.${RESET}"
  git clone --depth 1 "$REPO_URL" "$TMP_DIR" &>/dev/null
  git -C "$TMP_DIR" fetch --depth 1 origin "$RELEASE_REF" &>/dev/null
  git -C "$TMP_DIR" checkout "$RELEASE_REF" &>/dev/null

  cd "$TMP_DIR"
  echo -e "${CYAN}Installing dependencies...${RESET}"
  npm ci --ignore-scripts &>/dev/null
  echo -e "${CYAN}Building packages...${RESET}"
  npm run build &>/dev/null

  # npm links local workspace packages back to their source directory. Keep a
  # persistent copy before installing globally so cleanup cannot leave broken
  # CLI links pointing into TMP_DIR.
  RUNTIME_VERSION="$(git -C "$TMP_DIR" rev-parse HEAD 2>/dev/null || printf '%s' "$RELEASE_REF" | tr -c '[:alnum:]._-' '-')"
  RUNTIME_DIR="$HOME/.local/share/secretvault-cli/$RUNTIME_VERSION"
  rm -rf "$RUNTIME_DIR"
  mkdir -p "$RUNTIME_DIR"
  cp -a "$TMP_DIR/." "$RUNTIME_DIR/"
  cd "$RUNTIME_DIR"

  echo -e "${CYAN}Installing SecretVault CLI binaries (secretvault, secretvault-cli, secretvault-mcp, securevault)...${RESET}"
  LOCAL_BIN_DIR="$HOME/.local/bin"
  rm -f "$LOCAL_BIN_DIR/secretvault" "$LOCAL_BIN_DIR/secretvault-cli" "$LOCAL_BIN_DIR/secretvault-mcp" "$LOCAL_BIN_DIR/securevault" "$LOCAL_BIN_DIR/securevault-cli" &>/dev/null || true
  # SV-AUD-012: install is fail-closed — a failed CLI install must surface, not be swallowed.
  NPM_GLOBAL_PREFIX="$(npm prefix -g 2>/dev/null || true)"
  if [ -n "$NPM_GLOBAL_PREFIX" ] && npm install -g ./packages/mcp-server --force &>/dev/null; then
    NPM_BIN_DIR="$NPM_GLOBAL_PREFIX/bin"
  else
    NPM_GLOBAL_PREFIX="$HOME/.local"
    npm install -g ./packages/mcp-server --prefix="$NPM_GLOBAL_PREFIX" --force &>/dev/null
    NPM_BIN_DIR="$NPM_GLOBAL_PREFIX/bin"
  fi

  mkdir -p "$LOCAL_BIN_DIR"

  # npm's user-local prefix is not guaranteed to be on PATH. Activate it for
  # this installer process and persist the setting for future interactive shells.
  case "${SHELL##*/}" in
    bash) SHELL_RC="$HOME/.bashrc" ;;
    zsh) SHELL_RC="$HOME/.zshrc" ;;
    *) SHELL_RC="$HOME/.profile" ;;
  esac

  case ":${PATH:-}:" in
    *":$LOCAL_BIN_DIR:"*) ;;
    *) export PATH="$LOCAL_BIN_DIR:$PATH" ;;
  esac

  PATH_EXPORT_LINE='export PATH="$HOME/.local/bin:$PATH"'
  if [ ! -f "$SHELL_RC" ] || ! grep -Fqx "$PATH_EXPORT_LINE" "$SHELL_RC" 2>/dev/null; then
    {
      printf '\n# SecretVault CLI\n'
      printf '%s\n' "$PATH_EXPORT_LINE"
    } >> "$SHELL_RC"
  fi

  link_cli() {
    local name="$1"
    local source="$NPM_BIN_DIR/$name"
    if [ ! -x "$source" ]; then
      echo -e "${RED}npm did not create the expected CLI binary: ${source}${RESET}" >&2
      exit 1
    fi
    if [ "$source" != "$LOCAL_BIN_DIR/$name" ]; then
      ln -sfn "$source" "$LOCAL_BIN_DIR/$name"
    fi
  }
  for CLI_NAME in secretvault secretvault-cli secretvault-mcp securevault securevault-cli; do
    link_cli "$CLI_NAME"
  done

  if ! command -v secretvault &>/dev/null ||
    ! command -v securevault &>/dev/null ||
    ! "$LOCAL_BIN_DIR/secretvault" --help &>/dev/null ||
    ! "$LOCAL_BIN_DIR/securevault" --help &>/dev/null; then
    echo -e "${RED}SecretVault CLI installation completed without discoverable 'secretvault' and 'securevault' commands.${RESET}" >&2
    echo -e "${YELLOW}Expected user-local binaries under ${LOCAL_BIN_DIR}; inspect the npm install output and PATH.${RESET}" >&2
    exit 1
  fi

  INSTALL_MARKER="$HOME/.local/share/secretvault-cli/current-commit"
  MARKER_TMP="${INSTALL_MARKER}.tmp.$$"
  printf '%s\n' "$RUNTIME_VERSION" > "$MARKER_TMP"
  chmod 600 "$MARKER_TMP"
  mv -f "$MARKER_TMP" "$INSTALL_MARKER"

  echo -e "${GREEN}✓ SecretVault CLI binaries ('secretvault', 'securevault') installed and available at $(command -v secretvault).${RESET}\n"

  # Refresh the generated MCP launcher using the newly installed CLI code.
  # Never touches credentials; failure warns without failing the install.
  refresh_installed_mcp_launcher() {
    if ! "$LOCAL_BIN_DIR/secretvault" __refresh-mcp-launcher; then
      echo -e "${YELLOW}Warning: SecretVault installed, but refreshing the MCP launcher failed. Re-run 'secretvault update' or 'secretvault setup' to repair it.${RESET}" >&2
    fi
  }

  echo -e "${GREEN}✓ Environment ready. Launching setup...${RESET}\n"
  if [ -e /dev/tty ]; then
    if [ "${SECRETVAULT_NON_INTERACTIVE:-0}" = "1" ]; then
      refresh_installed_mcp_launcher
      echo -e "${GREEN}✓ Non-interactive update complete; existing local credentials were not changed.${RESET}"
      return 0
    fi
    if command -v secretvault &>/dev/null; then
      secretvault setup ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"} < /dev/tty
    elif command -v secretvault-mcp &>/dev/null; then
      secretvault-mcp setup ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"} < /dev/tty
    else
      node packages/mcp-server/dist/index.js setup ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"} < /dev/tty
    fi
  else
    if [ "${SECRETVAULT_NON_INTERACTIVE:-0}" = "1" ]; then
      refresh_installed_mcp_launcher
      echo -e "${GREEN}✓ Non-interactive update complete; existing local credentials were not changed.${RESET}"
      return 0
    fi
    if command -v secretvault &>/dev/null; then
      secretvault setup ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"}
    elif command -v secretvault-mcp &>/dev/null; then
      secretvault-mcp setup ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"}
    else
      node packages/mcp-server/dist/index.js setup ${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"}
    fi
  fi
}

main "$@"
