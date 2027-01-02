#!/usr/bin/env bash

# ==============================================================================
# SecretVault Client Setup Wizard 1-Liner Script
# Supports:
# curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-client.sh | bash
#
# Supply-chain hardening (SV-AUD-012): for an immutable install, pass
#   --ref <40-char commit SHA>
# or export SECRETVAULT_RELEASE_TAG=<40-char commit SHA>. Requires git.
# Without either value this falls back to `main` and prints a warning.
# ==============================================================================

set -euo pipefail

main() {
  # ANSI Colors
  CYAN="\033[1;36m"
  GREEN="\033[1;32m"
  YELLOW="\033[1;33m"
  RED="\033[1;31m"
  RESET="\033[0m"

  VERSION="v0.2.0"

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

  # SV-AUD-012: prefer an immutable 40-char commit SHA (--ref or
  # SECRETVAULT_RELEASE_TAG) over mutable `main`.
  RELEASE_REF="${CLI_REF:-${SECRETVAULT_RELEASE_TAG:-main}}"

  echo -e "${CYAN}Cloning repository...${RESET}"
  if [ "$RELEASE_REF" = "main" ]; then
    echo -e "${YELLOW}WARNING (SV-AUD-012): --ref / SECRETVAULT_RELEASE_TAG not set — fetching mutable 'main'. Pass --ref <40-char-commit-sha> for an immutable install.${RESET}"
    git clone --depth 1 --branch "$RELEASE_REF" https://github.com/itsaygea/secretvault.git "$TMP_DIR" &>/dev/null
  elif [[ "$RELEASE_REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
    RELEASE_REF="$(printf '%s' "$RELEASE_REF" | tr '[:upper:]' '[:lower:]')"
    echo -e "${GREEN}Fetching immutable release ref '${RELEASE_REF}'.${RESET}"
    git clone --depth 1 https://github.com/itsaygea/secretvault.git "$TMP_DIR" &>/dev/null
    git -C "$TMP_DIR" fetch --depth 1 origin "$RELEASE_REF" &>/dev/null
    git -C "$TMP_DIR" checkout "$RELEASE_REF" &>/dev/null
  else
    echo -e "${RED}Error: release ref '${RELEASE_REF}' must be an exact 40-character commit SHA; mutable refs are refused.${RESET}" >&2
    exit 1
  fi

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
