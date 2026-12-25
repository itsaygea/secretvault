#!/usr/bin/env bash

# ==============================================================================
# SecretVault Client Setup Wizard 1-Liner Script
# Supports:
# curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-client.sh | bash
#
# Supply-chain hardening (SV-AUD-012): for a verified install, export
#   SECRETVAULT_RELEASE_TAG=<git tag or 40-char commit SHA>
#   SECRETVAULT_TARBALL_SHA256=<sha256 of the source tarball>
# A 40-char commit SHA is immutable when git is available. Mutable refs and
# archive downloads require the checksum; without either value this falls back
# to `main` and prints a warning.
# ==============================================================================

set -euo pipefail

main() {
  # ANSI Colors
  CYAN="\033[1;36m"
  GREEN="\033[1;32m"
  YELLOW="\033[1;33m"
  RED="\033[1;31m"
  RESET="\033[0m"

  VERSION="v0.1.11"

  # SV-AUD-012: fail-closed SHA-256 verification (see install-server.sh).
  verify_sha256() {
    local file="$1"
    local expected="$2"
    if [ -z "$expected" ]; then
      echo -e "${RED}Integrity verification requested but no checksum was provided. Aborting (fail-closed).${RESET}" >&2
      exit 1
    fi
    if [ ! -f "$file" ]; then
      echo -e "${RED}Integrity verification failed: ${file} not found. Aborting (fail-closed).${RESET}" >&2
      exit 1
    fi
    local actual=""
    if command -v sha256sum &>/dev/null; then
      actual=$(sha256sum "$file" | awk '{print $1}')
    elif command -v shasum &>/dev/null; then
      actual=$(shasum -a 256 "$file" | awk '{print $1}')
    else
      echo -e "${RED}No sha256sum/shasum available to verify artifact integrity. Aborting (fail-closed).${RESET}" >&2
      exit 1
    fi
    if [ "$actual" != "$expected" ]; then
      echo -e "${RED}Integrity verification FAILED for ${file}: expected ${expected}, got ${actual}. Aborting (fail-closed).${RESET}" >&2
      exit 1
    fi
    echo -e "${GREEN}✓ Integrity verified (sha256 ${actual:0:16}…).${RESET}"
  }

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

  echo -e "${GREEN}✓ Node.js $(node -v) detected.${RESET}\n"

  # 2. Launch Client Setup Wizard
  echo -e "${CYAN}Fetching SecretVault setup wizard...${RESET}\n"

  TMP_DIR=$(mktemp -d)
  cleanup() {
    rm -rf "$TMP_DIR"
  }
  trap cleanup EXIT

  # SV-AUD-012: prefer an immutable release ref over mutable `main`.
  RELEASE_REF="${SECRETVAULT_RELEASE_TAG:-main}"
  EXPECTED_SHA256="${SECRETVAULT_TARBALL_SHA256:-}"
  ARCHIVE_REF="$RELEASE_REF"
  if [ "$RELEASE_REF" = "main" ]; then
    ARCHIVE_REF="refs/heads/main"
  fi

  if [ "$RELEASE_REF" = "main" ]; then
    echo -e "${YELLOW}WARNING (SV-AUD-012): SECRETVAULT_RELEASE_TAG not set — fetching mutable 'main'. Set SECRETVAULT_RELEASE_TAG and SECRETVAULT_TARBALL_SHA256 for a verified, immutable install.${RESET}"
  else
    echo -e "${GREEN}Fetching immutable release ref '${RELEASE_REF}'.${RESET}"
  fi

  # A supplied checksum takes precedence over the transport. This prevents the
  # git path from silently ignoring SECRETVAULT_TARBALL_SHA256.
  if [ -n "$EXPECTED_SHA256" ]; then
    echo -e "${CYAN}Downloading and verifying repository archive...${RESET}"
    mkdir -p "$TMP_DIR"
    TARBALL="$(mktemp)"
    trap 'rm -f "$TARBALL"; rm -rf "$TMP_DIR"' EXIT
    curl -fsSL "https://github.com/itsaygea/secretvault/archive/${ARCHIVE_REF}.tar.gz" -o "$TARBALL"
    verify_sha256 "$TARBALL" "$EXPECTED_SHA256"
    tar -xz -C "$TMP_DIR" --strip-components=1 -f "$TARBALL"
    rm -f "$TARBALL"
  elif command -v git &>/dev/null; then
    echo -e "${CYAN}Cloning repository...${RESET}"
    if printf '%s' "$RELEASE_REF" | grep -Eq '^[0-9a-f]{40}$'; then
      git clone --depth 1 https://github.com/itsaygea/secretvault.git "$TMP_DIR" &>/dev/null
      git -C "$TMP_DIR" fetch --depth 1 origin "$RELEASE_REF" &>/dev/null
      git -C "$TMP_DIR" checkout "$RELEASE_REF" &>/dev/null
    elif [ "$RELEASE_REF" != "main" ]; then
      echo -e "${RED}Mutable release ref '${RELEASE_REF}' requires SECRETVAULT_TARBALL_SHA256 — refusing to install unverified.${RESET}" >&2
      exit 1
    else
      git clone --depth 1 --branch "$RELEASE_REF" https://github.com/itsaygea/secretvault.git "$TMP_DIR" &>/dev/null
    fi
  else
    echo -e "${CYAN}Downloading repository archive...${RESET}"
    mkdir -p "$TMP_DIR"
    TARBALL="$(mktemp)"
    trap 'rm -f "$TARBALL"; rm -rf "$TMP_DIR"' EXIT
    curl -fsSL "https://github.com/itsaygea/secretvault/archive/${ARCHIVE_REF}.tar.gz" -o "$TARBALL"
    if [ -n "$EXPECTED_SHA256" ]; then
      verify_sha256 "$TARBALL" "$EXPECTED_SHA256"
    elif [ "$RELEASE_REF" != "main" ]; then
      echo -e "${RED}Immutable ref '${RELEASE_REF}' requested without SECRETVAULT_TARBALL_SHA256 — refusing to install unverified. Aborting (fail-closed).${RESET}" >&2
      exit 1
    fi
    tar -xz -C "$TMP_DIR" --strip-components=1 -f "$TARBALL"
    rm -f "$TARBALL"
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
      secretvault setup "$@" < /dev/tty
    elif command -v secretvault-mcp &>/dev/null; then
      secretvault-mcp setup "$@" < /dev/tty
    else
      node packages/mcp-server/dist/index.js setup "$@" < /dev/tty
    fi
  else
    if [ "${SECRETVAULT_NON_INTERACTIVE:-0}" = "1" ]; then
      refresh_installed_mcp_launcher
      echo -e "${GREEN}✓ Non-interactive update complete; existing local credentials were not changed.${RESET}"
      return 0
    fi
    if command -v secretvault &>/dev/null; then
      secretvault setup "$@"
    elif command -v secretvault-mcp &>/dev/null; then
      secretvault-mcp setup "$@"
    else
      node packages/mcp-server/dist/index.js setup "$@"
    fi
  fi
}

main "$@"
