# SecretVault CLI & Terminal Manager Guide (`secretvault` / `securevault`)

The SecretVault CLI provides a zero-leak, interactive terminal manager and stdio command runner for managing secrets and executing tools without putting raw API keys on disk or in shell history.

---

## 1. Quick Commands & Binary Aliases

SecretVault CLI supports both `secretvault` and `securevault` command names:

```bash
# Launch interactive terminal manager
secretvault
# (or securevault)

# Update whatever is installed (server first, then client)
secretvault update
# (or securevault update)

# Re-run setup wizard for developer tools
secretvault setup

# Manage secrets via direct subcommands
secretvault secret list
secretvault secret create
secretvault secret rotate
secretvault secret delete
```

---

## 2. Interactive Terminal Manager (`secretvault` / `securevault`)

Running `secretvault` (or `securevault`, or `secretvault -i`) opens the interactive management menu:

```
════════════════════════════════════════════════════════════════════════
       ⚡ SecretVault Terminal Manager (Interactive Mode)
════════════════════════════════════════════════════════════════════════
Connected Server: https://vault.example.com
Client Key:       sv_YOUR_LINKING_KEY...

Select an action:
  [1] 📋 List Secrets
  [2] 🔑 Create New Secret
  [3] 🔄 Rotate Existing Secret
  [4] ❌ Delete Secret
  [5] 🚀 Run Stdio Command (Zero-Leak)
  [6] ⚙️ Re-run Setup Wizard
  [7] ⬆️ Update SecretVault CLI
  [8] 🚪 Exit
```

### Key Interactive Features
- 🔒 **Masked Input**: Passwords and secret values are masked as you type so credentials never echo on-screen or get saved in shell history.
- 📋 **Clean 2-Column Secret List**: Option `[1]` presents a streamlined table showing secret names and masked values (`sk-proj-****1234`).
- 🔤 **Automatic Case-Insensitivity**: All names are canonicalized (`canonicalName()`), preventing duplicate secrets (`OPENAI_API_KEY` vs `openai_api_key`).

---

## 3. Zero-Leak Stdio Runner (`secretvault run`)

Inject secrets directly into a child process's RAM environment (`process.env`) without writing plaintexts to disk or command-line arguments:

```bash
secretvault run --secret OPENAI_API_KEY -- npx -y @example/mcp-server
```

### Env-Name Mapping (`--env`)

Secret names are stored canonically lowercase (`deepseek_api_key`), but tools conventionally read UPPER_CASE env vars (`DEEPSEEK_API_KEY`). `--env` maps the stored secret onto any env var name for the child process only:

```bash
# Child sees DEEPSEEK_API_KEY=<decrypted value>; nothing is exported to your shell.
secretvault run --secret deepseek_api_key --env DEEPSEEK_API_KEY -- mcode
```

Without `--env`, the injected env var name equals the secret name exactly as typed (lookup is case-insensitive server-side). This is the recommended replacement for `export DEEPSEEK_API_KEY="sk-****1234"` lines in `~/.bashrc` — dotfiles and history only ever contain the secret *name*, never the value.

### Security Guarantees
- 🧠 **RAM-Only Lifetime**: Decrypted secrets exist solely inside the child process RAM while executing.
- 🛡️ **No Command-Line Leak**: Secrets are passed via environment variables, keeping them hidden from `/proc/<pid>/cmdline` and `ps`.
- 📁 **Zero-Config Credential Resolution**: Automatically uses your local credentials (`~/.secretvault/credential.json`).

---

## 4. Local Credential Persistence (`~/.secretvault/credential.json`)

`secretvault setup` (or `install-client.sh`) saves your local server URL and client key to `~/.secretvault/credential.json`:

```json
{
  "url": "https://vault.example.com",
  "clientKey": "sv_1234567890abcdef..."
}
```

- **POSIX Security**: Saved with strict `0600` (user-read/write only) file permissions.
- **Seamless Updates**: When re-running `install-client.sh` or `secretvault setup` to update, SecretVault automatically detects existing credentials and asks to preserve them:
  ```text
  ✓ Found existing SecretVault credentials:
    Server URL: https://vault.example.com
    Client Key: sv_1234567890abcdef...

  Keep existing credentials and re-configure tools? (Y/n) [y]:
  ```

---

## 5. Unified Updater (`secretvault update`)

One command updates whatever is installed on the host: a source-checkout
server (via the existing `upgrade-server.sh`, which owns all server rules)
first, then the client CLI. Server-only hosts get the same command from a
small shim the server installer/upgrader places at
`~/.local/bin/secretvault` (marked `secretvault-server-shim:`; it never
overwrites a command SecretVault did not write).

```bash
secretvault update
```

With no arguments at a terminal it shows what was found — server folder
and client — with current → target commits, then asks you to confirm,
pick a server when several exist, type a different server folder, or quit
(`q`). The same screen is used on client-only hosts (typing a folder there
adds that server). Declining changes nothing.

Flags for scripts and AI assistants:

| Flag | Meaning |
|---|---|
| `--component auto\|server\|client\|both` | What to update (default `auto`: whatever is installed; `both` fails before changing anything if either is missing) |
| `--version <commit-sha\|tag>` | Target release instead of the latest GitHub Release (e.g. `v0.2.1`); bare `secretvault --version` still prints the installed version |
| `--server-dir <path>` | Server source-checkout folder (also honored: `SECRETVAULT_SERVER_DIR`) |
| `--check` | Report detected installs and from/to versions; change nothing. Exits 0 when detection succeeds (even if an update is available); exits 1 for unreadable installs, a missing requested component, or a diverged client |
| `--dry-run` | Validate the plan only (server `--dry-run`; client compare only); change nothing |
| `--yes` | Skip confirmation; required without a terminal — with no TTY and no `--yes`, nothing is changed |

With several server installs and no `--server-dir`, scripted runs stop and
list them instead of guessing. An install that exists but cannot be read
is reported as unreadable with a sudo hint (`sudo secretvault update`, or
run as the owning user) — never as absent — and nothing runs.

Registry-image (dist) servers are detected but not updated by this
command; it prints the registry procedure (`docker compose pull`/`up -d`
after pinning `SECRETVAULT_IMAGE`/`SECRETVAULT_DIGEST` in `.env`).
See [`docs/upgrade.md`](upgrade.md).

### Client rules (unchanged)

The client leg resolves the latest GitHub Release tag (including annotated
tags) to an immutable commit — the same target as the server leg — and
compares it with the installed commit before downloading or rebuilding. If
the installed commit is already ahead of the latest release, it says so and
makes no changes. If release lookup fails or is rate-limited, it stops with
a clear error and never falls back to `main`. If they match, it still
refreshes the generated MCP launcher in place and exits without
downloading, reinstalling, or rebuilding. When a newer commit exists, it
downloads the installer from that exact commit and runs it
non-interactively; the installer preserves the local credential file and
developer-tool configurations and does not print or reconfigure credential
values. After a successful non-interactive install, the installer invokes
the newly installed CLI's internal launcher-refresh entry point. A refresh
failure prints a clear warning and does not fail the install; re-run
`secretvault update` or `secretvault setup` to repair the launcher. The
refresh updates the generated MCP launcher
(`~/.secretvault/mcp-launcher.sh`, or `~/.secretvault/mcp-launcher.cjs` on
Windows) so its pinned `mcp-remote` version tracks the client release, and
migrates legacy generated launchers (inline `--header` and older fail-open
`--header-file` forms) to the canonical key-safe form in a single update
while preserving their server URL and flags. Each launcher start reads
`~/.secretvault/mcp-credential.key` and atomically writes a mode-`0600`
header file at `~/.secretvault/mcp-headers.txt` (Windows has no POSIX file
modes and relies on user-profile ACLs), then passes `--header-file`, so the
key never appears in any process's argument list. The MCP launcher reads
`~/.secretvault/mcp-credential.key` and the CLI reads
`~/.secretvault/credential.json`, so both files need the new key when
rotating it; the next launcher start rebuilds the header file. The simplest
way is to re-run `secretvault setup`, answer `n` to keeping existing
credentials, and leave the Client Key prompt blank to log in and provision
a new key, which rewrites both files.

The client installed commit is recorded at
`~/.local/share/secretvault-cli/current-commit`. Existing installs created
by the persistent-runtime installer can also be recognized from their
runtime path, so the first no-op update does not need to rebuild them.

To update from a specific verified commit instead of the latest GitHub
Release, pass `--version <40-char-commit-sha>` or:

```bash
SECRETVAULT_UPDATE_REF=0123456789abcdef0123456789abcdef01234567 secretvault update
```

The update command requires `git` when installing from an immutable
commit. The installer refuses mutable release refs without an archive
checksum. The interactive menu's update entry remains client-only; use
`secretvault update` for the unified server + client flow.
