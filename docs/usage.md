# SecretVault Documentation & Usage Index

SecretVault is a Bounded Egress Gateway and Secret Proxy system designed to safely inject credentials into upstream service requests while keeping raw credentials out of LLM contexts, prompt streams, and local configuration files.

---

## 📖 Documentation Index & Guides

| Guide | Description | Key Topics |
| :--- | :--- | :--- |
| 🔗 **[Proxy Integration Quick Guide](proxy-quickstart.md)** | Copy/paste setup for provider APIs and coding tools | Service Profiles, proxy URL mapping, MCode, rotation-safe credentials |
| 🖥️ **[CLI & Terminal Manager](cli.md)** | Terminal management & stdio execution | `secretvault`, `securevault`, `secretvault update`, `secretvault run`, `~/.secretvault/credential.json` |
| 🌐 **[Web UI & Admin Portal](webui.md)** | Browser management interface (`/ui`) | Service Profiles, Secret management, Passkey & TOTP step-up authentication, Audit logs |
| ⚡ **[MCP & AI Developer Tools](mcp.md)** | Model Context Protocol integrations | Antigravity IDE, Claude Code, Claude Desktop, OpenCode, Codex, Cursor, Streamable HTTP & SSE endpoints |
| 📦 **[SDKs & Client Libraries](sdk.md)** | App integration & script clients | `@secretvault/client`, `@secretvault/admin`, Python & Bash script credentials |
| 🛠️ **[Server Operations & Hosting](server.md)** | Server setup & deployment | Docker Compose, environment variables, health checks, master key rotation, break-glass recovery |
| 🚀 **[Self-Hosting Installation](install.md)** | Production deployment guide | PostgreSQL setup, Supabase connection, Caddy SSL termination |
| 🛡️ **[Security Architecture](security.md)** | Threat model & cipher design | AES-256-GCM authenticated encryption, HKDF key derivation, memory isolation |
| 🔧 **[Operations & Disaster Recovery](ops.md)** | Maintenance & backups | `pg_dump` database backups, HA PostgreSQL failover, container upgrades |
| ⬆️ **[Upgrade Guide](upgrade.md)** | Updating an existing deployment | Backup-first `upgrade-server.sh`, digest-pinned distribution images, already-at-commit behavior |
| 📘 **API Reference (OpenAPI)** | Machine-readable REST API contract | Served at `/docs/openapi.json`; checked-in copy drift-checked in CI |

---

## ⚡ Quickstart Summaries

### 1. Terminal Manager CLI (`secretvault` / `securevault`)

```bash
# Launch interactive terminal manager
secretvault
# (or securevault)

# Auto-update CLI binaries
secretvault update

# Execute zero-leak stdio command
secretvault run --secret OPENAI_API_KEY -- my-command
```

For full details, see the **[CLI & Terminal Manager Guide](cli.md)**.

---

### 2. Connect Developer AI Tools

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-client.sh | bash
```

The URL fetches the script from `main`; by default it installs the latest GitHub Release (resolved to its immutable 40-char commit SHA) unless `--ref <40-char-commit-sha>` or `SECRETVAULT_RELEASE_TAG` is set.

Automatically configures Antigravity IDE, Claude Code, Claude Desktop, OpenCode, Codex, and Cursor.

For full details, see the **[MCP & Developer Tools Guide](mcp.md)**.

---

### 3. Application Reverse Proxy (`@secretvault/client`)

```typescript
import { SecretVaultClient } from "@secretvault/client";

// Auto-loads ~/.secretvault/credential.json
const vault = new SecretVaultClient();

// Route requests through SecretVault proxy
const response = await vault.proxy("qbittorrent", "/api/v2/torrents/info");
```

For full details, see the **[SDKs & Client Libraries Guide](sdk.md)**.

### 4. Provider API Proxy Quickstart

Paste a provider's full API URL into **Services → Create Profile**. SecretVault
shows the upstream origin to store in the profile and the client-facing proxy
URL to use. The [Proxy Integration Quick Guide](proxy-quickstart.md) includes
the working MCode pattern and key-rotation workflow.
