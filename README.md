# SecretVault

> **Bounded Egress Gateway & Secret Proxy for AI Agents and Applications.**
> Safely inject credentials into approved upstream requests while keeping raw credentials out of LLM agent prompt contexts.

---

## Why SecretVault?

Traditional secret managers return raw plaintext API keys and database passwords to applications. When AI agents (such as Claude Code or custom LLM tools) handle raw secret values, those secrets inevitably leak into LLM context streams, prompt logs, and telemetry data.

**SecretVault enforces a Bounded Egress Gateway Model:**

- 🛡️ **Bounded Egress Gateway Claim**: MCP tools, agent SDKs, and REST API calls cannot retrieve raw secret plaintexts. AI agents receive masked previews (`sk-live-***1234`) or short-lived, scoped proxy tokens (`svt_...`) used to call the credential proxy.
- 🔄 **Server-Side Credential Proxy**: Agents route requests through SecretVault's reverse proxy (`/proxy/:service/*`), which decrypts and injects real credentials server-side directly into outbound HTTP headers.
- 🌐 **Upstream Response Trust Boundary**: SecretVault injects credentials into outbound requests, but response bodies returned by third-party services reside within the upstream service's trust boundary. Current mitigations include HTTPS-by-default destinations, private-network rejection, canonical origin validation, and credential-reflection scanning of upstream response bodies (a response containing reflected credential material is blocked with `502` instead of being returned); general response-body sanitization and universal path/method policy are not claimed.
- 🔑 **AES-256-GCM Encryption**: All secrets are encrypted server-side using AES-256-GCM (v2 envelopes with HKDF per-secret keys and context-bound AAD) before being saved to Supabase/PostgreSQL.
- 🔐 **Human-Only Step-Up Auth**: High-risk Web UI operations (such as revealing raw secrets to human operators) require hardware WebAuthn Passkeys or TOTP 2FA assertion.

---

## Architecture Diagram

```mermaid
graph TD
    User["👤 Human Operator (Browser Web UI)"] -->|"Step-Up Auth (Passkey/TOTP)"| WebUI["🌐 SecretVault Web UI (/ui)"]
    Claude["🤖 Claude Code / AI Agent"] -->|"Streamable HTTP / SSE"| MCP["⚡ SecretVault MCP Server (:3004)"]
    App["💻 Application / Agent Code"] -->|"proxy() with short-lived access token"| Proxy["🔒 Credential Proxy (/proxy/*)"]

    MCP -->|"Masked Previews / References"| Claude
    Proxy -->|"Inject Decrypted Credential"| Upstream["☁️ Upstream Service (GitHub, OpenAI, etc.)"]

    WebUI -->|"Encrypted Blobs"| DB[("🗄️ Supabase PostgreSQL")]
    MCP -->|"Encrypted Blobs"| DB
    Proxy -->|"Read Encrypted Secret"| DB
```

---

---

## Quickstart & Setup

Connecting to SecretVault requires two sequential steps: **Deploying the SecretVault Server** (core infrastructure), followed by **Configuring Developer AI Tools** (connecting Antigravity IDE, Claude Code, etc.).

---

### Step 1: Deploy SecretVault Server (Required First)

Deploy the core SecretVault server (AES-256-GCM proxy + Web UI + MCP engine).

#### Option 1A: 1-Line Server Installer (Recommended)

Interactive installer that configures database connections, generates encryption keys, and provisions Docker Compose:

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-server.sh | bash
```

The bootstrap URL stays on `main` to fetch the script itself; the installer installs the latest GitHub Release (resolved to its immutable 40-char commit SHA) unless `--ref <40-char-commit-sha>` or `SECRETVAULT_RELEASE_TAG` is passed.

#### Option 1B: Manual Docker Compose Deployment

```bash
# 1. Clone repository & enter directory
git clone https://github.com/itsaygea/secretvault.git
cd secretvault

# 2. Prepare environment configuration
cp .env.example .env

# 3. Generate keys & edit .env (paste each value into .env)
MASTER_KEY=$(openssl rand -hex 32)          # -> SECRETVAULT_MASTER_KEY=
POSTGRES_PASSWORD=$(openssl rand -hex 24)   # -> POSTGRES_PASSWORD= (bundled only)
PGRST_JWT_SECRET=$(openssl rand -hex 32)    # -> PGRST_JWT_SECRET= and SECRETVAULT_PGRST_JWT_SECRET= (same value, bundled only)
SV_AUTHENTICATOR_PASSWORD=$(openssl rand -hex 24) # -> SV_AUTHENTICATOR_PASSWORD= (bundled only)
nano .env # Paste the generated values (external mode: fill SECRETVAULT_DATABASE_URL etc. instead)

# 4. (Bundled only) Mint the service_role key PostgREST expects — an HS256
# JWT signed with PGRST_JWT_SECRET — and paste it into
# SECRETVAULT_SUPABASE_SERVICE_KEY= :
b64url() { openssl base64 -A | tr '/+' '_-' | tr -d '='; }
header=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
payload=$(printf '{"role":"service_role","iss":"secretvault-bundled","iat":1735689600,"exp":4070908800,"ref":"bundled"}' | b64url)
signing_input="$header.$payload"
sig=$(printf '%s' "$signing_input" | openssl dgst -sha256 -mac HMAC -macopt "key:$PGRST_JWT_SECRET" -binary | b64url)
echo "$signing_input.$sig"

# 5. (Bundled only) Render the postgres init SQL with your authenticator
# password. The tracked template keeps its placeholder; the postgres
# container mounts this rendered copy on first boot:
sed "s/__SV_AUTHENTICATOR_PASSWORD__/$SV_AUTHENTICATOR_PASSWORD/" bundled/postgres-init.sql > bundled/postgres-init.rendered.sql
chmod 644 bundled/postgres-init.rendered.sql

# 6. Restrict file permissions & launch stack
chmod 600 .env
# External PostgreSQL/Supabase: the base file only.
docker compose up -d
# All-in-one bundled stack (bundled PostgreSQL + PostgREST; needs steps 3-5):
# docker compose -f docker-compose.yml -f docker-compose.bundled.yml up -d

# 7. Verify health check & access Web UI
curl http://localhost:3004/health/ready
# Open http://localhost:3004/ui in browser
```

> The 1-line installer (Option 1A) automates steps 3–5 for bundled mode —
> generating the credentials, minting the service key, and rendering the
> init SQL. If you re-run it to reconfigure an existing bundled install, it
> preserves the existing database/JWT/authenticator passwords.

For an existing source checkout, use the backup-first server updater:

```bash
bash upgrade-server.sh --dry-run
bash upgrade-server.sh --yes
```

For an existing server, including an older checkout, the updater can discover
the install and ask which one to upgrade:

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/upgrade-server.sh | bash
```

It upgrades to the latest GitHub Release (resolved to its immutable 40-char commit SHA) and leaves installs already ahead of that release unchanged unless `--ref` is given. See [docs/upgrade.md](docs/upgrade.md) for pinned and unattended commands.

---

### Step 2: Connect Developer AI Tools & Clients

Once your SecretVault server is running, connect your AI developer tools (**Antigravity IDE**, **Claude Code**, **Claude Desktop**, **OpenCode**, **Codex**):

#### Option 2A: Interactive Developer Client Setup Wizard

Automatically provisions linking keys and configures MCP settings across all detected developer tools:

```bash
curl -fsSL https://raw.githubusercontent.com/itsaygea/secretvault/main/install-client.sh | bash
```

*(Or launch directly via npx: `npx --package=git+https://github.com/itsaygea/secretvault.git secretvault-mcp setup`).*

#### Option 2B: Terminal Secret Manager CLI

Manage secrets directly from your terminal or SSH shell using `secretvault` or `securevault`:

```bash
# Launch interactive terminal manager
secretvault
# (or typing securevault)

# Update whatever is installed (server first, then CLI) to the latest release
secretvault update
# (or typing securevault update)

# Setup developer tool integrations
secretvault setup

# Direct subcommand management
secretvault secret list
secretvault secret create
secretvault secret rotate
secretvault secret delete
```

`secretvault update` updates whatever is installed — the CLI and/or a
server checkout (server first, via `upgrade-server.sh`); see
[docs/upgrade.md](docs/upgrade.md).

> 📖 **Full Installation Guide**: See **[docs/install.md](docs/install.md)** for detailed server options, PostgreSQL migrations, and Caddy HTTPS setup.

---

## Documentation Index

- 📖 **[Central Usage Index](docs/usage.md)** — Master documentation overview and navigation index.
- 🔗 **[Proxy Integration Quick Guide](docs/proxy-quickstart.md)** — Copy/paste Service Profile, proxy URL, MCode, and rotation setup.
- 🖥️ **[CLI & Terminal Manager Guide](docs/cli.md)** — Interactive manager (`secretvault` / `securevault`), `secretvault update`, stdio runner, and local credentials.
- 🌐 **[Web UI & Admin Portal](docs/webui.md)** — Web dashboard (`/ui`), Service Profiles, Passkey & TOTP step-up authentication, access logs.
- ⚡ **[MCP & Developer Tools Guide](docs/mcp.md)** — Integration guide for Antigravity IDE, Claude Code, Claude Desktop, OpenCode, Codex, Cursor.
- 📦 **[SDKs & Client Libraries](docs/sdk.md)** — Integration via `@secretvault/client`, `@secretvault/admin`, Python & Bash scripts.
- 🛠️ **[Server Operations & Hosting Guide](docs/server.md)** — Docker Compose, environment variables, health checks, master key rotation.
- 🔄 **[Upgrade Guide](docs/upgrade.md)** — Safe upgrades from older deployments, migrations, backups, and rollback cautions.
- 🚀 **[Self-Host & Installation Guide](docs/install.md)** — Step-by-step production deployment guide.
- 📜 **[Versioned HTTP Contract](docs/openapi.json)** — OpenAPI 3.1 management/metadata schema and proxy contract surface.
- 🛡️ **[Security Architecture & Threat Model](docs/security.md)** — AES-256-GCM cipher details, memory isolation, Passkey/TOTP step-up auth.
- 🔧 **[Operations & Troubleshooting](docs/ops.md)** — Database backups (`pg_dump`), disaster recovery, break-glass recovery tools.

---

## Monorepo Layout

```
secretvault/
├── packages/
│   ├── shared/          # Crypto (AES-256-GCM), masking, types, naming helpers
│   ├── mcp-server/      # MCP server + REST API + Web UI + Proxy
│   ├── client/          # Proxy-only application client (@secretvault/client)
│   ├── admin/           # Management client (@secretvault/admin)
│   ├── bridge/          # Deprecated proxy compatibility adapter
│   └── sdk/             # Deprecated migration alias
├── supabase/migrations/ # PostgreSQL schema migrations (001 - 031)
├── docs/                # Public user guides (install, usage, security, ops)
├── Dockerfile           # Multi-stage production container build
└── docker-compose.yml   # Production Docker Compose distribution
```

---

## License

SecretVault is open-source software licensed under the **[MIT License](LICENSE)**.
