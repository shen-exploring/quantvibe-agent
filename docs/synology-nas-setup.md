# Synology NAS, Self-Hosted Docker & Socketless `agent-swarm` (ACP OAuth) Setup Guide

Run the complete, zero-custody **`quantvibe-agent`** suite on a **Synology NAS** (DSM 7.2+ Container Manager), **TrueNAS SCALE**, **Unraid**, or any Linux Docker host — either as a **2-container stack** (`$0` deterministic rules or BYOK `openai_compatible`) or as a **3-container socketless `agent-swarm` stack** using your existing **ACP-compatible CLI OAuth login** with **ZERO `/var/run/docker.sock` mount** and **NO paid LLM API key required**.

---

## Contents

1. [Architecture & Zero-Docker-Socket Guarantee](#1-architecture--zero-docker-socket-guarantee)
2. [Method 1 — Docker Compose via SSH (Synology / TrueNAS / Unraid / Linux)](#2-method-1--docker-compose-via-ssh-synology--truenas--unraid--linux)
3. [Method 2 — Synology DSM Container Manager UI (Clickable GUI)](#3-method-2--synology-dsm-container-manager-ui-clickable-gui)
4. [ACP CLI OAuth Setup (No Paid LLM API Key Required)](#4-acp-cli-oauth-setup-no-paid-llm-api-key-required)
5. [Verification, Firewall / Reverse Proxy & Troubleshooting Checklist](#5-verification-firewall--reverse-proxy--troubleshooting-checklist)

---

## 1. Architecture & Zero-Docker-Socket Guarantee

### Does `quantvibe-agent` support `agent-swarm` without mounting `/var/run/docker.sock`?

**Yes — 100% socketless by default.**

In the 3-container NAS topology ([`docker-compose.byoa.yml`](../docker-compose.byoa.yml) + [`docker-compose.swarm-acp.yml`](../docker-compose.swarm-acp.yml)), **`agent-swarm` (`agent-swarmd`) runs in `local_process` (or `os_sandbox` with `bwrap: true` on Linux hosts that permit user namespaces) tier inside its own hardened container (`agent-acp`)**.

- **ZERO `/var/run/docker.sock` mount** on any container.
- **ZERO `docker-socket-proxy`** and **ZERO `privileged: true`** flags.
- Because the `agent-acp` container *itself* is a read-only, capability-dropped OCI sandbox (`user: "1000:1000"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `mem_limit: 1g`), `agent-swarmd` runs your ACP-compatible CLI as a child process inside per-session `0700` `HOME` / `TMPDIR` / `XDG_*` tmpfs directories and wipes/resets them deterministically between cycles (`fresh_session` / `shared_sandbox` policy).
- *(Optional advanced clusters only — Docker-socket-proxy mode)*: `agent-swarm` also provides an optional on-demand per-session container-spawning topology (`deploy/docker-compose.on-demand.yml` in `agent-swarm`) that mounts `/var/run/docker.sock:ro` strictly into a restricted `tecnativa/docker-socket-proxy` (`CONTAINERS=1`, `EXEC=1`, everything else disabled) — **never** directly into `agent-swarmd` or `quant-agent`.

| `agent-swarm` Mode | Docker Socket? | Synology DSM 7.2+ Compatibility | When to Use |
|---|---|---|---|
| **Socketless 3-Container Mode (Recommended — this guide)** | **None** | **Full** — works in both SSH `docker compose` and **Container Manager -> Project** GUI on x86_64 & ARM64 NAS models | Default for Synology, TrueNAS, Unraid, and single-host Docker users; just start the `agent-acp` container |
| **On-Demand `docker-socket-proxy` Mode (Advanced)** | `/var/run/docker.sock:ro` into `docker-socket-proxy` only | **Limited (SSH only)** — Container Manager GUI restricts/discourages socket mounts, older DSM Docker daemons may require lowering `api_version` below `v1.45`, and Synology kernels do not ship gVisor (`runsc`) | Dedicated Linux/KVM hosts needing a fresh throwaway container or MicroVM per AI turn |

### 3-Container Network & Secret Isolation Topology

```text
                       LAN Browser (e.g. 192.168.1.x)
                        |                          |
        http://<NAS>:8787 (Control UI)   http://<NAS>:8788 (Gateway UI)
                        |                          |
                        v                          v
  +-----------------------------+   trade-exec-net   +------------------------------+
  |         quant-agent         |    (internal)      |   quantvibe-trade-gateway    |
  |  Distroless Rust (1000:1000)|===================>|  Distroless Rust (1000:1000) |
  |                             |  Protobuf + Bearer |                              |
  |  Secrets (write-only 0600): |                    |  Secrets (write-only 0600):  |
  |   - TRADE_GATEWAY_TOKEN     |                    |   - ALPACA_API_KEY / SECRET  |
  |   - QUANTVIBE_SWARM_TOKEN   |                    |   - QUANT_GATEWAY_VAULT_KEY  |
  |   - QUANTVIBE_API_KEY (opt) |                    |   - TRADE_GATEWAY_AUTH_TOKEN |
  |  ZERO broker keys!          |                    |  ZERO LLM / OAuth secrets!   |
  |  ZERO LLM/OAuth secrets!    |                    +--------------+---------------+
  +------+--------------+-------+                                   |
         |              |                                     broker-egress
   platform-egress   agent-llm-net (internal)                       |
         |              |  Protobuf (agent_swarm.v1)                v
         v              v                                    Broker APIs
   api.quantvibe.app  +-----------------------------+   (paper/live Alpaca)
   (strictly optional)|          agent-acp          |
                      | agent-swarmd (local_process)|
                      |  read_only, cap_drop: ALL   |
                      |  NO /var/run/docker.sock!   |
                      |  NO published host ports!   |
                      |                             |
                      |  Secrets (:ro bind mount):  |
                      |   - ./acp-auth -> tmpfs 0700|
                      |  ZERO broker keys!          |
                      +--------------+--------------+
                                     |
                                 llm-egress
                                     |
                                     v
                         ACP CLI Upstream Model API
```

### Secret Domain Matrix

| Container | Published LAN Port | Docker Socket | Secrets Held | Can Reach Broker APIs? | Can Reach AI Sidecar? |
|---|---|---|---|---|---|
| **`quantvibe-trade-gateway`** | `<NAS_LAN_IP>:8788` | None | Broker API keys (`PK...` paper / `AK...` live), `QUANT_GATEWAY_VAULT_KEY`, `TRADE_GATEWAY_AUTH_TOKEN` | **Yes** (`broker-egress`) | **No** |
| **`quant-agent`** | `<NAS_LAN_IP>:8787` | None | `TRADE_GATEWAY_TOKEN`, optional `QUANTVIBE_API_KEY`, optional `QUANTVIBE_SWARM_TOKEN` (and `AGENT_AI_API_KEY` *only* if using BYOK `openai_compatible` / `agent_codex`) | **No** (routes via `trade-exec-net` Protobuf gateway only) | **Yes** (`agent-llm-net` internal) |
| **`agent-acp` (`agent-swarmd`)** | **None** (internal only) | **None** | Read-only mounted ACP CLI OAuth session JSON (`./acp-auth:/app/acp-auth:ro`, staged into `0700` tmpfs) + `AGENT_SWARM_TOKEN` | **No** (no route to `trade-exec-net` or `broker-egress`) | Self |

> **Important:** `quant-agent` enforces `QUANTVIBE_STRICT_GATEWAY_ONLY=1` (broker keys are rejected at the type and secret-store level) and, when using `docker-compose.swarm-acp.yml`, `QUANTVIBE_STRICT_SWARM_ONLY=1` (so direct `openai_compatible` calls are disabled and all AI credentials remain isolated inside `agent-acp`).

---

## 2. Method 1 — Docker Compose via SSH (Synology / TrueNAS / Unraid / Linux)

Use this method if you have SSH access to your NAS (on Synology DSM: **Control Panel -> Terminal & SNMP -> Enable SSH service**).

### Step 1.1 — Clone the Repository & Prepare Folders

Replace `192.168.1.50` with your NAS LAN IP (find it in Synology **Control Panel -> Network -> Network Interface** or via `hostname -I`).

```bash
# On your NAS over SSH (Synology uses /volume1/docker; Linux/TrueNAS can use /srv/quantvibe-agent)
STACK_DIR="/volume1/docker/quantvibe-agent"
sudo mkdir -p "${STACK_DIR}"
sudo chown "$(id -u):$(id -g)" "${STACK_DIR}"

# 1. Clone into the empty STACK_DIR first
cd "${STACK_DIR}"
git clone https://github.com/quant-vibe/quantvibe-agent.git .

# 2. Create the locked-down OAuth credential directory (owned by container UID/GID 1000:1000)
#    (Note: docker-compose.byoa.yml stores agent & gateway state in Docker named volumes
#    `quant_agent_state` and `quant_gateway_state` by default; Method 2 below shows how to use
#    bind-mounted `./data` and `./gateway-data` folders if you prefer File Station / Hyper Backup.)
sudo mkdir -p "${STACK_DIR}/acp-auth"
sudo chown -R 1000:1000 "${STACK_DIR}/acp-auth"
sudo chmod 0700 "${STACK_DIR}/acp-auth"
```

> **If your NAS does not have `git` installed:** download the files directly (`curl -fsSLO ...`) from the repository:
> - `docker-compose.byoa.yml`
> - `docker-compose.swarm-acp.yml`
> - `agent_config.example.txtpb`
> - `agent-swarm.config.example.json`
> - `.env.example`

### Step 1.2 — Generate Secrets, `.env`, `.env.gateway` & `agent_config.txtpb`

Edit ONLY the first 5 variables below:
- `ADAPTER`:
  - `deterministic` — `$0` deterministic rules (2 containers, zero AI credentials)
  - `openai_compatible` — BYOK OpenAI-compatible API or local Ollama/vLLM (2 containers)
  - `agent_acp` — Socketless `agent-swarm` sidecar + ACP CLI OAuth login (3 containers, no paid LLM API key)
- `QUANTVIBE_API_KEY`: optional (`qv_agent_...` from `https://quantvibe.app/terminal/account?tab=agents`; leave `""` for 100% standalone local trading).

```bash
cd /volume1/docker/quantvibe-agent

# 1. Customize these 5 settings
NAS_LAN_IP="192.168.1.50"                      # Your NAS LAN IP
AGENT_ID="my-quant-agent-01"                   # Your agent identifier
QUANTVIBE_API_KEY=""                           # Optional: qv_agent_... (leave blank for standalone local mode)
ADAPTER="agent_acp"                            # deterministic | openai_compatible | agent_acp
TEMPLATE_SLUG="system-long-term-player"        # system-long-term-player | system-short-term-alpha | system-value-core-quant | system-tactical-core

# Only needed when ADAPTER="agent_acp" (see Section 4 to build/tag your local ACP sidecar image):
AGENT_ACP_IMAGE="local/agent-swarm-acp:latest"

# 2. Write non-secret agent_config.txtpb (chmod 0444; NEVER put API keys in this file)
cat > agent_config.txtpb <<EOF
agent_id: "${AGENT_ID}"
template_slug: "${TEMPLATE_SLUG}"
adapter: "${ADAPTER}"
interval_seconds: 900
execution_env: "paper"
alpaca_paper: true
confirm_live_trading: false
broker: "trade_gateway"
trade_gateway_url: "http://quantvibe-trade-gateway:8788"
api_base_url: "https://api.quantvibe.app"
mcp_base_url: "https://mcp.quantvibe.app"
require_bracket_on_entry: true
auto_place_exit_orders: true
wash_sale_policy: "block"
exit_monitor_interval_secs: 60
fill_callback_url: "http://quant-agent:8787/v1/callbacks/order-filled"
push_telemetry: true
commit_intents: true
EOF
chmod 0444 agent_config.txtpb

# 3. Copy the socketless agent-swarmd config (used when launching 3-container ACP mode)
cp agent-swarm.config.example.json agent-swarm.config.json
chmod 0444 agent-swarm.config.json

# 4. Generate random shared tokens and write .env + .env.gateway (chmod 0600)
TRADE_TOKEN="$(openssl rand -hex 24)"
VAULT_KEY="$(openssl rand -hex 24)"
SWARM_TOKEN="$(openssl rand -hex 24)"

cat > .env <<EOF
QUANTVIBE_API_KEY=${QUANTVIBE_API_KEY}
TRADE_GATEWAY_URL=http://quantvibe-trade-gateway:8788
TRADE_GATEWAY_TOKEN=${TRADE_TOKEN}
QUANTVIBE_ADAPTER=${ADAPTER}
QUANTVIBE_SWARM_ENDPOINT=http://agent-acp:7777
QUANTVIBE_SWARM_HARNESS=acp
QUANTVIBE_SWARM_TOKEN=${SWARM_TOKEN}
QUANTVIBE_SWARM_ISOLATION_POLICY=shared_sandbox
QUANTVIBE_STRICT_SWARM_ONLY=1
AGENT_ACP_IMAGE=${AGENT_ACP_IMAGE}
QUANTVIBE_UI_BIND_HOST=${NAS_LAN_IP}
QUANTVIBE_UI_ALLOWED_HOST=${NAS_LAN_IP}
QUANTVIBE_GATEWAY_BIND_HOST=${NAS_LAN_IP}
EOF
chmod 0600 .env

cat > .env.gateway <<EOF
QUANT_GATEWAY_VAULT_KEY=${VAULT_KEY}
EOF
chmod 0600 .env.gateway

echo "=== Save this TRADE_GATEWAY_TOKEN for http://${NAS_LAN_IP}:8788 ==="
echo "${TRADE_TOKEN}"
```

> **Notes for 2-container mode (`ADAPTER="deterministic"` or `ADAPTER="openai_compatible"`):**
> - `deterministic` (`$0` rules) works immediately with `docker-compose.byoa.yml` and needs no LLM key (even when `QUANTVIBE_STRICT_SWARM_ONLY=1`).
> - For `openai_compatible`, launch the 2-container `docker-compose.byoa.yml` stack (without `docker-compose.swarm-acp.yml`, or set `QUANTVIBE_STRICT_SWARM_ONLY=0`), set `OPENAI_BASE_URL` and `OPENAI_MODEL` in `.env`, and save `AGENT_AI_API_KEY` in `.env` or the Agent Control UI write-only vault (not needed for local loopback Ollama/vLLM).

### Step 1.3 — Launch the Stack

Choose **Option A** (2 containers) or **Option B** (3 containers with socketless `agent-swarm` + ACP OAuth — complete [Section 4](#4-acp-cli-oauth-setup-no-paid-llm-api-key-required) first so `./acp-auth/` holds your OAuth session JSON and `AGENT_ACP_IMAGE` is available):

```bash
cd /volume1/docker/quantvibe-agent

# Option A — 2-container stack (`deterministic` $0 rules or BYOK `openai_compatible`):
docker compose -f docker-compose.byoa.yml up -d

# Option B — 3-container socketless `agent-swarm` + ACP OAuth stack (ZERO docker.sock):
docker compose -f docker-compose.byoa.yml -f docker-compose.swarm-acp.yml up -d
```

Validate the merged configuration anytime without starting containers:

```bash
docker compose -f docker-compose.byoa.yml -f docker-compose.swarm-acp.yml config --quiet && echo "OK"
```

### Step 1.4 — Configure Broker Keys & Verify in Your Browser

1. Open **Trade Gateway UI**: `http://<NAS_LAN_IP>:8788`
   - Paste your `TRADE_GATEWAY_TOKEN` from Step 1.2 into **Gateway Auth Token**.
   - Enter your **Alpaca Paper** API Key ID (`PK...`) and Secret Key into the write-only vault and save.
   - Verify **Wash-Sale Guard (30-Day IRS)** is `Block` (default) and **Mandatory GTC Brackets** is enabled.
2. Open **Agent Control UI**: `http://<NAS_LAN_IP>:8787`
   - Confirm `TRADE_GATEWAY_TOKEN` (and optional `QUANTVIBE_API_KEY` / `QUANTVIBE_SWARM_TOKEN`) show as **Configured** (never revealable). Leave `AGENT_AI_API_KEY` empty for `deterministic` or OAuth-backed `agent_acp`.
   - Open the **System Status** tab to confirm all 6 subsystems report healthy, then click **Run Cycle Now**.

---

## 3. Method 2 — Synology DSM Container Manager UI (Clickable GUI)

You can deploy the entire stack using Synology DSM 7.2+ **File Station** and **Container Manager** with minimal or zero SSH.

### Step 2.1 — Install Container Manager

1. Open **DSM Package Center**.
2. Search for **Container Manager** (Synology DSM 7.2+; replaces the older Docker package) and click **Install**.
3. Installing Container Manager automatically creates the `/docker` shared folder on `/volume1/docker`.

### Step 2.2 — Create Folders in Synology File Station

1. Open **File Station** -> click the **`docker`** shared folder.
2. Click **Create -> Create folder** and name it **`quantvibe-agent`**.
3. Open `/docker/quantvibe-agent` and create three subfolders:
   - `data` (persistent state & `0600` write-only vault for `quant-agent`)
   - `gateway-data` (persistent state & `0600` write-only broker vault for `quantvibe-trade-gateway`)
   - `acp-auth` (only needed for 3-container ACP OAuth mode; holds ONLY your OAuth session JSON)

Your folder tree in File Station should look like:

```text
/docker/quantvibe-agent/
├── agent_config.txtpb
├── agent-swarm.config.json   (only for 3-container ACP OAuth mode)
├── .env
├── .env.gateway
├── data/
├── gateway-data/
└── acp-auth/                 (only for 3-container ACP OAuth mode)
    └── oauth-token.json
```

### Step 2.3 — Create & Upload Config + Environment Files

Prepare these files locally on your laptop/desktop (using any plain-text editor) and upload them into `/docker/quantvibe-agent/` via **File Station -> Upload -> Upload - Overwrite**:

1. **`agent_config.txtpb`** (non-secret; set `adapter: "deterministic"` for 2-container mode or `adapter: "agent_acp"` for 3-container ACP OAuth mode):
   ```protobuf
   agent_id: "my-quant-agent-01"
   template_slug: "system-long-term-player"
   adapter: "agent_acp"
   interval_seconds: 900
   execution_env: "paper"
   alpaca_paper: true
   confirm_live_trading: false
   broker: "trade_gateway"
   trade_gateway_url: "http://quantvibe-trade-gateway:8788"
   api_base_url: "https://api.quantvibe.app"
   mcp_base_url: "https://mcp.quantvibe.app"
   require_bracket_on_entry: true
   auto_place_exit_orders: true
   wash_sale_policy: "block"
   exit_monitor_interval_secs: 60
   fill_callback_url: "http://quant-agent:8787/v1/callbacks/order-filled"
   push_telemetry: true
   commit_intents: true
   ```
2. **`.env`** — generate three random 48-character hex tokens on your laptop (`openssl rand -hex 24` on macOS/Linux, or PowerShell `-join ((1..24) | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) })`) and replace `192.168.1.50` with your Synology NAS LAN IP:
   ```dotenv
   QUANTVIBE_API_KEY=
   TRADE_GATEWAY_URL=http://quantvibe-trade-gateway:8788
   TRADE_GATEWAY_TOKEN=REPLACE_WITH_48_HEX_CHAR_RANDOM_TOKEN_1
   QUANTVIBE_ADAPTER=agent_acp
   QUANTVIBE_SWARM_ENDPOINT=http://agent-acp:7777
   QUANTVIBE_SWARM_HARNESS=acp
   QUANTVIBE_SWARM_TOKEN=REPLACE_WITH_48_HEX_CHAR_RANDOM_TOKEN_2
   QUANTVIBE_SWARM_ISOLATION_POLICY=shared_sandbox
   QUANTVIBE_STRICT_SWARM_ONLY=1
   AGENT_ACP_IMAGE=local/agent-swarm-acp:latest
   QUANTVIBE_UI_BIND_HOST=192.168.1.50
   QUANTVIBE_UI_ALLOWED_HOST=192.168.1.50
   QUANTVIBE_GATEWAY_BIND_HOST=192.168.1.50
   ```
   *(If File Station hides dotfiles starting with `.`, verify `.env` and `.env.gateway` appear or temporarily name them `env.txt` and rename them in File Station; Container Manager automatically loads `.env` from the project path.)*
3. **`.env.gateway`**:
   ```dotenv
   QUANT_GATEWAY_VAULT_KEY=REPLACE_WITH_48_HEX_CHAR_RANDOM_TOKEN_3
   ```
4. ***(3-container ACP OAuth mode only)*** Upload **`agent-swarm.config.json`** (copied from [`agent-swarm.config.example.json`](../agent-swarm.config.example.json)) into `/docker/quantvibe-agent/`, and upload ONLY your OAuth session JSON file into `/docker/quantvibe-agent/acp-auth/` (see [Section 4](#4-acp-cli-oauth-setup-no-paid-llm-api-key-required)).

### Step 2.4 — Set Folder Ownership & File Permissions (`uid=1000:1000` + `0600`)

All three containers run strictly as non-root **`user: "1000:1000"`**. On Synology DSM, folders created in File Station default to your DSM admin user (commonly `uid=1026`, `gid=100`), which can cause `Permission denied` when mounting `./data`, `./gateway-data`, or `./acp-auth`.

Pick **one** of these two ways to set permissions cleanly:

- **Option 1 (Fastest — one SSH command):**
  ```bash
  sudo chown -R 1000:1000 /volume1/docker/quantvibe-agent/{data,gateway-data,acp-auth}
  sudo chmod 0700 /volume1/docker/quantvibe-agent/{data,gateway-data,acp-auth}
  sudo chmod 0600 /volume1/docker/quantvibe-agent/.env /volume1/docker/quantvibe-agent/.env.gateway
  sudo chmod 0600 /volume1/docker/quantvibe-agent/acp-auth/* 2>/dev/null || true
  ```
- **Option 2 (Zero SSH — Synology DSM Task Scheduler one-shot script):**
  1. Open **DSM Control Panel -> Task Scheduler**.
  2. Click **Create -> Scheduled Task -> User-defined script**.
  3. Set **Task** = `quantvibe-fix-perms`, **User** = `root`, uncheck **Enabled** (so it only runs when you click Run).
  4. Under **Task Settings -> Run command**, paste the four lines from Option 1 above (without `sudo`), click **OK**, select the task, and click **Run** once.
  5. Delete the task afterward if you no longer need it.

> **Using Docker named volumes instead of bind mounts?** If you use `docker-compose.byoa.yml` unmodified (which uses named Docker volumes `quant_agent_state` and `quant_gateway_state`), Docker initializes volume ownership for `quant-agent` and `quantvibe-trade-gateway` automatically; you only need `1000:1000` / `0700` / `0600` permissions on `./acp-auth` and `.env` / `.env.gateway`.

### Step 2.5 — Create the Project in Container Manager

1. Open **Container Manager -> Project -> Create**.
2. Fill in **General Settings**:
   - **Project Name:** `quantvibe-agent`
   - **Path:** Click **Set Path** and select `/docker/quantvibe-agent`.
   - **Source:** Choose **Create docker-compose.yml** (or **Use existing docker-compose.yml** if you already uploaded `compose.yaml`).
3. **Choose which Compose YAML to paste/use:**
   - **For 2-container mode (`deterministic` or `openai_compatible`):** Paste the contents of [`docker-compose.byoa.yml`](../docker-compose.byoa.yml) directly.
     - *(Optional)* To store state in your File Station folders for Hyper Backup, replace `quant_agent_state:/var/lib/quant-agent` with `./data:/var/lib/quant-agent` and `quant_gateway_state:/var/lib/quantvibe-gateway` with `./gateway-data:/var/lib/quantvibe-gateway`.
   - **For 3-container socketless `agent-swarm` + ACP OAuth mode:** Because Synology Container Manager's Project wizard expects a **single** YAML file (and running plain `docker compose config > compose.yaml` would bake plaintext tokens and workstation-specific absolute paths into the file), **paste this ready-to-use combined Synology `compose.yaml`** directly into Container Manager. It uses relative `./data`, `./gateway-data`, and `./acp-auth` bind mounts, preserves `${...}` interpolation from `.env`, uses universal `env_file` list syntax compatible with all DSM 7.2.x builds, and mounts **zero** `/var/run/docker.sock`:

     ```yaml
     services:
       quant-agent:
         image: docker.io/quantvibe/quant-agent:latest
         container_name: quant-agent
         user: "1000:1000"
         depends_on:
           - quantvibe-trade-gateway
           - agent-acp
         environment:
           QUANTVIBE_API_BASE_URL: ${QUANTVIBE_API_BASE_URL:-https://api.quantvibe.app}
           QUANTVIBE_MCP_BASE_URL: ${QUANTVIBE_MCP_BASE_URL:-https://mcp.quantvibe.app}
           QUANTVIBE_API_KEY: ${QUANTVIBE_API_KEY:-}
           TRADE_GATEWAY_URL: ${TRADE_GATEWAY_URL:-http://quantvibe-trade-gateway:8788}
           TRADE_GATEWAY_TOKEN: ${TRADE_GATEWAY_TOKEN:?set TRADE_GATEWAY_TOKEN in .env}
           QUANTVIBE_BROKER: trade_gateway
           QUANTVIBE_STRICT_GATEWAY_ONLY: "1"
           QUANTVIBE_STRICT_SWARM_ONLY: ${QUANTVIBE_STRICT_SWARM_ONLY:-1}
           QUANTVIBE_ADAPTER: ${QUANTVIBE_ADAPTER:-agent_acp}
           QUANTVIBE_SWARM_ENDPOINT: ${QUANTVIBE_SWARM_ENDPOINT:-http://agent-acp:7777}
           QUANTVIBE_SWARM_HARNESS: ${QUANTVIBE_SWARM_HARNESS:-acp}
           QUANTVIBE_SWARM_TOKEN: ${QUANTVIBE_SWARM_TOKEN:?set QUANTVIBE_SWARM_TOKEN in .env}
           QUANTVIBE_SWARM_ISOLATION_POLICY: ${QUANTVIBE_SWARM_ISOLATION_POLICY:-shared_sandbox}
           QUANTVIBE_INTERVAL_SECONDS: ${QUANTVIBE_INTERVAL_SECONDS:-900}
           QUANTVIBE_REQUIRE_BRACKET_ON_ENTRY: ${QUANTVIBE_REQUIRE_BRACKET_ON_ENTRY:-true}
           QUANTVIBE_AUTO_PLACE_EXIT_ORDERS: ${QUANTVIBE_AUTO_PLACE_EXIT_ORDERS:-true}
           QUANTVIBE_WASH_SALE_POLICY: ${QUANTVIBE_WASH_SALE_POLICY:-block}
           QUANTVIBE_EXIT_MONITOR_INTERVAL_SECS: ${QUANTVIBE_EXIT_MONITOR_INTERVAL_SECS:-60}
           QUANTVIBE_FILL_CALLBACK_URL: ${QUANTVIBE_FILL_CALLBACK_URL:-http://quant-agent:8787/v1/callbacks/order-filled}
           QUANTVIBE_UI_BIND: 0.0.0.0:8787
           QUANTVIBE_UI_ALLOWED_HOST: ${QUANTVIBE_UI_ALLOWED_HOST:-}
           QUANTVIBE_UI_WAIT_FOR_SETUP: ${QUANTVIBE_UI_WAIT_FOR_SETUP:-1}
           QUANTVIBE_STATE_DIR: /var/lib/quant-agent
         ports:
           - "${QUANTVIBE_UI_BIND_HOST:-127.0.0.1}:8787:8787"
         volumes:
           - ./agent_config.txtpb:/etc/quant-agent/agent_config.txtpb:ro
           - ./data:/var/lib/quant-agent
         networks:
           - platform-egress
           - trade-exec-net
           - agent-llm-net
         read_only: true
         tmpfs:
           - /tmp
         cap_drop: [ALL]
         security_opt: ["no-new-privileges:true"]
         pids_limit: 128
         mem_limit: 256m
         restart: unless-stopped

       quantvibe-trade-gateway:
         image: docker.io/quantvibe/quantvibe-trade-gateway:latest
         container_name: quantvibe-trade-gateway
         user: "1000:1000"
         command: ["serve", "--allow-non-loopback"]
         env_file:
           - .env.gateway
         environment:
           QUANT_GATEWAY_BIND: 0.0.0.0:8788
           QUANT_GATEWAY_ENVIRONMENT: ${QUANT_GATEWAY_ENVIRONMENT:-paper}
           QUANT_GATEWAY_DEFAULT_PLUGIN: ${QUANT_GATEWAY_DEFAULT_PLUGIN:-alpaca}
           QUANT_GATEWAY_REQUIRE_BRACKET_ON_ENTRY: ${QUANT_GATEWAY_REQUIRE_BRACKET_ON_ENTRY:-true}
           QUANT_GATEWAY_WASH_SALE_POLICY: ${QUANT_GATEWAY_WASH_SALE_POLICY:-block}
           QUANT_GATEWAY_ALLOW_OPTIONS: ${QUANT_GATEWAY_ALLOW_OPTIONS:-true}
           QUANT_GATEWAY_FILL_CALLBACK_URL: ${QUANT_GATEWAY_FILL_CALLBACK_URL:-http://quant-agent:8787/v1/callbacks/order-filled}
           QUANT_GATEWAY_FILL_POLL_INTERVAL_SECS: ${QUANT_GATEWAY_FILL_POLL_INTERVAL_SECS:-10}
           QUANT_GATEWAY_VAULT_DIR: /var/lib/quantvibe-gateway/vault
           TRADE_GATEWAY_AUTH_TOKEN: ${TRADE_GATEWAY_TOKEN:?set TRADE_GATEWAY_TOKEN in .env}
         ports:
           - "${QUANTVIBE_GATEWAY_BIND_HOST:-127.0.0.1}:8788:8788"
         volumes:
           - ./gateway-data:/var/lib/quantvibe-gateway
         networks:
           - trade-exec-net
           - broker-egress
         read_only: true
         tmpfs:
           - /tmp
         cap_drop: [ALL]
         security_opt: ["no-new-privileges:true"]
         pids_limit: 128
         mem_limit: 128m
         restart: unless-stopped

       agent-acp:
         image: ${AGENT_ACP_IMAGE:-ghcr.io/omnisolo-llc/agent-swarmd:latest}
         container_name: agent-acp
         user: "1000:1000"
         command:
           - "--allow-remote"
           - "--token-env"
           - "AGENT_SWARM_TOKEN"
           - "--state-dir"
           - "/var/tmp/agent-swarm/state"
         environment:
           AGENT_SWARM_BIND: "0.0.0.0:7777"
           AGENT_SWARM_TOKEN: ${QUANTVIBE_SWARM_TOKEN:?set QUANTVIBE_SWARM_TOKEN in .env}
           AGENT_SWARM_CONFIG: "/etc/agent-swarm/config.json"
           HOME: "/var/tmp/agent-swarm"
           XDG_STATE_HOME: "/var/tmp/agent-swarm/state"
         volumes:
           - ./agent-swarm.config.json:/etc/agent-swarm/config.json:ro
           - ./acp-auth:/app/acp-auth:ro
         read_only: true
         tmpfs:
           - /tmp:rw,nosuid,nodev,size=128m
           - /var/tmp/agent-swarm:rw,nosuid,nodev,size=256m,uid=1000,gid=1000,mode=0700
         cap_drop: [ALL]
         security_opt: ["no-new-privileges:true"]
         pids_limit: 256
         mem_limit: 1g
         networks:
           - agent-llm-net
           - llm-egress
         restart: unless-stopped

     networks:
       platform-egress:
         driver: bridge
       broker-egress:
         driver: bridge
       trade-exec-net:
         driver: bridge
         internal: true
       agent-llm-net:
         driver: bridge
         internal: true
       llm-egress:
         driver: bridge
     ```

4. Click **Next**. On the **Web Portal Settings** step, leave **Set up web portal via Web Station** unchecked and click **Next**.
5. Check **Start the project once it is created** and click **Done**.
6. Wait until all containers turn green (**Running**) under **Container Manager -> Container**.
7. Open **`http://<NAS_LAN_IP>:8788`** (Trade Gateway UI) to paste your `TRADE_GATEWAY_TOKEN` and save your Alpaca Paper (`PK...`) API keys, then open **`http://<NAS_LAN_IP>:8787`** (Agent Control UI) to verify health on the **System Status** tab!

---

## 4. ACP CLI OAuth Setup (No Paid LLM API Key Required)

When using `adapter: "agent_acp"`, **`quant-agent` needs NO paid LLM studio API key (`AGENT_AI_API_KEY` stays empty)**. Instead, your isolated `agent-acp` (`agent-swarmd`) sidecar uses your existing logged-in ACP-compatible CLI OAuth session JSON.

> **Licensing & Bring-Your-Own-CLI Note:** Neither `quantvibe-agent` nor `agent-swarm` bundles or redistributes third-party proprietary agent binaries. You install your chosen ACP-compatible CLI yourself under its vendor terms and supply your own logged-in OAuth session.

### Step 4.1 — Authenticate Once via Browser OAuth on Your Workstation

Headless NAS servers do not have a desktop browser for interactive OAuth sign-in, so log in once on your laptop/workstation:

1. Install and launch your ACP-compatible CLI on your laptop/workstation.
2. Complete the interactive browser OAuth sign-in (`<your-acp-cli> login` or first-run OAuth prompt).
3. Verify the CLI works locally and locate the single OAuth session JSON file inside your CLI's local auth/config directory (do **not** copy your entire home directory or unrelated credentials).

### Step 4.2 — Prepare Your `agent-acp` Sidecar Image (`AGENT_ACP_IMAGE`)

Because `agent-swarmd`'s socketless `LocalProcessProvider` isolates every task inside a fresh `0700` per-session `$HOME` under `/var/tmp/agent-swarm/state/sandboxes/<id>/home` — **and clears daemon environment variables (`env_clear()`, setting `PATH=/usr/local/bin:/usr/bin:/bin`)** so concurrent/sequential sessions never leak secrets or state — your sidecar image should include:
1. The `agent-swarmd` binary set as `ENTRYPOINT ["/usr/local/bin/agent-swarmd"]` (so Compose's `command: ["--allow-remote", ...]` passes flags directly to `agent-swarmd`).
2. Your installed ACP-compatible CLI binary (placed in `/usr/local/bin:/usr/bin:/bin` or invoked by absolute path).
3. A small read-only-safe wrapper script (`/usr/local/bin/acp-oauth-wrapper`) referenced by `agent-swarm.config.json` that reads directly from the fixed `:ro` mount `/app/acp-auth/*.json` and stages those files into the session's writable `$HOME` with `umask 077` (plus `settings.json` with `{"trustedWorkspaces":["/var/tmp/agent-swarm"]}`) before `exec`-ing your ACP CLI in stdio ACP mode.

Example operator wrapper script (`/usr/local/bin/acp-oauth-wrapper`):

```sh
#!/bin/sh
set -eu
umask 077

# NOTE: `LocalProcessProvider` runs `env_clear()` and sets `PATH=/usr/local/bin:/usr/bin:/bin`,
# so read directly from the fixed `:ro` bind mount `/app/acp-auth` and invoke your CLI from
# `/usr/local/bin` (or by absolute path).
# Replace `.acp-cli` and `<your-acp-cli>` with your ACP-compatible CLI's config dir and command.
AUTH_SRC="/app/acp-auth"
AUTH_DST="${HOME}/.acp-cli"

mkdir -p "${AUTH_DST}"
chmod 0700 "${AUTH_DST}"

# Stage ONLY the read-only mounted OAuth session JSON into the isolated per-session tmpfs HOME
for f in "${AUTH_SRC}"/*.json; do
  [ -f "$f" ] || continue
  cp "$f" "${AUTH_DST}/$(basename "$f")"
  chmod 0600 "${AUTH_DST}/$(basename "$f")"
done

# Pre-trust the isolated tmpfs sandbox root so non-interactive ACP turns do not prompt
if [ ! -f "${AUTH_DST}/settings.json" ]; then
  printf '{"trustedWorkspaces":["/var/tmp/agent-swarm"]}\n' > "${AUTH_DST}/settings.json"
  chmod 0600 "${AUTH_DST}/settings.json"
fi

# Launch your ACP-compatible CLI in ACP stdio mode
exec /usr/local/bin/<your-acp-cli> acp "$@"
```

Minimal operator `Dockerfile` pattern (keeps `ENTRYPOINT` aligned with `docker-compose.swarm-acp.yml`):

```dockerfile
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
# 1. Copy your compiled `agent-swarmd` binary (from `agent-swarm` repo or image)
COPY agent-swarmd /usr/local/bin/agent-swarmd
# 2. Install your chosen ACP-compatible CLI binary into /usr/local/bin/<your-acp-cli>
# ... (vendor install steps) ...
# 3. Install the OAuth staging wrapper
COPY --chmod=0755 acp-oauth-wrapper /usr/local/bin/acp-oauth-wrapper
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/agent-swarmd"]
```

Build and load the image onto your NAS (either directly on the NAS, via your private registry, or `docker save local/agent-swarm-acp:latest | ssh user@<NAS_LAN_IP> 'docker load'`, or **Container Manager -> Image -> Add -> Add from file** in the Synology UI).

### Step 4.3 — Transfer ONLY the OAuth Session JSON to Your NAS

Choose **Synology File Station** or **`scp`**:

- **Via Synology File Station (No SSH):**
  1. Open **File Station** -> `/docker/quantvibe-agent/acp-auth/`.
  2. Click **Upload -> Upload - Overwrite** and select ONLY your OAuth session JSON file.
  3. Apply `1000:1000` ownership and `0700`/`0600` permissions using [Step 2.4](#step-24--set-folder-ownership--file-permissions-uid10001000--0600).
- **Via `scp` / SSH** (works both on initial setup and later rotations even if your Synology SSH user is `uid=1026` while the container uses `uid=1000`):
  ```bash
  ssh user@192.168.1.50 'sudo mkdir -p /volume1/docker/quantvibe-agent/acp-auth && sudo chown "$(id -u):$(id -g)" /volume1/docker/quantvibe-agent/acp-auth && chmod 0700 /volume1/docker/quantvibe-agent/acp-auth'
  scp /path/to/local/oauth-token.json user@192.168.1.50:/volume1/docker/quantvibe-agent/acp-auth/
  ssh user@192.168.1.50 'sudo chown -R 1000:1000 /volume1/docker/quantvibe-agent/acp-auth && sudo chmod 0700 /volume1/docker/quantvibe-agent/acp-auth && sudo chmod 0600 /volume1/docker/quantvibe-agent/acp-auth/*'
  ```

### Step 4.4 — Strict Read-Only Mounting & Secret Boundary Verification

Double-check your Compose configuration before starting:
- `./acp-auth:/app/acp-auth:ro` is mounted **ONLY** on `agent-acp`.
- `./acp-auth` is **NEVER** mounted on `quant-agent` or `quantvibe-trade-gateway`.
- `AGENT_AI_API_KEY` is left **empty** in `quant-agent` (both `.env` and the Control UI write-only vault).
- `agent-acp` has **no `ports:` section** and is connected **only** to `agent-llm-net` (`internal: true`) and `llm-egress`.

### Step 4.5 — Refreshing / Rotating an Expired OAuth Session

Because `./acp-auth` is mounted `:ro`, if your upstream OAuth refresh token eventually expires or is revoked:
1. Run `<your-acp-cli> login` again on your laptop/workstation.
2. Overwrite the OAuth JSON file in `/volume1/docker/quantvibe-agent/acp-auth/` via File Station or by re-running the 3-line `scp` sequence in [Step 4.3](#step-43--transfer-only-the-oauth-session-json-to-your-nas) (which restores `1000:1000` ownership and `0700`/`0600` permissions).
3. Restart ONLY `agent-acp` (zero downtime for `quantvibe-trade-gateway` or resting bracket exits):
   - **SSH:** `docker compose -f docker-compose.byoa.yml -f docker-compose.swarm-acp.yml restart agent-acp`
   - **Synology UI:** **Container Manager -> Container -> `agent-acp` -> Action -> Restart**.

### Step 4.6 — Troubleshooting Synology UID / Permission / ACL Issues

| Symptom | Root Cause on Synology DSM | Fix |
|---|---|---|
| `cp: can't open '/app/acp-auth/...': Permission denied` | File uploaded via File Station is owned by DSM admin (`uid=1026`) with mode `0600`, while container runs as `uid=1000:1000`. | Run `sudo chown -R 1000:1000 /volume1/docker/quantvibe-agent/acp-auth && sudo chmod 0700 /volume1/docker/quantvibe-agent/acp-auth && sudo chmod 0600 /volume1/docker/quantvibe-agent/acp-auth/*` (or via Task Scheduler in Step 2.4). |
| `Permission denied` persists even after `chown 1000:1000` | Synology shared folders inherit **Windows/DSM Extended ACLs** that can override POSIX bits. | Inspect with `synoacltool -get /volume1/docker/quantvibe-agent/acp-auth`. In File Station -> right-click `acp-auth` -> **Properties -> Permission -> Advanced options -> Make inherited permissions explicit**, then remove extra user entries or re-run `chown 1000:1000` + `chmod 0700`/`0600`. |
| `Read-only file system` inside `agent-acp` | Container runs with `read_only: true` and CLI tried to write outside `$HOME` or `/tmp`. | Ensure `HOME=/var/tmp/agent-swarm`, `XDG_STATE_HOME=/var/tmp/agent-swarm/state`, and both `tmpfs` mounts (`/tmp` and `/var/tmp/agent-swarm` with `uid=1000,gid=1000,mode=0700`) are present in your Compose file. |
| `bwrap: setting up uid map: Operation not permitted` | Synology kernel + `cap_drop: [ALL]` + `no-new-privileges:true` blocks nested bubblewrap user namespaces. | Keep `"bwrap": false` and `"tier": "local_process"` in `agent-swarm.config.json`. The container itself already provides full OCI isolation with zero capabilities. |

---

## 5. Verification, Firewall / Reverse Proxy & Troubleshooting Checklist

### 5.1 — Local Health Checks

1. **Trade Gateway UI (`http://<NAS_LAN_IP>:8788`):**
   - Paste `TRADE_GATEWAY_TOKEN` into **Gateway Auth Token**.
   - Confirm broker keys show **Configured** (`Alpaca Paper`, `PK...`) and status shows **Connected / Active**.
   - Confirm **Mandatory GTC Brackets** = Enabled and **Wash-Sale Guard (30-Day IRS)** = `Block`.
2. **Agent Control UI (`http://<NAS_LAN_IP>:8787` -> System Status tab):**
   - Check all 6 diagnostic cards (also available at `GET http://<NAS_LAN_IP>:8787/api/status`):
     1. **Trade Gateway & Broker** — green / connected via Protobuf.
     2. **Order-Fill Callbacks & Auto-Exits** — callback URL `http://quant-agent:8787/v1/callbacks/order-filled` active.
     3. **AI Decision Engine** — shows `agent_acp` healthy at `http://agent-acp:7777` (verifies `agent-swarmd` `/healthz`; run `quant-agent doctor` below to also verify authenticated Protobuf `GetPoolStatus`) or `deterministic` ready.
     4. **QuantVibe Platform Sync** — green if `QUANTVIBE_API_KEY` is configured, or clean standalone local mode if blank.
     5. **Safety Guardrails & Wash-Sale Guard** — Stage A caps, brackets, and wash-sale guard verified.
     6. **Scheduler & Last Cycle** — scheduler running (`900s` default); click **Run Cycle Now** to verify an end-to-end paper decision cycle.
3. **CLI Self-Test (`quant-agent doctor` — works without a shell in Distroless):**
   ```bash
   docker exec quant-agent /usr/local/bin/quant-agent doctor --config /etc/quant-agent/agent_config.txtpb
   ```
   Confirm `[PAPER]` banner, Trade Gateway connectivity, `agent-swarm` health (when `adapter: "agent_acp"`), and zero failures.

### 5.2 — QuantVibe Cloud Heartbeat (Optional Platform Sync)

If you configured `QUANTVIBE_API_KEY` (`qv_agent_...`):
1. Open **`https://quantvibe.app/terminal/auto-trader`** -> **My Traders** -> select your `agent_id` -> **Status & Health** tab.
2. Or check **`https://quantvibe.app/terminal/account?tab=agents`**.
3. Verify live heartbeat timestamp, Dexter `<= 1.0%` grounding pass rate, positions, and telemetry status.

### 5.3 — Synology DSM Firewall & HTTPS Reverse Proxy Notes

- **LAN-Only Firewall Rule (Recommended):**
  - Open **DSM Control Panel -> Security -> Firewall -> Edit Rules**.
  - Allow TCP ports **`8787`** and **`8788`** **ONLY** from your local LAN subnet (e.g., `192.168.1.0/24`) or Tailscale subnet (`100.64.0.0/10`).
  - **NEVER** port-forward raw HTTP `:8787` or `:8788` directly to the public internet on your router.
  - Port `7777` (`agent-acp`) is intentionally **not published** to the host and needs no firewall rule.
- **Off-LAN Access via DSM Reverse Proxy (HTTPS) or Tailscale:**
  - **Tailscale (easiest zero-port-forward remote access):** Install the Synology Tailscale package, set `QUANTVIBE_UI_BIND_HOST`, `QUANTVIBE_UI_ALLOWED_HOST`, and `QUANTVIBE_GATEWAY_BIND_HOST` to your NAS's Tailscale IP (`100.x.y.z`), and restart the stack.
  - **Synology DSM Reverse Proxy (HTTPS TLS):**
    1. Open **DSM Control Panel -> Login Portal -> Advanced -> Reverse Proxy -> Create**.
    2. Set **Source:** `HTTPS`, Hostname `agent.yourdomain.com`, Port `443` (with Let's Encrypt certificate in **Control Panel -> Security -> Certificate**).
    3. Set **Destination:** `HTTP`, Hostname `127.0.0.1` (or `<NAS_LAN_IP>`), Port `8787`.
    4. Put an authenticating proxy/SSO layer in front of it, set `QUANTVIBE_UI_ALLOWED_HOST=agent.yourdomain.com` (and optionally `QUANTVIBE_UI_TRUSTED_EMAIL=you@example.com` if your proxy forwards trusted email headers) in `.env`, and recreate `quant-agent`.

### 5.4 — Common Troubleshooting Matrix

| Symptom / Error | Likely Cause | Fix |
|---|---|---|
| Browser shows `403 Forbidden` / invalid `Host` header on `:8787` | Anti-DNS-rebinding guard rejected the Host header because `QUANTVIBE_UI_ALLOWED_HOST` is blank or mismatched. | Set `QUANTVIBE_UI_ALLOWED_HOST=<NAS_LAN_IP>` (or your exact `.local` / reverse-proxy hostname, without `http://` or `:8787`) in `.env` and restart `quant-agent`. |
| Trade Gateway refuses startup or rejects calls (`401`) | `TRADE_GATEWAY_TOKEN` is shorter than 16 characters or differs between `quant-agent` and `quantvibe-trade-gateway`. | Generate a 48-hex-char token (`openssl rand -hex 24`), set it in `.env`, restart both containers, and re-paste it into `http://<NAS_LAN_IP>:8788`. |
| `agent-swarm` returns `TIER_POLICY_VIOLATION` (`403`) | `QUANTVIBE_SWARM_ISOLATION_POLICY` was set to `per_session_microvm` on a socketless `local_process` NAS sidecar. | Keep `QUANTVIBE_SWARM_ISOLATION_POLICY=shared_sandbox` (the default in `docker-compose.swarm-acp.yml`). |
| `agent-acp` unreachable from `quant-agent` | `agent-acp` is still starting, crashed on invalid `agent-swarm.config.json`, or `QUANTVIBE_SWARM_TOKEN` does not match. | Inspect logs with `docker logs agent-acp` (or **Container Manager -> Container -> `agent-acp` -> Log**). Confirm `AGENT_SWARM_TOKEN` matches `QUANTVIBE_SWARM_TOKEN` and JSON syntax is valid. |
| `401 Unauthorized` from upstream AI provider inside `agent-acp` | Mounted OAuth session JSON expired or wrapper did not find a `*.json` file in `/app/acp-auth`. | Re-authenticate on your workstation, copy the fresh JSON file to `acp-auth/` (`0600`, `1000:1000`), and restart `agent-acp` (Step 4.5). |
| `quant-agent` refuses startup on `agent_config.txtpb` | A secret/API key string or secret field name was accidentally placed inside `agent_config.txtpb`. | Remove all keys/tokens from `agent_config.txtpb`; keep secrets strictly in `.env`, `.env.gateway`, or the write-only UI vaults. |

### 5.5 — Paper -> Live Real-Money 4-Lock Safety Checklist

Never switch to Live real-money trading until you have verified multiple clean Paper cycles, bracket exits, and System Status checks. Live execution fails closed unless **ALL FOUR** locks on `quant-agent` AND **ALL THREE** live locks on `quantvibe-trade-gateway` are explicitly enabled:

- [ ] **Lock 1 (`agent_config.txtpb`):** `execution_env: "live"`
- [ ] **Lock 2 (`agent_config.txtpb`):** `alpaca_paper: false`
- [ ] **Lock 3 (`quant-agent` CLI command):** override `command: ["daemon", "--allow-live"]` in your Compose file
- [ ] **Lock 4 (`agent_config.txtpb` or `.env`):** `confirm_live_trading: true` (or `QUANTVIBE_CONFIRM_LIVE_TRADING=true`)
- [ ] **Gateway Live Locks (`.env` + `.env.gateway`):**
  - In **`.env`** (required so Compose's `QUANT_GATEWAY_ENVIRONMENT: ${QUANT_GATEWAY_ENVIRONMENT:-paper}` resolves to `live` rather than overriding `.env.gateway`):
    ```dotenv
    QUANT_GATEWAY_ENVIRONMENT=live
    ```
  - In **`.env.gateway`**:
    ```dotenv
    QUANT_GATEWAY_ENVIRONMENT=live
    QUANT_ALLOW_LIVE_EXECUTION=1
    QUANT_CONFIRM_LIVE_EXECUTION=true
    ```
- [ ] **Live Alpaca Keys (`http://<NAS_LAN_IP>:8788`):** Save your Alpaca **Live** key pair (`AK...` prefix — `PK...` paper keys are rejected in live mode).
- [ ] **Stage B Live Permission Policy (`agent_config.txtpb`):** Review `trade_permission_policy` (`default_action: "HUMAN_REVIEW"`, explicit `DENY` rules, notional & drawdown circuit breakers) before launching.
- [ ] **Verify `[LIVE REAL-MONEY]` preflight before running:**
  ```bash
  docker exec quant-agent /usr/local/bin/quant-agent doctor --allow-live --config /etc/quant-agent/agent_config.txtpb
  ```
- [ ] **Remote Access Hardening:** Front `:8787` and `:8788` with Tailscale or an authenticated HTTPS reverse proxy if accessed off-LAN.
