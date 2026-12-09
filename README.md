# quantvibe-agent (`quant-agent`)

Open-source (**Apache-2.0**), zero-custody **Bring-Your-Own-Agent (BYOA)** trading runtime, fixed-point Stage A pre-trade risk engine, mandatory broker-native GTC bracket guardrails, Stage B fine-grained trade permission policy engine, local Dexter numerical grounding verifier, and strictly read-only MCP bridge.

## Standalone Local Independence (Apache-2.0 — Optional Platform Subscription)

`quant-agent` is a **100% self-contained open-source trading runtime** with its own built-in `900s` local scheduler daemon, bundled strategy templates, custom local `strategy_file` support, and direct connection to `quantvibe-trade-gateway` (broker execution & live quotes).

- **Platform subscription (`QUANTVIBE_API_KEY`) is strictly OPTIONAL:** Without `QUANTVIBE_API_KEY`, `quant-agent` makes **zero calls** to `api.quantvibe.app`, fetches live bid/ask quotes directly from `quantvibe-trade-gateway`, grounds Stage A collars/brackets and Dexter `<= 1.0%` verification against live broker quotes, and executes trades independently on your local machine/NAS/server.
- **Offline / Outage Resilient:** Even when `QUANTVIBE_API_KEY` *is* configured (to opt into QuantVibe Platform Desk Cards, GroundTruthPacks, remote templates, and Arena leaderboard telemetry), if `api.quantvibe.app` is temporarily unreachable, returns `5xx`, or times out, every platform call degrades gracefully with a warning — **your local agent never stops or blocks trading**!
- **Setup UI (`QUANTVIBE_UI_WAIT_FOR_SETUP=1`):** Only `TRADE_GATEWAY_TOKEN` (when routing through `quantvibe-trade-gateway`) is required to start; `QUANTVIBE_API_KEY` is labeled optional and never blocks startup.

## Full Suite Setup on a NAS (Just Works — Step-by-Step)

> **Synology DSM UI & Socketless `agent-swarm` + ACP OAuth Guide:** For the complete step-by-step walkthrough — including **Synology DSM Container Manager UI (clickable GUI)**, **Docker Compose via SSH**, **ACP CLI OAuth session transfer & rotation** (no paid LLM API key needed), Synology `uid=1000:1000` / ACL troubleshooting, and the **ZERO `/var/run/docker.sock` guarantee** (`agent-swarmd` in `local_process` / `os_sandbox` tier) — see **[`docs/synology-nas-setup.md`](docs/synology-nas-setup.md)** and the ready-to-use Compose overlay **[`docker-compose.swarm-acp.yml`](docker-compose.swarm-acp.yml)** (+ [`agent-swarm.config.example.json`](agent-swarm.config.example.json)).

Follow these 6 steps to run the complete, zero-custody QuantVibe trading suite (`quant-agent` + `quantvibe-trade-gateway` + optional socketless `agent-swarm` AI sidecar) on any Linux server or NAS (Synology, TrueNAS, Unraid, Raspberry Pi/ARM64, or x86_64 host). Both `docker.io/quantvibe/quant-agent:latest` and `docker.io/quantvibe/quantvibe-trade-gateway:latest` are public multi-arch (`linux/amd64` + `linux/arm64`) images. **No container ever mounts `/var/run/docker.sock`.**

**Prerequisites on your NAS:** Docker Engine, Docker Compose v2 (`docker compose`), `openssl`, and `git`.

### Step 1 — Get Your QuantVibe Platform API Key (`qv_agent_*`)

*(Optional if running 100% standalone locally; required for QuantVibe Desk Cards, GroundTruthPacks, remote strategy templates, and live **My Traders** Arena tracking.)*

1. Sign in at **`https://quantvibe.app/terminal/account?tab=agents`**.
2. Click **Create Agent API Key**, pick a name / `agent_id` (e.g. `my-quant-agent-01`), and copy the generated **`qv_agent_...`** key (shown once).
3. *(Optional)* On that same tab, you can save your private Control UI URL (for example via Tailscale or your own reverse proxy) as a personal shortcut link visible only to you.

### Step 2 — Get Your Alpaca Broker API Keys

1. Start with an **Alpaca Paper Trading** account (`https://paper-api.alpaca.markets`, Key ID starts with `PK...`) to verify the full pipeline before switching to **Live** (`https://api.alpaca.markets`, Key ID starts with `AK...`).
2. Keep these keys ready for **Step 5** — they go **strictly** into `quantvibe-trade-gateway` (`http://127.0.0.1:8788`), **NEVER** into `quant-agent` or `.env`.

### Step 3 — Choose & Prepare Your AI Decision Engine

Pick one of the three supported engines:

- **Option A — `$0` Deterministic Rules (2 containers, fastest):**
  - Zero AI credentials or extra containers needed (`QUANTVIBE_ADAPTER=deterministic`). Skip directly to **Step 4**.
- **Option B — Socketless `agent-swarm` + ACP CLI Sidecar (`agent_acp`, 3 containers — Uses Your Existing Logged-In OAuth Session, NO Paid LLM API Key, ZERO `/var/run/docker.sock`):**
  1. **Log in on your workstation/laptop first** (where you have a browser) using your ACP-compatible CLI (`<your-acp-cli> login` or interactive browser OAuth sign-in) so the CLI writes its local OAuth session JSON file inside its local auth directory.
  2. **Copy ONLY the OAuth session JSON file to your NAS** with locked-down permissions (`0700` dir, `0600` file, `1000:1000` owner — never commit it and never mount it into `quant-agent` or `quantvibe-trade-gateway`; Synology users replace `/srv/quantvibe-agent` with `/volume1/docker/quantvibe-agent` per `docs/synology-nas-setup.md`):
     ```bash
     ssh user@your-nas 'sudo mkdir -p /srv/quantvibe-agent/acp-auth && sudo chown -R "$(id -u):$(id -g)" /srv/quantvibe-agent/acp-auth && chmod 0700 /srv/quantvibe-agent/acp-auth'
     scp /path/to/your-local-cli-auth/oauth-token.json user@your-nas:/srv/quantvibe-agent/acp-auth/
     ssh user@your-nas 'sudo chown -R 1000:1000 /srv/quantvibe-agent/acp-auth && sudo chmod 0700 /srv/quantvibe-agent/acp-auth && sudo chmod 0600 /srv/quantvibe-agent/acp-auth/*'
     ```
     *(Run Step 4's `git clone` first if `/srv/quantvibe-agent` does not exist yet so `git clone ... .` clones into an empty directory.)*
  3. **Stage `agent-swarm.config.json` from [`agent-swarm.config.example.json`](agent-swarm.config.example.json)** (`enable_local_provider: true`, `tier: "local_process"`, zero Docker socket) and point `AGENT_ACP_IMAGE` in `.env` at your operator sidecar image combining `agent-swarmd` + your installed ACP-compatible CLI + OAuth staging wrapper (which stages `/app/acp-auth/*.json` with `umask 077` into per-session `0700` tmpfs `$HOME` alongside `{"trustedWorkspaces":["/var/tmp/agent-swarm"]}` in `settings.json`).
  4. **Launch with the shipped, validated overlay [`docker-compose.swarm-acp.yml`](docker-compose.swarm-acp.yml)** on internal `agent-llm-net` (`QUANTVIBE_STRICT_SWARM_ONLY=1`, leaving `AGENT_AI_API_KEY` completely blank):
     ```bash
     docker compose -f docker-compose.byoa.yml -f docker-compose.swarm-acp.yml up -d
     ```
  5. See **[`docs/synology-nas-setup.md`](docs/synology-nas-setup.md)** for the full wrapper script, Synology DSM Container Manager UI setup, OAuth rotation, and Synology UID/ACL troubleshooting.
- **Option C — Codex (`agent_codex`) or OpenAI-Compatible BYOK (`openai_compatible`):**
  - **Only** when using Codex (`agent_codex` / `codex_cli`) or direct OpenAI-compatible endpoints (`openai_compatible`) do you supply **`OPENAI_API_KEY`** (or `AGENT_AI_API_KEY` alias in `quant-agent`'s write-only vault; local loopback Ollama/vLLM needs no key).

### Step 4 — Prepare `/srv/quantvibe-agent` on Your NAS (Exact Commands)

Run these commands directly on your NAS — replace ONLY the first 4 variables (`NAS_LAN_IP`, `AGENT_ID`, `QUANTVIBE_API_KEY`, and `ADAPTER`):

```bash
# 1. Set your NAS values (replace with your own)
NAS_LAN_IP="192.168.1.50"                      # Your NAS LAN IP (e.g. from `hostname -I`)
AGENT_ID="my-quant-agent-01"                   # Exact agent_id from Step 1
QUANTVIBE_API_KEY="qv_agent_REPLACE_ME"        # Optional: key from Step 1 (leave "" for local-only)
ADAPTER="deterministic"                        # deterministic | agent_acp | agent_codex | openai_compatible
TEMPLATE_SLUG="system-short-term-alpha"        # system-short-term-alpha | system-long-term-player | etc.

# 2. Clone the repository onto your NAS
sudo mkdir -p /srv/quantvibe-agent
sudo chown "$(id -u):$(id -g)" /srv/quantvibe-agent
cd /srv/quantvibe-agent
git clone https://github.com/quant-vibe/quantvibe-agent.git .

# 3. Write your non-secret agent_config.txtpb (chmod 0444)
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

# 4. Generate random shared secrets and write .env + .env.gateway (chmod 0600)
TRADE_TOKEN="$(openssl rand -hex 24)"
VAULT_KEY="$(openssl rand -hex 24)"
SWARM_TOKEN="$(openssl rand -hex 24)"

cat > .env <<EOF
QUANTVIBE_API_KEY=${QUANTVIBE_API_KEY}
TRADE_GATEWAY_URL=http://quantvibe-trade-gateway:8788
TRADE_GATEWAY_TOKEN=${TRADE_TOKEN}
QUANTVIBE_ADAPTER=${ADAPTER}
QUANTVIBE_SWARM_TOKEN=${SWARM_TOKEN}
QUANTVIBE_UI_BIND_HOST=${NAS_LAN_IP}
QUANTVIBE_UI_ALLOWED_HOST=${NAS_LAN_IP}
QUANTVIBE_GATEWAY_BIND_HOST=${NAS_LAN_IP}
EOF
chmod 0600 .env

cat > .env.gateway <<EOF
QUANT_GATEWAY_VAULT_KEY=${VAULT_KEY}
EOF
chmod 0600 .env.gateway

echo "Save this TRADE_GATEWAY_TOKEN for the Trade Gateway UI login box: ${TRADE_TOKEN}"
```

### Step 5 — Launch & Configure via Your NAS LAN IP

1. **Start the containers on your NAS:**
   ```bash
   cd /srv/quantvibe-agent
   # Default 2-container stack (Option A deterministic or Option C openai_compatible):
   docker compose -f docker-compose.byoa.yml up -d

   # Or 3-container socketless `agent-swarm` + ACP OAuth stack (Option B — ZERO /var/run/docker.sock):
   # docker compose -f docker-compose.byoa.yml -f docker-compose.swarm-acp.yml up -d
   ```
2. **Open the Trade Gateway UI directly on your LAN at `http://<NAS_LAN_IP>:8788`:**
   - Paste your `TRADE_GATEWAY_TOKEN` from Step 4 into the **Gateway Auth Token** field.
   - Save your **Alpaca Paper** (`PK...`) or **Live** (`AK...`) API keys into the write-only vault (never revealable again).
   - Confirm **Wash-Sale Guard (30-Day IRS)** (`Block re-entry for 30 days (Default)` or `Warn AI in prompt only`), review risk caps (`max_single_position_pct`, mandatory GTC brackets), and optionally add Bark or webhook alerts.
3. **Open the Agent Control UI directly on your LAN at `http://<NAS_LAN_IP>:8787`:**
   - Verify your `QUANTVIBE_API_KEY` and `TRADE_GATEWAY_TOKEN` show as configured in **API Keys (Write-Only)** (and save `AGENT_AI_API_KEY` **only** if using Option C `openai_compatible` / `agent-codex`).
   - Select your strategy & adapter if needed, confirm **Wash-Sale Guard (30-Day IRS)**, and click **Run Cycle Now**.

### Step 6 — Verify Health on Local & Cloud Status Pages

1. **Local System Status Page (`http://<NAS_LAN_IP>:8787` → System Status tab):**
   - Open the **System Status** tab (or `GET /api/status`) for a live, color-coded health dashboard checking all 6 subsystems: **Trade Gateway & Broker**, **Order-Fill Callbacks & Auto-Exits**, **AI Decision Engine**, **QuantVibe Platform Sync**, **Safety Guardrails & Wash-Sale Guard**, and **Scheduler & Last Cycle**.
   - If anything is misconfigured (missing token, Alpaca keys not saved, unreachable AI sidecar, paused scheduler, or cycle error), the card displays an exact **Hint** telling you how to fix it.
2. **Cloud Status & Health Page (`https://quantvibe.app`):**
   - Open **`https://quantvibe.app/terminal/auto-trader`** → **My Traders** tab → select your agent → **Status & Health** tab (or check **`https://quantvibe.app/terminal/account?tab=agents`**) to confirm live heartbeats, telemetry compliance, Dexter grounding pass rate, equity curve, positions, and fills — with inline fix hints if telemetry is missing or stale.
3. **Ready to switch from Paper to Live Real Money?** Follow the **4-Lock Live Safety Gate** below (`execution_env: "live"`, `alpaca_paper: false`, `--allow-live`, `QUANTVIBE_CONFIRM_LIVE_TRADING=true`), set `QUANT_GATEWAY_ENVIRONMENT=live` in `.env` (plus `QUANT_ALLOW_LIVE_EXECUTION=1` and `QUANT_CONFIRM_LIVE_EXECUTION=true` in `.env.gateway`, with your `AK...` live Alpaca keys in `http://<NAS_LAN_IP>:8788`), and front `http://<NAS_LAN_IP>:8787` with an authenticated HTTPS reverse proxy if accessed off-LAN.

## 2-Minute Local CLI Quickstart (Build from Source)

```bash
# 1. Build `quant-agent`
cargo build --release

# 2. Initialize a workspace (defaults to Long-Term Agent `system-long-term-player`)
./target/release/quant-agent init --dir ./my-agent
cd ./my-agent
cp .env.example .env

# 3. Or launch immediately with the embedded Pure-Rust Local Web UI at http://127.0.0.1:8787
#    (select strategies/prompts, configure Alpaca or Protobuf Trade API Gateway, and save
#     API keys into a write-only 0600 local vault that can never be viewed again!)
../target/release/quant-agent ui --config ./agent_config.txtpb

# 4. Run a single dry-run simulation preview locally (read-only PaperSimBroker; zero telemetry pushed!)
../target/release/quant-agent run --once --config ./agent_config.txtpb --dry-run

# 5. Verify and run against Alpaca Paper or external Protobuf Trade API Gateway
../target/release/quant-agent doctor --config ./agent_config.txtpb
../target/release/quant-agent run --once --config ./agent_config.txtpb
```

## Architecture

```text
+-----------------------------------------------------------------------------+
|                        Local Host / Container (BYOA)                        |
|                                                                             |
|  +-----------------------+     read-only context     +-------------------+  |
|  |   Decision Adapter    | <-----------------------> |  quant-agent      |  |
|  | deterministic ($0 LLM)|                           |  mcp-serve        |  |
|  | openai_compatible     |     orders + analysis     | (7 read-only MCP  |  |
|  | codex_cli (sandboxed) | ------------------------> |  research tools)  |  |
|  | agent_swarm/codex/acp |                           +---------+---------+  |
|  | mcp_external (Bearer) |                                     |            |
|  +-----------------------+                                     |            |
|               |                                                |            |
|               v                                                |            |
|  +-------------------------------------------+                 |            |
|  | Stage A: Hard Deterministic Risk Gate     |                 |            |
|  |  - /v2/account health & FINRA PDT guard   |                 |            |
|  |  - /v2/clock & /v2/assets preflight       |                 |            |
|  |  - OCC option & short-option collateral   |                 |            |
|  |  - Kill-switch, drawdown & daily caps     |                 |            |
|  |  - Strict Dexter <= 1.0% Grounding Gate   |                 |            |
|  +--------------------+----------------------+                 |            |
|                       v                                        |            |
|  +-------------------------------------------+                 |            |
|  | Stage B: Fine-Grained Permission Policy   |                 |            |
|  |  - Strictest-Wins: DENY > HUMAN_REVIEW >  |                 |            |
|  |    AGENT_DECIDES > ALWAYS_ALLOW           |                 |            |
|  |  - Local Approval Queue (0600, SHA-256)   |                 |            |
|  |  - Local Pre-Flight DLP Scrubber          |                 |            |
|  +-----------+--------------------+----------+                 |            |
|              |                    |                            |            |
|   local exec |                    | one-way HTTPS / local_only | read-only  |
|   (4-lock    |                    | (per-order SHA-256 intent  | quotes /   |
|    live gate)|                    |  commit + no redirects)    | ground truth
|              v                    v                            v            |
|  +-------------------+   +----------------------------------------------+   |
|  | Local Broker      |   | QuantVibe API (Self-Hosted or Cloud)         |   |
|  | - AlpacaBroker    |   | - ZERO broker credentials ever sent          |   |
|  | - TradeGateway    |   | - Read-only market data & templates          |   |
|  |   (Protobuf/HTTP) |   | - Optional QUANTVIBE_LOCAL_ONLY=1 isolation  |   |
|  | - PaperSim (--dry)|   +----------------------------------------------+   |
|  +-------------------+                                                      |
+-----------------------------------------------------------------------------+
```

## Embedded Local Web UI & Zero-Custody Container Isolation

`quant-agent` ships as a zero-shell pure-Rust **Distroless** multi-arch (`linux/amd64` + `linux/arm64`) image (`docker.io/quantvibe/quant-agent:latest`) with an embedded localhost-only Web UI (`http://127.0.0.1:8787`):

- **Self-Contained 2-Container Docker Compose (`docker-compose.yml` / `docker-compose.byoa.yml`):**
  - **`quant-agent` (Control UI `http://127.0.0.1:8787`):** Holds ONLY your optional `QUANTVIBE_API_KEY`, `TRADE_GATEWAY_TOKEN`, optional `QUANTVIBE_SWARM_TOKEN`, and optional `AGENT_AI_API_KEY` (**only** needed for `openai_compatible` BYOK or `agent-codex` — **not** needed for `$0` `deterministic` or an OAuth-authenticated `agent-acp` sidecar) in a write-only `0600` local vault. **Broker API keys (`ALPACA_*`, Robinhood, IBKR) are strictly rejected and never stored in `quant-agent`!** Defaults to `$0` `deterministic` mode with `interval_seconds: 900`, mandatory broker-native GTC brackets (`require_bracket_on_entry: true`), automatic post-fill exits (`auto_place_exit_orders: true`), and 30-day IRS wash-sale protection (`wash_sale_policy: "block"`).
  - **`quantvibe-trade-gateway` (Gateway UI `http://127.0.0.1:8788`):** Holds ONLY your broker API keys (write-only `0600` vault) and enforces ALL trade guardrails, mandatory GTC brackets on opening equity entries, 30-day IRS wash-sale protection (`block` default / `warn` in UI), user trading preferences, kill switches, approvals, and alerts on `trade-exec-net` + `broker-egress`.
  - **Optional 3-Container Strict Sidecar Mode (`QUANTVIBE_STRICT_SWARM_ONLY=1`):** For clusters running an isolated `agent-acp` / `agent-codex` Protobuf sidecar (`agent-llm-net` + `llm-egress`), setting `QUANTVIBE_STRICT_SWARM_ONLY=1` disables direct `openai_compatible` calls so AI credentials stay strictly inside the isolated sidecar (`agent-acp` uses your mounted/injected logged-in ACP CLI OAuth session JSON — **no API key needed**; `agent-codex` uses `OPENAI_API_KEY`).
- **Default Strategy = Long-Term Agent (`system-long-term-player`):** Select any bundled strategy (`system-long-term-player`, `system-short-term-alpha`, `system-value-core`, `system-value-core-quant`, `system-tactical-core`), toggle composable prompt modules, or replace the prompt completely with your own custom strategy instructions.
- **Zero-Control Architecture:** QuantVibe only supplies read-only market/analytics intel and receives optional telemetry. Your local agent makes every decision, and every trade routes via binary Protobuf through `quantvibe-trade-gateway`.
- **Write-Only Zero-Reveal Vault (`0600`):** **No `GET` endpoint, HTML render, config dump, or error response can ever return any saved secret value — not even masked tails — even to the account owner.** Protected by loopback-only `Host` anti-DNS-rebinding checks, `X-Quant-Agent-UI: 1` + `Origin`/`Sec-Fetch-Site` CSRF write fences, and strict `default-src 'self'` CSP.

## Mandatory Protobuf Trade API Gateway, Broker-Native Brackets & Personal Alerts

All real paper/live trades route via binary **Protobuf (`application/x-protobuf`, `int64` fixed-point `10^-9` nanos)** to `quantvibe-trade-gateway` (`broker: "trade_gateway"`, `TRADE_GATEWAY_URL=http://quantvibe-trade-gateway:8788`, `TRADE_GATEWAY_TOKEN`).

- **Mandatory Self-Stopping GTC Brackets & Automatic Post-Fill Exit Orders (`require_bracket_on_entry: true`, `auto_place_exit_orders: true`):** Enforced defense-in-depth in BOTH `quant-agent` Stage A and `quantvibe-trade-gateway`. Opening equity orders on bracket-capable brokers use atomic broker-native `order_class: "bracket"` (`time_in_force: "gtc"`, TP + SL). For defined-risk long options (`order_class: "simple"`, `time_in_force: "day"`) and non-bracket brokers, the AI specifies `take_profit_price` (and optional `stop_loss_price`) in the SAME opening `OrderIntent`; `quantvibe-trade-gateway` write-ahead persists the exit plan and arms resting `SELL` / `SELL_TO_CLOSE` exit orders immediately upon fill/partial-fill, backed by HMAC-SHA256 signed `POST /v1/callbacks/order-filled` webhooks (`--callback-bind` for headless `--no-ui` daemons) and an independent high-frequency post-order fill monitor (`--exit-monitor-interval-secs`, default `60s`). The AI can adjust resting target/stop orders anytime via `order_adjustments` (`replace_order`), and any holding lacking both resting exits and a recovered target plan (e.g. after state corruption quarantine) is surfaced in `unprotected_holdings` for explicit AI decision rather than blindly liquidated.
- **Wash-Sale Protection (`wash_sale_policy: "block"` default, configurable in UI):** Enforced defense-in-depth in BOTH `quant-agent` and `quantvibe-trade-gateway`. An always-ON opposite-side wash-trade crossing guard (`WASH_TRADE_OPPOSITE_ORDER_CONFLICT`) blocks self-crossing orders, and a configurable 30-day IRS Section 1091 wash-sale guard (exact symbol + underlying ↔ CALL equivalence, recovering from broker fill history if local state is cleared) defaults to **`block`** and can be toggled between **`Block`** and **`Warn`** via native `<select>` controls in both the Agent Control UI and Trade Gateway UI (stricter gateway policy always wins).
- **Common Layer (`risk.rs`, `dexter.rs`, `permission.rs`, `symbols.rs`, `engine.rs`):** Always runs non-bypassable universal checks (canonical `BRK.B`/`BRK-B` share-class handling, fixed-point caps, Dexter `<= 1.0%` grounding, Stage B permissions, kill switch) BEFORE any gateway call.
- **Personal Push Notifications:** Configure personal Bark push alerts (`QUANT_BARK_URL=https://api.day.app/<device_key>`, or an internal Bark host explicitly allowlisted via `QUANT_BARK_ALLOWED_INTERNAL_HOSTS`), write-only HTTPS webhooks in `quantvibe-trade-gateway` (`http://127.0.0.1:8788/`), or self-hosted NotifyHub (`QUANT_NOTIFY_HUB_BASE_URL` + `QUANT_NOTIFY_HUB_API_KEY`). Test end-to-end delivery from the Control UI (`Test Push Alert`).

## Alpaca Account Setup (Paper & Live Real-Money — Zero Custody)

### 1. Paper Trading Setup (`https://paper-api.alpaca.markets`)

1. Sign in to the Alpaca Dashboard and select your **Paper Trading** account (`PA*` account number).
2. Generate a **Paper API Key Pair** (Key ID starts with `PK...`).
3. Start the 2-container stack (`docker compose up -d`) and save your Alpaca Paper keys **strictly inside `quantvibe-trade-gateway`** via its write-only local UI at `http://127.0.0.1:8788/` (or `.env.gateway`, `chmod 600` — **NEVER** put broker keys into `quant-agent`'s `.env` or `agent_config.txtpb`!).
4. Save optional `QUANTVIBE_API_KEY`, matching `TRADE_GATEWAY_TOKEN`, and (only if using `openai_compatible` or `agent-codex` — **not** needed for `$0` `deterministic` or an OAuth-authenticated `agent-acp` sidecar) `AGENT_AI_API_KEY` in `quant-agent`'s write-only Control UI at `http://127.0.0.1:8787/`.
5. Verify your paper configuration and gateway health:
   ```bash
   quant-agent doctor --config ./agent_config.txtpb
   ```
   `doctor` verifies `[PAPER]` mode, gateway Protobuf connectivity, `status == ACTIVE`, zero account/trading/transfer blocks, FINRA PDT counters, and all security self-tests.

### 2. Live Real-Money Setup (`https://api.alpaca.markets`)

Live trading handles **real money** and is protected by a **4-Lock Live Safety Gate** — live execution is refused fail-closed unless **ALL FOUR** locks are satisfied simultaneously:

1. **Lock 1 (`agent_config.txtpb`):** `execution_env: "live"`
2. **Lock 2 (`agent_config.txtpb`):** `alpaca_paper: false`
3. **Lock 3 (CLI flag):** `--allow-live` passed explicitly on `doctor`, `run`, `daemon`, or `approvals approve`
4. **Lock 4 (Explicit Confirmation):** `QUANTVIBE_CONFIRM_LIVE_TRADING=true` in environment (or `confirm_live_trading: true` in `agent_config.txtpb`)

Step-by-step live onboarding:

1. Generate a **Live API Key Pair** in your funded Alpaca Live account (Key ID starts with `AK...`; `PK*` keys are rejected in live mode and `AK*` keys are rejected in paper mode).
2. Store live broker credentials **exclusively in `quantvibe-trade-gateway`** (via write-only UI `http://127.0.0.1:8788/` or `.env.gateway` with `QUANT_GATEWAY_ENVIRONMENT=live`, `QUANT_ALLOW_LIVE_EXECUTION=1`, `QUANT_CONFIRM_LIVE_EXECUTION=true`, `QUANT_GATEWAY_VAULT_KEY`, `ALPACA_LIVE_API_KEY`, `ALPACA_LIVE_SECRET_KEY`).
3. Set `QUANTVIBE_CONFIRM_LIVE_TRADING=true` for `quant-agent` and configure `agent_config.txtpb` with `execution_env: "live"`, `alpaca_paper: false`, conservative Stage A circuit breakers, and an explicit Stage B `trade_permission_policy { ... }` block (see below).
4. Verify with `doctor --allow-live` before starting:
   ```bash
   quant-agent doctor --allow-live --config ./agent_config.txtpb
   ```
   Confirm the output banner prints `[LIVE REAL-MONEY]` and `https://api.alpaca.markets`, with `status=ACTIVE`, `trading_blocked=false`, and zero failures.
5. Start with `--dry-run` first, then run `--once --allow-live`, and only then launch `daemon --allow-live`.

### Hard Stage A Real-Money Protections (Always Enforced)

- **Agent-Scoped Orders & Manual Order Preservation:** Runtime stamps deterministic `qv-{sha256(agent_id)[..8]}-{hash20}` `client_order_id`s (ignoring LLM-supplied IDs). Manual/foreign resting orders (user stop-losses, brackets, other agents) are **NEVER** cancelled; conflicting agent orders fail closed (`FOREIGN_OPEN_ORDER_CONFLICT`).
- **Cancel-vs-Fill Race Guard:** Refreshes open orders after adapter execution, fails closed on any poll error/timeout, verifies terminal status and `final_filled_qty` via `GET /v2/orders/{id}` for every cancelled order, and blocks replacement (`OPEN_ORDER_FILLED_DURING_CANCEL`) if any fill occurred during cancellation.
- **FINRA PDT Lockout Guard:** Automatically blocks opening trades when `equity < $25,000` and (`pattern_day_trader == true` or `daytrade_count >= 3`).
- **Market Hours (`/v2/clock`) & Asset Preflight (`/v2/assets/{symbol}`):** Blocks opening orders when the market is closed (unless explicitly configured for extended-hours equity `LIMIT` `day` orders) and verifies `tradable`, `status == active`, `shortable`, and `fractionable` before submission.
- **OCC Option Gate & Short-Option Collateral:** Validates OCC symbol integrity, `>= 1 DTE` (no 0-DTE), whole integer contracts, blocks short options by default (`allow_short_options: false`), enforces exact covered-call share encumbrance and full cash-secured put strike collateral, and enforces `allow_margin: false` cash-only limits by default.
- **Circuit Breakers & Local Kill-Switch:**
  - Instant halt via `QUANTVIBE_KILL_SWITCH=true` OR touching `kill_switch_file` (e.g. `touch /var/run/quant-agent.halt`). Risk-reducing closing exits remain permitted by default (`kill_switch_allow_risk_reducing: true`).
  - Automatic daily drawdown halt (`max_daily_drawdown_pct`, default `0.05` = 5% from `last_equity`), single-order dollar cap (`max_order_notional_usd`), `max_orders_per_day`, and `max_daily_gross_notional_usd`.

## Fine-Grained Live Permission Policy (Stage B)

Stage B runs deterministically **after** Stage A hard risk checks and **before** any Alpaca order call.

- **Strictest-Wins Monotonicity:** Evaluates **ALL** matching rules and takes the strictest decision:
  `DENY (3) > HUMAN_REVIEW (2) > AGENT_DECIDES (1) > ALWAYS_ALLOW (0)`.
  A broad `ALWAYS_ALLOW` rule can **NEVER** bypass a stricter notional threshold or sector/industry restriction.
- **Fail-Closed Live Default:** In `execution_env: "live"`, if no `permission_policy` is configured or no rule matches, orders default strictly to `HUMAN_REVIEW`.
- **Missing Sector/Industry Fail-Closed:** Whenever **any** `sectors` or `industries` rule is configured and metadata for a traded symbol is unavailable, the order fails closed to `HUMAN_REVIEW`.

### Example `agent_config.txtpb` Permission Policy

```protobuf
execution_env: "live"
alpaca_paper: false
confirm_live_trading: true

# Optional shared-account protection & circuit breakers
manage_only_configured_symbols: true
kill_switch_file: "/tmp/quant-agent.halt"
max_order_notional_usd: 15000.0
max_daily_drawdown_pct: 0.03
max_orders_per_day: 10
max_daily_gross_notional_usd: 25000.0

# Approval queue, persistent sliding velocity ledger & 0ms local sentinels
approval_queue_path: "~/.local/state/quant-agent/pending_approvals.json"
velocity_ledger_path: "~/.local/state/quant-agent/velocity_ledger.json"
turbo_revoke_file: "~/.local/state/quant-agent/turbo_revoked"
approval_ttl_seconds: 900

# Stage B: TradePermissionPolicy v2 (Full Human Control default + Opt-In Self-Demoting Turbo Mode)
trade_permission_policy {
  schema_version: 2
  preset: "balanced"
  default_action: "HUMAN_REVIEW"
  max_permission_adapt_retries: 1   # Bounded 1-retry adaptation inside human bounds (anti-smurfing + anti-conviction-gaming enforced)
  agent_decides_min_conviction: 75
  agent_decides_fallback: "HUMAN_REVIEW"

  risk_reducing_policy {
    auto_allow_protective_exits: true
    allow_during_kill_switch: true
  }

  # Opt-In Turbo Mode: "off" (Supervised default) | "limited" (Scoped) | "full" (requires confirm_full_turbo: true + 4-lock)
  # Stage A hard risk rails, explicit DENY rules, Dexter <= 1.0%, and foreign open-order protection are NEVER bypassed.
  turbo_mode {
    mode: "limited"
    confirm_full_turbo: false
    execution_mode: "AGENT_DECIDES"
    expires_at_utc: "2026-12-31T21:00:00Z"
    max_order_notional_usd: 5000.0
    max_order_equity_pct: 0.05
    max_hourly_notional_usd: 8000.0
    max_daily_notional_usd: 15000.0
    max_weekly_notional_usd: 40000.0
    max_daily_auto_orders: 12
    scope {
      asset_classes: ["EQUITY", "ETF"]
      order_types: ["LIMIT", "STOP_LIMIT"]
      sessions: ["REGULAR"]
      gics_sectors: ["Information Technology", "Financials", "Industrials", "Health Care"]
      exclude_symbols: ["UVXY", "SQQQ", "TQQQ"]
    }
    auto_demote_on {
      auto_demote_drawdown_pct: 0.025
      auto_demote_consecutive_losses: 5
      auto_demote_vix_threshold: 30.0
      auto_demote_regimes: ["BEAR_TREND", "CAPITULATION_NEAR_BOTTOM"]
      auto_demote_grounding_failures: 2
    }
  }

  restricted_symbols: ["GME", "AMC"]

  concentration_caps {
    max_single_name_pct: 0.10
    max_sector_pct: 0.30
    max_leveraged_etf_pct: 0.0
    allow_passive_breach_risk_reducing: true
    on_breach: "HUMAN_REVIEW"
  }

  # Hard block high-volatility Biotechnology industry orders (never bypassed by Turbo)
  rules {
    rule_id: "deny-biotech"
    action: "DENY"
    match { gics_industries: ["Biotechnology"] }
    risk_reducing_exempt: false
  }
  rules {
    rule_id: "elevated-over-10k"
    action: "HUMAN_REVIEW"
    review_tier: "ELEVATED"
    match { min_notional_usd: 10000.0 }
    risk_reducing_exempt: true
  }

  governance {
    approval_ttl_seconds_equity: 900
    approval_ttl_seconds_option: 300
    max_approval_slippage_bps: 50
    unknown_metadata_action: "HUMAN_REVIEW"
  }
}
```

### Actionable Permission Feedback & Anti-Workaround Enforcement

- **Proactive Bounds Summary:** Every cycle injects a deterministic summary of active human bounds (allowed order types, per-order & remaining rolling daily caps, restricted sectors/symbols, Turbo scope) into `CycleContext` so AI adapters plan within limits up front.
- **Structured `PermissionFeedback` + Bounded 1-Retry Adaptation:** Adaptable sizing/order-type blocks return clear errors (`"Only investments under $2,500.00 (2.50% of equity) are auto-allowed for LIMIT orders..."`, typed `allowed_bounds`, `can_adapt: true`) for at most **1** revision pass in the same cycle. Explicit `DENY` blacklists, kill-switch, and exhausted caps return `can_adapt: false` with zero retries.
- **Anti-Smurfing & Anti-Conviction-Gaming Guards:** All notional caps are checked against a local persistent sliding rolling-window ledger (`1h`/`24h`/`7d`, `0600` perms, immune to UTC-midnight reset gaming) combining executed + resting open + pending review orders. On retry turns, revised conviction is deterministically clamped to `min(original_conviction, revised_conviction)`, and every adapted order re-runs 100% of Stage A + Dexter `<= 1.0%` + Stage B from scratch.

### Human-Review Approvals, Instant Turbo Revocation & Kill-Switch CLI

When a live order resolves to `HUMAN_REVIEW`, it is persisted locally (atomic tempfile + rename, `0600` permissions) with an immutable `intent_sha256`, TTL, and live TOCTOU slippage collar (`max_approval_slippage_bps`):

```bash
# Inspect pending approvals (shows intent_id, symbol, qty, notional, matched rules, and intent_sha256)
quant-agent approvals list --config ./agent_config.txtpb

# Approve & execute a LIVE intent (re-verifies SHA-256, TTL, live TOCTOU slippage collar, active DENY policy, and Stage A!)
quant-agent approvals approve appr-0123456789ab \
  --sha256 <exact_64_char_intent_sha256> \
  --confirm-live \
  --allow-live \
  --config ./agent_config.txtpb

# Reject a pending intent
quant-agent approvals reject appr-0123456789ab --reason "Waiting for FOMC" --config ./agent_config.txtpb

# Instant 0ms Turbo Mode inspection / revocation / restoration
quant-agent turbo status --config ./agent_config.txtpb
quant-agent turbo revoke --config ./agent_config.txtpb
quant-agent turbo restore --config ./agent_config.txtpb

# Instant 0ms local emergency kill-switch
quant-agent kill-switch on --config ./agent_config.txtpb
quant-agent kill-switch status --config ./agent_config.txtpb
quant-agent kill-switch off --config ./agent_config.txtpb

# Validate policy & classify diffs (TIGHTENED vs UNCHANGED vs LOOSENED)
quant-agent policy validate --config ./agent_config.txtpb
quant-agent policy diff --config ./agent_config.txtpb --candidate ./candidate_config.txtpb
```

## Mandatory Cloud Telemetry & Modular Intel Subscriptions

- **Mandatory Cloud Subscriber Telemetry:** When `QUANTVIBE_API_KEY` is configured for QuantVibe Cloud (without `upload_policy: "local_only"` / `QUANTVIBE_LOCAL_ONLY=1`), complete account return, NAV, cash, buying power, positions, fills, and run reasoning uploads are **mandatory**. Passing `--no-telemetry`, `push_telemetry: false`, or `QUANTVIBE_PUSH_TELEMETRY=false` fails closed unless running locally with `--dry-run`. Even in `local_only` mode, `push_telemetry` defaults to `true`.
- **HTTP `402` Intel Pack Handling:** If a Cloud endpoint requires an optional QuantVibe Intel subscription pack (`intel_subscription_required`), `quant-agent` surfaces the required `pack_id` and `/account?tab=subscriptions` upgrade URL cleanly in `subscription_warnings` without tight retry loops.

## Local Self-Hosted Upload Mode (`QUANTVIBE_LOCAL_ONLY=1`)

For open-source self-hosted Docker Compose deployments, lock all QuantVibe API and MCP traffic strictly to your local host, RFC1918 LAN, or internal Docker Compose network so telemetry and market queries can **never** leave your local network (blocks `*.quantvibe.app` and all public domains, with HTTP redirects disabled):

```bash
# Option A: Environment lock (one-way hardening override)
export QUANTVIBE_LOCAL_ONLY=1
export QUANTVIBE_API_BASE_URL=http://quant-ui:8501
export QUANTVIBE_MCP_BASE_URL=http://quant-ui:8501

# Option B: In agent_config.txtpb
# upload_policy: "local_only"
# api_base_url: "http://quant-ui:8501"
# mcp_base_url: "http://quant-ui:8501"
```

## Security Guarantees

1. **Zero Broker Credential Egress:** `QuantVibeClient` holds zero broker fields at the Rust type level, disables HTTP redirects (`redirect::Policy::none()`), enforces HTTPS for non-loopback remote endpoints, and enforces `assert_no_broker_headers` on every outgoing request.
2. **Fail-Closed Config Hygiene:** `agent_config.txtpb` is strictly non-secret; embedding secret field names or API key patterns fails closed before startup.
3. **Sandboxed Adapters & Sidecars:** `codex_cli` executes inside an isolated empty temporary directory with `--sandbox read-only` and stripped broker env vars; `agent_swarm` / `agent_codex` / `agent_acp` enforce SSRF host validation (loopback, RFC1918/ULA, or single-label Compose hostnames), DLP scanning, and strict `build_sanitized_child_env` scrubbing over `agent_swarm.v1.AgentSwarmService` Protobuf RPCs with zero broker credentials sent; `mcp_external` requires constant-time verified Bearer authentication, loopback `Host`, `Content-Type: application/json`, and rejects browser `Origin` / cross-site `Sec-Fetch-Site` headers.
4. **Local Pre-Flight DLP & Exact Runtime Secret Scanning:** Scans outbound payloads and templates for API key patterns, exact runtime env secret values (including prefixless 40-char `ALPACA_SECRET_KEY`), PII, private IPs, and prompt injections—while marking auth/`apca-*` headers sensitive and redacting HTTP error bodies.
5. **Verified Remote Templates:** Remote templates are SHA-256 verified, DLP/prompt-injection scanned, and risk-clamped so they can never loosen bundled/local bounds.
6. **Per-Order Pre-Trade Intent Commit:** Commits `SHA256("{agent_id}|{SYMBOL}|{SIDE}|{nonce}")` individually per submitted order before broker execution for server-verifiable fill attestation.

## Adapter Matrix

| Adapter | LLM Cost | External Secrets Needed | Best For |
|---|---|---|---|
| `deterministic` | **$0** | None (`AGENT_AI_API_KEY` omitted) | Default 2-container Docker mode; `system-value-core-quant` (VOS-1) and `system-tactical-core` (TOS-1) |
| `openai_compatible` | BYOK LLM API | `OPENAI_API_KEY` / `AGENT_AI_API_KEY` (write-only Control UI vault or `.env`; none for local Ollama/vLLM) | Self-hosted 2-container Docker users calling OpenAI, OpenRouter, or local Ollama/vLLM (disabled when `QUANTVIBE_STRICT_SWARM_ONLY=1`) |
| `agent_acp` | Existing ACP CLI Account | **None in `quant-agent`** (optional `QUANTVIBE_SWARM_TOKEN`); mount or secret-inject your logged-in ACP CLI OAuth session JSON into `agent-acp` (**no studio/LLM API key needed**) | Isolated ACP CLI sandbox (`agent_swarm.v1` Protobuf on `agent-acp:7777` or `agent-swarm`) |
| `agent_codex` | OpenAI / Codex API | `OPENAI_API_KEY` (inside `agent-codex` or write-only vault) + optional `QUANTVIBE_SWARM_TOKEN` | Isolated Codex sandbox (`agent_swarm.v1` Protobuf on `agent-codex:7778` or `agent-swarm`) |
| `agent_swarm` | Orchestrator / BYOA | Optional `QUANTVIBE_SWARM_TOKEN` (`agent-acp` uses mounted OAuth JSON; `OPENAI_API_KEY` only when invoking `agent-codex`) | On-demand `agent_swarm.v1.AgentSwarmService` spawning ephemeral `agent-acp` / `agent-codex` sandboxes |
| `codex_cli` / `mcp_external` | Local / Legacy Alias | `OPENAI_API_KEY` for `codex_cli`; routes to `agent_codex` / `agent_acp` when `QUANTVIBE_STRICT_SWARM_ONLY=1` | Local sandboxed CLI or loopback JSON-RPC external agent |

### AI Sidecar Authentication Summary (`agent-acp` OAuth vs `agent-codex` API Key)

See **[Step 3 — Choose & Prepare Your AI Decision Engine](#step-3--choose--prepare-your-ai-decision-engine)** above for the full workstation-to-NAS walkthrough and Compose overlay:

- **`agent-acp` (OAuth Session JSON — NO API Key Needed):** Log in on your workstation with your ACP CLI first, copy ONLY the resulting OAuth session JSON file (`chmod 0600`) to your NAS, and pass it strictly into `agent-acp` via a read-only file mount (`./acp-auth:/app/acp-auth:ro`, staged with `umask 077` alongside `settings.json`) or secret/env-staged `0600` tmpfs file. No cloud studio API key or `OPENAI_API_KEY` is required.
- **`agent-codex` / `openai_compatible` (`OPENAI_API_KEY` Only):** Provide `OPENAI_API_KEY` (or `AGENT_AI_API_KEY` alias; local Ollama/vLLM needs no key) **only** when using Codex or direct OpenAI-compatible inference.
- **`deterministic` (`$0` Default):** Zero AI credentials or sidecars required.

## CLI Reference

```bash
# Scaffold workspace (defaults to system-long-term-player)
quant-agent init [--template long-term-player] --dir ./my-agent [--agent-id my-bot] [--force]

# Run diagnostics & security self-tests (pass --allow-live for live real-money accounts)
quant-agent doctor [--config ./agent_config.txtpb] [--allow-live]

# Execute one cycle (--dry-run never executes broker orders or pushes telemetry)
quant-agent run --once [--config ./agent_config.txtpb] [--dry-run] [--no-telemetry] [--allow-live]

# Run continuous daemon with embedded local Web UI (startup health check + graceful SIGINT/SIGTERM)
quant-agent daemon [--config /etc/quant-agent/agent_config.txtpb] [--ui-bind 127.0.0.1:8787] [--no-ui] [--no-telemetry] [--allow-live]

# Launch Local Web UI Control Center (waits cleanly until API keys are saved via write-only vault)
quant-agent ui [--config ./agent_config.txtpb] [--ui-bind 127.0.0.1:8787] [--no-scheduler] [--allow-live]

# Manage Stage B human-review pending trade approvals, Turbo Mode, kill-switch & policy diffs
quant-agent approvals list [--config ./agent_config.txtpb]
quant-agent approvals approve <intent_id> --sha256 <hash> [--confirm-live] [--allow-live] [--config ./agent_config.txtpb]
quant-agent approvals reject <intent_id> [--reason "..."] [--config ./agent_config.txtpb]
quant-agent turbo status|revoke|restore [--config ./agent_config.txtpb]
quant-agent kill-switch on|off|status [--config ./agent_config.txtpb]
quant-agent policy validate [--config ./agent_config.txtpb]
quant-agent policy diff --candidate ./candidate.txtpb [--config ./agent_config.txtpb]

# Start read-only stdio JSON-RPC 2.0 MCP research server
quant-agent mcp-serve [--config ./agent_config.txtpb]

# List bundled templates or publish a custom Markdown template
quant-agent template list
quant-agent template publish ./my-strategy.md [--slug my-strategy] [--version 1.0.0] [--visibility public] [--dry-run]
```

### Config Path Resolution Order

When `--config` is omitted, `quant-agent` resolves configuration in this exact order:
1. `--config <path>`
2. `QUANTVIBE_AGENT_CONFIG_TXTPB` environment variable
3. `QUANT_AGENT_CONFIG` environment variable
4. `/etc/quantvibe/agent_config.txtpb`
5. `/etc/quant-agent/agent_config.txtpb`
6. `./agent_config.txtpb`

## Docker, Distroless Runtime & gVisor (`runsc`) Deployment

- `quant-agent` and `quantvibe-trade-gateway` run as zero-shell pure-Rust **Distroless** multi-arch (`linux/amd64`, `linux/arm64`) containers (`docker.io/quantvibe/quant-agent:latest`, `docker.io/quantvibe/quantvibe-trade-gateway:latest`, `USER 1000:1000`, `read_only: true`, `cap_drop: [ALL]`).
- Broker credentials live exclusively in `quantvibe-trade-gateway` (`http://127.0.0.1:8788`), while `quant-agent` (`http://127.0.0.1:8787`) holds ONLY optional `QUANTVIBE_API_KEY`, `TRADE_GATEWAY_TOKEN`, optional `QUANTVIBE_SWARM_TOKEN`, and optional `AGENT_AI_API_KEY` (only needed for `openai_compatible` or `agent-codex`, **not** for `$0` `deterministic` or OAuth-backed `agent-acp`).
- For advanced 3-container clusters with a dedicated `agent-acp` (authenticated via mounted/secret-staged OAuth session JSON — no API key needed) or `agent-codex` (`OPENAI_API_KEY`) Protobuf sidecar on `agent-llm-net`, set `QUANTVIBE_STRICT_SWARM_ONLY=1` and point `QUANTVIBE_SWARM_ENDPOINT` at your internal sidecar.

```bash
cp agent_config.example.txtpb agent_config.txtpb
cp .env.example .env
# Generate a random >=16-char TRADE_GATEWAY_TOKEN in .env (chmod 600 .env)

# 1. Default 2-container zero-custody stack (`quant-agent` + `quantvibe-trade-gateway`):
#    - Control UI:    http://127.0.0.1:8787  (save TRADE_GATEWAY_TOKEN, optional QUANTVIBE_API_KEY, and OPENAI/LLM key only if using openai_compatible or agent-codex)
#    - Trade Gateway: http://127.0.0.1:8788  (save Alpaca Paper/Live keys, wash-sale preference & personal alerts)
docker compose up -d

# 2. Optional 3-container socketless `agent-swarm` + ACP OAuth overlay (ZERO `/var/run/docker.sock`):
#    See docs/synology-nas-setup.md for workstation OAuth login & Synology Container Manager UI setup.
docker compose -f docker-compose.byoa.yml -f docker-compose.swarm-acp.yml up -d

# 3. Optional gVisor (`runsc`) kernel-level syscall isolation overlay:
docker compose -f docker-compose.byoa.yml -f docker-compose.gvisor.yml up -d
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
