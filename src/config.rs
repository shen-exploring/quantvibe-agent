use crate::decimal::FixedDecimal;
use crate::dlp::{mask_secret_tail, redact_url_userinfo, scan_text, DlpScanMode};
use crate::permission::{
    AutoDemoteTriggers, ConcentrationCaps, DrawdownAutonomyTier, MarketCyclePhase, MarketSession,
    PermissionAction, PermissionOrderType, PermissionPolicyConfig, PermissionRiskEffect,
    PermissionRule, PermissionSide, PolicyGovernanceConfig, RegimeAutonomyAdjustment, ReviewTier,
    RiskReducingPolicy, RollingVelocityBudget, ScheduleMode, TurboModeConfig, TurboModeKind,
    TurboScopeMatcher,
};
use crate::quantvibe_client::validate_upload_target;
use crate::risk::AssetType;
use crate::wire::{DlpViolationProto, ExecutionEnvWire};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_TEMPLATE_SLUG: &str = "system-long-term-player";
pub const DEFAULT_INTERVAL_SECONDS: u64 = 900;
pub const DEFAULT_API_BASE_URL: &str = "https://api.quantvibe.app";
pub const DEFAULT_MCP_BASE_URL: &str = "https://mcp.quantvibe.app";
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
pub const DEFAULT_OPENAI_MODEL: &str = "gpt-4.1";
pub const DEFAULT_BENCHMARK_SYMBOL: &str = "SPY";
pub const DEFAULT_STARTING_CASH_USD: f64 = 10_000.0;
pub const DEFAULT_MCP_EXTERNAL_BIND: &str = "127.0.0.1:8787";
pub const DEFAULT_UI_BIND: &str = "127.0.0.1:8787";
pub const DEFAULT_APPROVAL_TTL_SECONDS: u64 = 900;
pub const DEFAULT_SCHEDULE_MODE: &str = "23_5";
pub const DEFAULT_EXIT_MONITOR_INTERVAL_SECS: u64 = 60;

fn default_exit_monitor_interval_secs() -> u64 {
    DEFAULT_EXIT_MONITOR_INTERVAL_SECS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UploadPolicy {
    /// Allows HTTPS endpoints (optionally restricted to `allowed_upload_hosts`) plus loopback.
    #[default]
    Allowlist,
    /// Restricts all QuantVibe API/MCP endpoints strictly to loopback, RFC1918 LAN, or Docker
    /// internal service names; blocks all public domains (including `*.quantvibe.app`).
    LocalOnly,
}

impl UploadPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist",
            Self::LocalOnly => "local_only",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allowlist" | "remote" => Ok(Self::Allowlist),
            "local_only" | "local-only" | "local" => Ok(Self::LocalOnly),
            other => Err(format!(
                "unsupported upload_policy `{other}`; expected local_only or allowlist"
            )),
        }
    }
}

impl fmt::Display for UploadPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const FORBIDDEN_SECRET_FIELDS: &[&str] = &[
    "quantvibe_api_key",
    "alpaca_api_key",
    "alpaca_secret_key",
    "openai_api_key",
    "agent_ai_api_key",
    "agent_ai_key",
    "apca_api_key_id",
    "apca_api_secret_key",
    "broker_api_key",
    "broker_secret_key",
    "swarm_token",
    "agent_swarm_token",
    "quantvibe_swarm_token",
    "trade_gateway_token",
    "quantvibe_trade_gateway_token",
];

const BUNDLED_SHORT_SLUGS: &[&str] = &[
    "long-term-player",
    "short-term-alpha",
    "value-core",
    "value-core-quant",
    "tactical-core",
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("forbidden secret field `{0}` found in agent_config.txtpb; secrets MUST ONLY come from environment variables")]
    ForbiddenSecretField(String),
    #[error("secret pattern detected in agent_config.txtpb ({} violation(s)); remove all credentials from config files", .0.len())]
    DlpBlocked(Vec<DlpViolationProto>),
    #[error("txtpb parse error at byte {offset}: {message}")]
    Parse { offset: usize, message: String },
    #[error("invalid field `{field}` value `{value}`: {reason}")]
    InvalidField {
        field: String,
        value: String,
        reason: String,
    },
    #[error("config validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    #[default]
    OpenAiCompatible,
    Deterministic,
    CodexCli,
    McpExternal,
    AgentSwarm,
    AgentCodex,
    AgentAcp,
}

impl AdapterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiCompatible => "openai_compatible",
            Self::Deterministic => "deterministic",
            Self::CodexCli => "codex_cli",
            Self::McpExternal => "mcp_external",
            Self::AgentSwarm => "agent_swarm",
            Self::AgentCodex => "agent_codex",
            Self::AgentAcp => "agent_acp",
        }
    }

    pub fn is_swarm(self) -> bool {
        matches!(self, Self::AgentSwarm | Self::AgentCodex | Self::AgentAcp)
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai_compatible" | "openai-compatible" | "openai" => Ok(Self::OpenAiCompatible),
            "deterministic" | "quant" => Ok(Self::Deterministic),
            "codex_cli" | "codex-cli" => Ok(Self::CodexCli),
            "mcp_external" | "mcp-external" => Ok(Self::McpExternal),
            "agent_swarm" | "agent-swarm" | "swarm" => Ok(Self::AgentSwarm),
            "agent_codex" | "agent-codex" | "codex" => Ok(Self::AgentCodex),
            "agent_acp" | "agent-acp" | "acp" => Ok(Self::AgentAcp),
            other => Err(format!(
                "unsupported adapter `{other}`; expected one of deterministic, openai_compatible, agent_acp, agent_codex, agent_swarm"
            )),
        }
    }
}

impl fmt::Display for AdapterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEnv {
    #[default]
    Paper,
    Live,
}

impl ExecutionEnv {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paper => "paper",
            Self::Live => "live",
        }
    }

    pub fn to_wire(self) -> ExecutionEnvWire {
        match self {
            Self::Paper => ExecutionEnvWire::Paper,
            Self::Live => ExecutionEnvWire::Live,
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "paper" | "execution_env_paper" => Ok(Self::Paper),
            "live" | "execution_env_live" => Ok(Self::Live),
            other => Err(format!(
                "unsupported execution_env `{other}`; expected paper or live"
            )),
        }
    }
}

impl fmt::Display for ExecutionEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerKind {
    Alpaca,
    TradeGateway,
    PaperSim,
}

impl BrokerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alpaca => "alpaca",
            Self::TradeGateway => "trade_gateway",
            Self::PaperSim => "paper_sim",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "alpaca" => Ok(Self::Alpaca),
            "trade_gateway" | "trade-gateway" | "gateway" => Ok(Self::TradeGateway),
            "paper_sim" | "paper-sim" | "sim" => Ok(Self::PaperSim),
            other => Err(format!(
                "unsupported broker `{other}`; expected alpaca, trade_gateway, or paper_sim"
            )),
        }
    }
}

impl fmt::Display for BrokerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RiskOverrides {
    pub max_single_position_pct: Option<f64>,
    pub max_options_allocation_pct: Option<f64>,
    pub max_orders_per_cycle: Option<usize>,
    pub allow_market_orders: Option<bool>,
    pub allow_stop_market_orders: Option<bool>,
    pub allow_options: Option<bool>,
    pub allow_short: Option<bool>,
    pub allow_short_options: Option<bool>,
    pub allow_margin: Option<bool>,
    pub max_gross_leverage: Option<f64>,
    pub max_limit_collar_pct: Option<f64>,
    pub max_order_notional_usd: Option<f64>,
    pub max_daily_drawdown_pct: Option<f64>,
    pub max_orders_per_day: Option<usize>,
    pub max_daily_gross_notional_usd: Option<f64>,
    pub allow_extended_hours: Option<bool>,
    pub allow_off_hours_paper_orders: Option<bool>,
    pub enforce_pdt_guard: Option<bool>,
    pub max_quote_age_seconds: Option<u64>,
    pub max_quote_spread_pct: Option<f64>,
    /// Mandatory broker-native GTC bracket protection (TP + SL) on opening equity entries (defaults `true`).
    #[serde(default)]
    pub require_bracket_on_entry: Option<bool>,
    /// Automatically place resting exit orders immediately when opening equity/option orders fill (defaults `true`).
    #[serde(default)]
    pub auto_place_exit_orders: Option<bool>,
    /// IRS 30-day wash-sale guard policy (`block` default | `warn` | `off`).
    #[serde(default)]
    pub wash_sale_policy: Option<crate::wash_sale::WashSalePolicy>,
}

/// Non-secret BYOA agent configuration aligned with `ByoaAgentConfigProto`.
/// Secrets (`QUANTVIBE_API_KEY`, `ALPACA_API_KEY`, `ALPACA_SECRET_KEY`, `OPENAI_API_KEY`)
/// are NEVER stored in this struct or loaded from `agent_config.txtpb`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentConfig {
    // --- Core 10 ByoaAgentConfigProto fields ---
    pub agent_id: String,
    pub template_slug: String,
    pub adapter: AdapterKind,
    pub interval_seconds: u64,
    pub execution_env: ExecutionEnv,
    pub api_base_url: String,
    pub mcp_base_url: String,
    pub alpaca_paper: bool,
    pub openai_base_url: String,
    pub openai_model: String,

    // --- Optional non-secret fields ---
    pub symbols: Vec<String>,
    pub benchmark_symbol: String,
    pub strategy_file: Option<String>,
    pub push_telemetry: bool,
    pub commit_intents: bool,
    /// Explicit broker backend (`"alpaca"` default; `"trade_gateway"` for external Trade API Gateway; `"paper_sim"` allowed strictly for `--dry-run` / tests).
    pub broker: Option<BrokerKind>,
    /// External Trade API Gateway base URL (used when `broker == Some(BrokerKind::TradeGateway)`).
    pub trade_gateway_url: Option<String>,
    /// Local Web UI bind address (default `127.0.0.1:8787`).
    pub ui_bind: String,
    /// Optional dedicated internal bind address for `POST /v1/callbacks/order-filled` (enables
    /// immediate signed fill callbacks even when running headless with `--no-ui`).
    #[serde(default)]
    pub callback_bind: Option<String>,
    /// Public/internal URL advertised to `trade-gateway` (`POST /v1/callbacks/register`) for
    /// immediate programmatic fill callbacks (e.g. `http://quant-agent:8787/v1/callbacks/order-filled`).
    #[serde(default)]
    pub fill_callback_url: Option<String>,
    /// Independent high-frequency background fill monitor polling cadence in seconds (default `60`s,
    /// active whenever unfilled `PendingExitPlan` entries exist; decoupled from AI `interval_seconds`).
    #[serde(default = "default_exit_monitor_interval_secs")]
    pub exit_monitor_interval_secs: u64,
    /// When `true`, syncs all closed fills on a dedicated single-agent broker account regardless of `client_order_id` prefix.
    pub sync_all_account_fills: bool,
    /// Prompt composition mode (`bundled_plus_modules` default vs `custom_override`).
    pub prompt_mode: crate::ui_config::PromptMode,
    /// Enabled composable local prompt module IDs (user-controlled).
    pub enabled_prompt_modules: Vec<String>,
    /// Optional user-defined custom system prompt override or addendum (zero secrets).
    pub custom_system_prompt: Option<String>,
    pub starting_cash_usd: f64,
    pub paper_sim_state_path: Option<String>,
    pub mcp_external_bind: String,
    pub swarm_endpoint: Option<String>,
    pub swarm_harness: Option<String>,
    pub swarm_model: Option<String>,
    /// Optional isolation policy for `agent-swarm` (`shared_sandbox` default | `per_session_microvm`).
    pub swarm_isolation_policy: Option<String>,
    /// US equity/options schedule mode (`23_5` default | `24_5_ats` | `legacy_16h`).
    pub schedule_mode: String,
    pub risk_overrides: RiskOverrides,

    // --- Live-Market Real-Money Safety, Upload Isolation & Stage B Permission Policy ---
    /// Lock 4 for live real-money trading (can also be satisfied via `QUANTVIBE_CONFIRM_LIVE_TRADING=true`).
    pub confirm_live_trading: bool,
    /// Restricts outbound QuantVibe API/MCP upload targets (`local_only` vs `allowlist`).
    pub upload_policy: UploadPolicy,
    /// Permits anonymous read-only QuantVibe Platform requests (`quotes`, `discover`,
    /// `ground-truth`, `templates`, `mcp`) when `upload_policy == LocalOnly` against a validated
    /// local QuantVibe Platform (e.g. Public Edition on `http://127.0.0.1:8501`).
    /// Enabled automatically by `QUANTVIBE_LOCAL_ONLY=1`; strictly ignored for any non-local host.
    pub allow_local_anonymous_reads: bool,
    /// Optional explicit host allowlist when `upload_policy == Allowlist`.
    pub allowed_upload_hosts: Vec<String>,
    /// Optional local file whose mere presence engages the dynamic kill-switch.
    pub kill_switch_file: Option<String>,
    /// Whether strictly risk-reducing closing exits remain allowed when kill-switch is engaged.
    pub kill_switch_allow_risk_reducing: bool,
    /// When `true`, do NOT auto-import foreign/manual holdings into the agent's tradable universe.
    pub manage_only_configured_symbols: bool,
    /// Local path for Stage B pending human-review approval queue JSON file.
    pub approval_queue_path: Option<String>,
    /// Default TTL in seconds for Stage B `HUMAN_REVIEW` pending intents (default: 900s = 15m).
    pub approval_ttl_seconds: u64,
    /// Optional local/HTTPS webhook URL to notify on pending human-review approvals (redacted, zero secrets).
    pub approval_webhook_url: Option<String>,
    /// Optional local path for the persistent sliding rolling-window velocity ledger (`1h`/`24h`/`7d`).
    pub velocity_ledger_path: Option<String>,
    /// Optional local sentinel file whose presence immediately revokes Turbo Mode (0ms).
    pub turbo_revoke_file: Option<String>,
    /// Stage B declarative fine-grained permission policy (`permission_policy` / `trade_permission_policy`).
    pub permission_policy: Option<PermissionPolicyConfig>,
}

fn mask_webhook_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let cleaned = redact_url_userinfo(trimmed);
    if let Ok(parsed) = url::Url::parse(&cleaned) {
        let host = parsed.host_str().unwrap_or("");
        let tail = mask_secret_tail(parsed.path().trim_end_matches('/'));
        return format!("{}://{host}/{tail}", parsed.scheme());
    }
    mask_secret_tail(&cleaned)
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_webhook = self.approval_webhook_url.as_deref().map(mask_webhook_for_debug);
        f.debug_struct("AgentConfig")
            .field("agent_id", &self.agent_id)
            .field("template_slug", &self.template_slug)
            .field("adapter", &self.adapter)
            .field("interval_seconds", &self.interval_seconds)
            .field("execution_env", &self.execution_env)
            .field("api_base_url", &self.api_base_url)
            .field("mcp_base_url", &self.mcp_base_url)
            .field("alpaca_paper", &self.alpaca_paper)
            .field("openai_base_url", &self.openai_base_url)
            .field("openai_model", &self.openai_model)
            .field("symbols", &self.symbols)
            .field("benchmark_symbol", &self.benchmark_symbol)
            .field("strategy_file", &self.strategy_file)
            .field("push_telemetry", &self.push_telemetry)
            .field("commit_intents", &self.commit_intents)
            .field("broker", &self.broker)
            .field("trade_gateway_url", &self.trade_gateway_url)
            .field("ui_bind", &self.ui_bind)
            .field("callback_bind", &self.callback_bind)
            .field("fill_callback_url", &self.fill_callback_url)
            .field("exit_monitor_interval_secs", &self.exit_monitor_interval_secs)
            .field("sync_all_account_fills", &self.sync_all_account_fills)
            .field("prompt_mode", &self.prompt_mode)
            .field("enabled_prompt_modules", &self.enabled_prompt_modules)
            .field(
                "custom_system_prompt_len",
                &self.custom_system_prompt.as_ref().map(String::len),
            )
            .field("starting_cash_usd", &self.starting_cash_usd)
            .field("paper_sim_state_path", &self.paper_sim_state_path)
            .field("mcp_external_bind", &self.mcp_external_bind)
            .field("swarm_endpoint", &self.swarm_endpoint)
            .field("swarm_harness", &self.swarm_harness)
            .field("swarm_model", &self.swarm_model)
            .field("swarm_isolation_policy", &self.swarm_isolation_policy)
            .field("schedule_mode", &self.schedule_mode)
            .field("risk_overrides", &self.risk_overrides)
            .field("confirm_live_trading", &self.confirm_live_trading)
            .field("upload_policy", &self.upload_policy)
            .field("allow_local_anonymous_reads", &self.allow_local_anonymous_reads)
            .field("allowed_upload_hosts", &self.allowed_upload_hosts)
            .field("kill_switch_file", &self.kill_switch_file)
            .field("kill_switch_allow_risk_reducing", &self.kill_switch_allow_risk_reducing)
            .field("manage_only_configured_symbols", &self.manage_only_configured_symbols)
            .field("approval_queue_path", &self.approval_queue_path)
            .field("approval_ttl_seconds", &self.approval_ttl_seconds)
            .field("approval_webhook_url", &redacted_webhook)
            .field("velocity_ledger_path", &self.velocity_ledger_path)
            .field("turbo_revoke_file", &self.turbo_revoke_file)
            .field("permission_policy", &self.permission_policy)
            .finish()
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            agent_id: "local-agent".to_string(),
            template_slug: DEFAULT_TEMPLATE_SLUG.to_string(),
            adapter: AdapterKind::OpenAiCompatible,
            interval_seconds: DEFAULT_INTERVAL_SECONDS,
            execution_env: ExecutionEnv::Paper,
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            mcp_base_url: DEFAULT_MCP_BASE_URL.to_string(),
            alpaca_paper: true,
            openai_base_url: DEFAULT_OPENAI_BASE_URL.to_string(),
            openai_model: DEFAULT_OPENAI_MODEL.to_string(),
            symbols: Vec::new(),
            benchmark_symbol: DEFAULT_BENCHMARK_SYMBOL.to_string(),
            strategy_file: None,
            push_telemetry: true,
            commit_intents: true,
            broker: Some(BrokerKind::Alpaca),
            trade_gateway_url: None,
            ui_bind: DEFAULT_UI_BIND.to_string(),
            callback_bind: None,
            fill_callback_url: None,
            exit_monitor_interval_secs: DEFAULT_EXIT_MONITOR_INTERVAL_SECS,
            sync_all_account_fills: false,
            prompt_mode: crate::ui_config::PromptMode::BundledPlusModules,
            enabled_prompt_modules: Vec::new(),
            custom_system_prompt: None,
            starting_cash_usd: DEFAULT_STARTING_CASH_USD,
            paper_sim_state_path: None,
            mcp_external_bind: DEFAULT_MCP_EXTERNAL_BIND.to_string(),
            swarm_endpoint: None,
            swarm_harness: None,
            swarm_model: None,
            swarm_isolation_policy: None,
            schedule_mode: DEFAULT_SCHEDULE_MODE.to_string(),
            risk_overrides: RiskOverrides::default(),
            confirm_live_trading: false,
            upload_policy: UploadPolicy::Allowlist,
            allow_local_anonymous_reads: false,
            allowed_upload_hosts: Vec::new(),
            kill_switch_file: None,
            kill_switch_allow_risk_reducing: true,
            manage_only_configured_symbols: false,
            approval_queue_path: None,
            approval_ttl_seconds: DEFAULT_APPROVAL_TTL_SECONDS,
            approval_webhook_url: None,
            velocity_ledger_path: None,
            turbo_revoke_file: None,
            permission_policy: None,
        }
    }
}

impl AgentConfig {
    /// Normalizes a template slug: maps bundled short aliases (e.g. `value-core-quant`)
    /// to canonical `system-<slug>` while preserving custom slugs verbatim.
    pub fn normalize_template_slug(slug: &str) -> String {
        let trimmed = slug.trim().to_ascii_lowercase();
        if let Some(short) = trimmed.strip_prefix("system-") {
            if BUNDLED_SHORT_SLUGS.contains(&short) {
                return format!("system-{short}");
            }
            return trimmed;
        }
        if BUNDLED_SHORT_SLUGS.contains(&trimmed.as_str()) {
            return format!("system-{trimmed}");
        }
        trimmed
    }

    pub fn normalized_template_slug(&self) -> String {
        Self::normalize_template_slug(&self.template_slug)
    }

    /// Resolves effective broker selection:
    /// - When `dry_run == false`: NEVER silently falls back to `PaperSim`. Defaults to `Alpaca`,
    ///   and preserves explicit `PaperSim` so runtime callers fail closed explicitly.
    /// - When `dry_run == true`: uses `PaperSim` if explicitly configured or when Alpaca
    ///   credentials are absent; uses `Alpaca` (read-only preview) when credentials are present.
    pub fn effective_broker(&self, dry_run: bool, has_alpaca_creds: bool) -> BrokerKind {
        if dry_run {
            return match self.broker {
                Some(BrokerKind::PaperSim) => BrokerKind::PaperSim,
                Some(BrokerKind::TradeGateway) => BrokerKind::TradeGateway,
                None | Some(BrokerKind::Alpaca) => {
                    if has_alpaca_creds {
                        BrokerKind::Alpaca
                    } else {
                        BrokerKind::PaperSim
                    }
                }
            };
        }
        self.broker.unwrap_or(BrokerKind::Alpaca)
    }

    /// Parses `agent_config.txtpb` text with strict fail-closed secret hygiene checks.
    pub fn parse_txtpb(raw: &str) -> Result<Self, ConfigError> {
        let parsed_res = parse_txtpb_entries(raw);
        match &parsed_res {
            Err(ConfigError::ForbiddenSecretField(f)) => {
                return Err(ConfigError::ForbiddenSecretField(f.clone()));
            }
            Ok(entries) => {
                for (key, _) in entries {
                    if FORBIDDEN_SECRET_FIELDS.contains(&key.to_ascii_lowercase().as_str()) {
                        return Err(ConfigError::ForbiddenSecretField(key.clone()));
                    }
                }
            }
            _ => {}
        }

        let dlp_report = scan_text(raw, DlpScanMode::ConfigFile);
        if !dlp_report.passed {
            return Err(ConfigError::DlpBlocked(dlp_report.violations));
        }

        let entries = parsed_res?;
        let mut cfg = Self::default();
        let mut saw_openai_base = false;
        let mut saw_openai_model = false;

        for (key, value) in entries {
            let key_lower = key.to_ascii_lowercase();
            if FORBIDDEN_SECRET_FIELDS.contains(&key_lower.as_str()) {
                return Err(ConfigError::ForbiddenSecretField(key));
            }
            match key_lower.as_str() {
                "agent_id" => cfg.agent_id = value.expect_string(&key)?,
                "template_slug" => cfg.template_slug = value.expect_string(&key)?,
                "adapter" => {
                    let raw_val = value.expect_scalar_string(&key)?;
                    cfg.adapter = AdapterKind::parse(&raw_val).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key,
                            value: raw_val,
                            reason,
                        }
                    })?;
                }
                "interval_seconds" => cfg.interval_seconds = value.expect_u64(&key)?,
                "execution_env" => {
                    let raw_val = value.expect_scalar_string(&key)?;
                    cfg.execution_env = ExecutionEnv::parse(&raw_val).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key,
                            value: raw_val,
                            reason,
                        }
                    })?;
                }
                "api_base_url" => cfg.api_base_url = value.expect_string(&key)?,
                "mcp_base_url" => cfg.mcp_base_url = value.expect_string(&key)?,
                "alpaca_paper" => cfg.alpaca_paper = value.expect_bool(&key)?,
                "openai_base_url" => {
                    saw_openai_base = true;
                    cfg.openai_base_url = value.expect_string(&key)?;
                }
                "openai_model" => {
                    saw_openai_model = true;
                    cfg.openai_model = value.expect_string(&key)?;
                }
                "symbols" => {
                    for s in value.expect_string_or_list(&key)? {
                        let sym = crate::symbols::canonicalize_symbol(&s);
                        if !sym.is_empty() && !cfg.symbols.contains(&sym) {
                            cfg.symbols.push(sym);
                        }
                    }
                }
                "benchmark_symbol" => {
                    let b = crate::symbols::canonicalize_symbol(&value.expect_string(&key)?);
                    if !b.is_empty() {
                        cfg.benchmark_symbol = b;
                    }
                }
                "strategy_file" => {
                    let s = value.expect_string(&key)?;
                    cfg.strategy_file = if s.trim().is_empty() { None } else { Some(s) };
                }
                "push_telemetry" => cfg.push_telemetry = value.expect_bool(&key)?,
                "commit_intents" => cfg.commit_intents = value.expect_bool(&key)?,
                "broker" => {
                    let raw_val = value.expect_scalar_string(&key)?;
                    if !raw_val.trim().is_empty() {
                        cfg.broker = Some(BrokerKind::parse(&raw_val).map_err(|reason| {
                            ConfigError::InvalidField {
                                field: key,
                                value: raw_val,
                                reason,
                            }
                        })?);
                    }
                }
                "trade_gateway_url" => {
                    let s = value.expect_string(&key)?;
                    cfg.trade_gateway_url = if s.trim().is_empty() { None } else { Some(s) };
                }
                "ui_bind" => {
                    let s = value.expect_string(&key)?;
                    if !s.trim().is_empty() {
                        cfg.ui_bind = s;
                    }
                }
                "sync_all_account_fills" => {
                    cfg.sync_all_account_fills = value.expect_bool(&key)?;
                }
                "prompt_mode" => {
                    let raw_val = value.expect_scalar_string(&key)?;
                    cfg.prompt_mode =
                        crate::ui_config::PromptMode::parse(&raw_val).map_err(|reason| {
                            ConfigError::InvalidField {
                                field: key,
                                value: raw_val,
                                reason,
                            }
                        })?;
                }
                "enabled_prompt_modules" => {
                    for m in value.expect_string_or_list(&key)? {
                        let clean = m.trim().to_ascii_lowercase();
                        if !clean.is_empty() && !cfg.enabled_prompt_modules.contains(&clean) {
                            cfg.enabled_prompt_modules.push(clean);
                        }
                    }
                }
                "custom_system_prompt" => {
                    let s = value.expect_string(&key)?;
                    cfg.custom_system_prompt = if s.trim().is_empty() { None } else { Some(s) };
                }
                "starting_cash_usd" => cfg.starting_cash_usd = value.expect_f64(&key)?,
                "paper_sim_state_path" => {
                    let s = value.expect_string(&key)?;
                    cfg.paper_sim_state_path = if s.trim().is_empty() { None } else { Some(s) };
                }
                "mcp_external_bind" => {
                    let s = value.expect_string(&key)?;
                    if !s.trim().is_empty() {
                        cfg.mcp_external_bind = s;
                    }
                }
                "swarm_endpoint" => {
                    let s = value.expect_string(&key)?;
                    cfg.swarm_endpoint = if s.trim().is_empty() { None } else { Some(s) };
                }
                "swarm_harness" => {
                    let s = value.expect_string(&key)?;
                    cfg.swarm_harness = if s.trim().is_empty() { None } else { Some(s) };
                }
                "swarm_model" => {
                    let s = value.expect_string(&key)?;
                    cfg.swarm_model = if s.trim().is_empty() { None } else { Some(s) };
                }
                "swarm_isolation_policy" => {
                    let s = value.expect_scalar_string(&key)?;
                    cfg.swarm_isolation_policy = if s.trim().is_empty() { None } else { Some(s) };
                }
                "schedule_mode" => {
                    let raw_val = value.expect_scalar_string(&key)?;
                    let parsed = ScheduleMode::parse(&raw_val).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key,
                            value: raw_val,
                            reason,
                        }
                    })?;
                    cfg.schedule_mode = parsed.as_str().to_string();
                }
                "max_single_position_pct" => {
                    cfg.risk_overrides.max_single_position_pct = Some(value.expect_f64(&key)?);
                }
                "max_options_allocation_pct" => {
                    cfg.risk_overrides.max_options_allocation_pct = Some(value.expect_f64(&key)?);
                }
                "max_orders_per_cycle" => {
                    cfg.risk_overrides.max_orders_per_cycle = Some(value.expect_u64(&key)? as usize);
                }
                "allow_market_orders" => {
                    cfg.risk_overrides.allow_market_orders = Some(value.expect_bool(&key)?);
                }
                "allow_stop_market_orders" => {
                    cfg.risk_overrides.allow_stop_market_orders = Some(value.expect_bool(&key)?);
                }
                "allow_options" => {
                    cfg.risk_overrides.allow_options = Some(value.expect_bool(&key)?);
                }
                "allow_short" => {
                    cfg.risk_overrides.allow_short = Some(value.expect_bool(&key)?);
                }
                "allow_short_options" => {
                    cfg.risk_overrides.allow_short_options = Some(value.expect_bool(&key)?);
                }
                "allow_margin" => {
                    cfg.risk_overrides.allow_margin = Some(value.expect_bool(&key)?);
                }
                "max_gross_leverage" => {
                    cfg.risk_overrides.max_gross_leverage = Some(value.expect_f64(&key)?);
                }
                "max_limit_collar_pct" => {
                    cfg.risk_overrides.max_limit_collar_pct = Some(value.expect_f64(&key)?);
                }
                "max_order_notional_usd" => {
                    cfg.risk_overrides.max_order_notional_usd = Some(value.expect_f64(&key)?);
                }
                "max_daily_drawdown_pct" => {
                    cfg.risk_overrides.max_daily_drawdown_pct = Some(value.expect_f64(&key)?);
                }
                "max_orders_per_day" => {
                    cfg.risk_overrides.max_orders_per_day = Some(value.expect_u64(&key)? as usize);
                }
                "max_daily_gross_notional_usd" => {
                    cfg.risk_overrides.max_daily_gross_notional_usd = Some(value.expect_f64(&key)?);
                }
                "allow_extended_hours" => {
                    cfg.risk_overrides.allow_extended_hours = Some(value.expect_bool(&key)?);
                }
                "require_bracket_on_entry" | "require_protective_exit_on_entry" => {
                    cfg.risk_overrides.require_bracket_on_entry = Some(value.expect_bool(&key)?);
                }
                "auto_place_exit_orders" => {
                    cfg.risk_overrides.auto_place_exit_orders = Some(value.expect_bool(&key)?);
                }
                "wash_sale_policy" => {
                    let s = value.expect_string(&key)?;
                    let parsed = crate::wash_sale::WashSalePolicy::parse_str(&s).map_err(
                        |reason| ConfigError::InvalidField {
                            field: key.clone(),
                            value: s,
                            reason,
                        },
                    )?;
                    cfg.risk_overrides.wash_sale_policy = Some(parsed);
                }
                "callback_bind" => {
                    let s = value.expect_string(&key)?;
                    cfg.callback_bind = (!s.trim().is_empty()).then_some(s);
                }
                "fill_callback_url" => {
                    let s = value.expect_string(&key)?;
                    cfg.fill_callback_url = (!s.trim().is_empty()).then_some(s);
                }
                "exit_monitor_interval_secs" => {
                    cfg.exit_monitor_interval_secs = value.expect_u64(&key)?;
                }
                "allow_off_hours_paper_orders" => {
                    cfg.risk_overrides.allow_off_hours_paper_orders =
                        Some(value.expect_bool(&key)?);
                }
                "enforce_pdt_guard" => {
                    cfg.risk_overrides.enforce_pdt_guard = Some(value.expect_bool(&key)?);
                }
                "max_quote_age_seconds" => {
                    cfg.risk_overrides.max_quote_age_seconds = Some(value.expect_u64(&key)?);
                }
                "max_quote_spread_pct" => {
                    cfg.risk_overrides.max_quote_spread_pct = Some(value.expect_f64(&key)?);
                }
                "confirm_live_trading" => {
                    cfg.confirm_live_trading = value.expect_bool(&key)?;
                }
                "upload_policy" => {
                    let raw_val = value.expect_scalar_string(&key)?;
                    cfg.upload_policy = UploadPolicy::parse(&raw_val).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key,
                            value: raw_val,
                            reason,
                        }
                    })?;
                }
                "allowed_upload_hosts" => {
                    for h in value.expect_string_or_list(&key)? {
                        let clean = h.trim().to_ascii_lowercase();
                        if !clean.is_empty() && !cfg.allowed_upload_hosts.contains(&clean) {
                            cfg.allowed_upload_hosts.push(clean);
                        }
                    }
                }
                "kill_switch_file" => {
                    let s = value.expect_string(&key)?;
                    cfg.kill_switch_file = if s.trim().is_empty() { None } else { Some(s) };
                }
                "kill_switch_allow_risk_reducing" => {
                    cfg.kill_switch_allow_risk_reducing = value.expect_bool(&key)?;
                }
                "manage_only_configured_symbols" => {
                    cfg.manage_only_configured_symbols = value.expect_bool(&key)?;
                }
                "approval_queue_path" => {
                    let s = value.expect_string(&key)?;
                    cfg.approval_queue_path = if s.trim().is_empty() { None } else { Some(s) };
                }
                "approval_ttl_seconds" => {
                    cfg.approval_ttl_seconds = value.expect_u64(&key)?;
                }
                "approval_webhook_url" => {
                    let s = value.expect_string(&key)?;
                    cfg.approval_webhook_url = if s.trim().is_empty() { None } else { Some(s) };
                }
                "velocity_ledger_path" => {
                    let s = value.expect_string(&key)?;
                    cfg.velocity_ledger_path = if s.trim().is_empty() { None } else { Some(s) };
                }
                "turbo_revoke_file" => {
                    let s = value.expect_string(&key)?;
                    cfg.turbo_revoke_file = if s.trim().is_empty() { None } else { Some(s) };
                }
                "permission_policy" | "trade_permission_policy" => {
                    let block = value.expect_block(&key)?;
                    cfg.permission_policy = Some(parse_permission_policy_block(block)?);
                }
                _ => {
                    // Safely ignore unknown non-secret fields for forward compatibility.
                }
            }
        }

        // In deterministic or agent-swarm modes, allow omitted OpenAI fields to stay empty cleanly.
        if cfg.adapter == AdapterKind::Deterministic || cfg.adapter.is_swarm() {
            if !saw_openai_base {
                cfg.openai_base_url.clear();
            }
            if !saw_openai_model {
                cfg.openai_model.clear();
            }
        }

        Ok(cfg)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_txtpb(&raw)
    }

    /// Applies supported non-secret environment variable overrides.
    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        let env_map: BTreeMap<String, String> = std::env::vars().collect();
        self.apply_env_map(&env_map)
    }

    pub fn apply_env_map(&mut self, env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
        if let Some(v) = non_empty_env(env, "QUANTVIBE_API_BASE_URL") {
            self.api_base_url = v;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_MCP_BASE_URL") {
            self.mcp_base_url = v;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_AGENT_ID") {
            self.agent_id = v;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_TEMPLATE_SLUG") {
            self.template_slug = v;
        }
        let prev_adapter = self.adapter;
        let adapter_env = non_empty_env(env, "QUANTVIBE_ADAPTER")
            .map(|v| ("QUANTVIBE_ADAPTER", v))
            .or_else(|| non_empty_env(env, "QUANT_AGENT_ADAPTER").map(|v| ("QUANT_AGENT_ADAPTER", v)));
        if let Some((field, v)) = adapter_env {
            self.adapter = AdapterKind::parse(&v).map_err(|reason| ConfigError::InvalidField {
                field: field.to_string(),
                value: v,
                reason,
            })?;
            if prev_adapter == AdapterKind::Deterministic
                && self.adapter == AdapterKind::OpenAiCompatible
            {
                if self.openai_base_url.trim().is_empty() {
                    self.openai_base_url = DEFAULT_OPENAI_BASE_URL.to_string();
                }
                if self.openai_model.trim().is_empty() {
                    self.openai_model = DEFAULT_OPENAI_MODEL.to_string();
                }
            }
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_INTERVAL_SECONDS") {
            self.interval_seconds = v.parse::<u64>().map_err(|e| ConfigError::InvalidField {
                field: "QUANTVIBE_INTERVAL_SECONDS".to_string(),
                value: v,
                reason: e.to_string(),
            })?;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_EXECUTION_ENV") {
            self.execution_env =
                ExecutionEnv::parse(&v).map_err(|reason| ConfigError::InvalidField {
                    field: "QUANTVIBE_EXECUTION_ENV".to_string(),
                    value: v,
                    reason,
                })?;
        }
        if let Some(v) = non_empty_env(env, "ALPACA_PAPER") {
            self.alpaca_paper = parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                field: "ALPACA_PAPER".to_string(),
                value: v,
                reason,
            })?;
        }
        if let Some(v) = env.get("OPENAI_BASE_URL") {
            if !v.trim().is_empty() || self.adapter == AdapterKind::Deterministic {
                self.openai_base_url = v.trim().to_string();
            }
        }
        if let Some(v) = env.get("OPENAI_MODEL") {
            if !v.trim().is_empty() || self.adapter == AdapterKind::Deterministic {
                self.openai_model = v.trim().to_string();
            }
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_PUSH_TELEMETRY") {
            self.push_telemetry =
                parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                    field: "QUANTVIBE_PUSH_TELEMETRY".to_string(),
                    value: v,
                    reason,
                })?;
        }
        if let Some(v) = non_empty_env(env, "QUANT_AGENT_BROKER")
            .or_else(|| non_empty_env(env, "QUANTVIBE_BROKER"))
        {
            self.broker = Some(BrokerKind::parse(&v).map_err(|reason| {
                ConfigError::InvalidField {
                    field: "QUANT_AGENT_BROKER".to_string(),
                    value: v,
                    reason,
                }
            })?);
        }
        if let Some(v) = non_empty_env(env, "TRADE_GATEWAY_URL")
            .or_else(|| non_empty_env(env, "QUANTVIBE_TRADE_GATEWAY_URL"))
        {
            self.trade_gateway_url = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_UI_BIND") {
            self.ui_bind = v;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_SYNC_ALL_ACCOUNT_FILLS") {
            self.sync_all_account_fills =
                parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                    field: "QUANTVIBE_SYNC_ALL_ACCOUNT_FILLS".to_string(),
                    value: v,
                    reason,
                })?;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_CONFIRM_LIVE_TRADING") {
            let confirmed = parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                field: "QUANTVIBE_CONFIRM_LIVE_TRADING".to_string(),
                value: v,
                reason,
            })?;
            if confirmed {
                self.confirm_live_trading = true;
            }
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_UPLOAD_POLICY") {
            self.upload_policy = UploadPolicy::parse(&v).map_err(|reason| {
                ConfigError::InvalidField {
                    field: "QUANTVIBE_UPLOAD_POLICY".to_string(),
                    value: v,
                    reason,
                }
            })?;
        }
        // QUANTVIBE_LOCAL_ONLY=1|true is a one-way hardening lock that forces local_only mode
        // and enables anonymous read-only calls to a validated local QuantVibe Platform (Public Edition).
        if let Some(v) = non_empty_env(env, "QUANTVIBE_LOCAL_ONLY") {
            let lock_local = parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                field: "QUANTVIBE_LOCAL_ONLY".to_string(),
                value: v,
                reason,
            })?;
            if lock_local {
                self.upload_policy = UploadPolicy::LocalOnly;
                self.allow_local_anonymous_reads = true;
            }
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_ALLOW_LOCAL_ANONYMOUS_READS") {
            self.allow_local_anonymous_reads =
                parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                    field: "QUANTVIBE_ALLOW_LOCAL_ANONYMOUS_READS".to_string(),
                    value: v,
                    reason,
                })?;
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_KILL_SWITCH_FILE") {
            self.kill_switch_file = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANT_AGENT_APPROVALS_PATH") {
            self.approval_queue_path = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANT_AGENT_VELOCITY_LEDGER_PATH") {
            self.velocity_ledger_path = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_TURBO_REVOKE_FILE") {
            self.turbo_revoke_file = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_SWARM_ENDPOINT") {
            self.swarm_endpoint = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_SWARM_HARNESS") {
            self.swarm_harness = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_SWARM_MODEL") {
            self.swarm_model = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_SWARM_ISOLATION_POLICY") {
            self.swarm_isolation_policy = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_SCHEDULE_MODE") {
            let parsed = ScheduleMode::parse(&v).map_err(|reason| ConfigError::InvalidField {
                field: "QUANTVIBE_SCHEDULE_MODE".to_string(),
                value: v,
                reason,
            })?;
            self.schedule_mode = parsed.as_str().to_string();
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_ALLOW_EXTENDED_HOURS") {
            let allow_ext = parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                field: "QUANTVIBE_ALLOW_EXTENDED_HOURS".to_string(),
                value: v,
                reason,
            })?;
            self.risk_overrides.allow_extended_hours = Some(allow_ext);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_REQUIRE_BRACKET_ON_ENTRY") {
            let req_bracket = parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                field: "QUANTVIBE_REQUIRE_BRACKET_ON_ENTRY".to_string(),
                value: v,
                reason,
            })?;
            self.risk_overrides.require_bracket_on_entry = Some(req_bracket);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_AUTO_PLACE_EXIT_ORDERS") {
            let auto_exit = parse_bool_str(&v).map_err(|reason| ConfigError::InvalidField {
                field: "QUANTVIBE_AUTO_PLACE_EXIT_ORDERS".to_string(),
                value: v,
                reason,
            })?;
            self.risk_overrides.auto_place_exit_orders = Some(auto_exit);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_WASH_SALE_POLICY") {
            let parsed = crate::wash_sale::WashSalePolicy::parse_str(&v).map_err(|reason| {
                ConfigError::InvalidField {
                    field: "QUANTVIBE_WASH_SALE_POLICY".to_string(),
                    value: v,
                    reason,
                }
            })?;
            self.risk_overrides.wash_sale_policy = Some(parsed);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_CALLBACK_BIND") {
            self.callback_bind = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_FILL_CALLBACK_URL") {
            self.fill_callback_url = Some(v);
        }
        if let Some(v) = non_empty_env(env, "QUANTVIBE_EXIT_MONITOR_INTERVAL_SECS") {
            self.exit_monitor_interval_secs =
                v.parse::<u64>().map_err(|e| ConfigError::InvalidField {
                    field: "QUANTVIBE_EXIT_MONITOR_INTERVAL_SECS".to_string(),
                    value: v,
                    reason: e.to_string(),
                })?;
        }
        Ok(())
    }

    /// Resolves the active US market schedule mode (`23_5` default | `24_5_ats` | `legacy_16h`).
    pub fn effective_schedule_mode(&self) -> ScheduleMode {
        ScheduleMode::parse(&self.schedule_mode).unwrap_or(ScheduleMode::Hours23_5)
    }

    /// Resolves the effective `agent-swarm` endpoint for `agent_swarm`, `agent_codex`, and `agent_acp`.
    pub fn effective_swarm_endpoint(&self) -> Option<String> {
        if let Some(ref ep) = self.swarm_endpoint {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        match self.adapter {
            AdapterKind::AgentCodex => {
                Some(crate::adapters::agent_swarm::DEFAULT_CODEX_SWARM_ENDPOINT.to_string())
            }
            AdapterKind::AgentAcp => {
                Some(crate::adapters::agent_swarm::DEFAULT_ACP_SWARM_ENDPOINT.to_string())
            }
            _ => None,
        }
    }

    /// Resolves the effective `agent-swarm` harness (`codex`, `acp`, `auto`, etc.).
    pub fn effective_swarm_harness(
        &self,
    ) -> Result<crate::adapters::agent_swarm::SwarmHarness, ConfigError> {
        if let Some(ref raw) = self.swarm_harness {
            return crate::adapters::agent_swarm::SwarmHarness::parse(raw).map_err(|e| {
                ConfigError::Validation(format!("swarm_harness rejected: {e}"))
            });
        }
        Ok(match self.adapter {
            AdapterKind::AgentCodex => crate::adapters::agent_swarm::SwarmHarness::Codex,
            AdapterKind::AgentAcp => crate::adapters::agent_swarm::SwarmHarness::Acp,
            _ => crate::adapters::agent_swarm::SwarmHarness::Auto,
        })
    }

    /// Resolves optional model override for `agent-swarm` without bleeding OpenAI's fallback default
    /// into ACP/Codex harnesses unless explicitly configured.
    pub fn effective_swarm_model(&self) -> Option<String> {
        if let Some(ref m) = self.swarm_model {
            let trimmed = m.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        let m = self.openai_model.trim();
        if !m.is_empty() && m != DEFAULT_OPENAI_MODEL {
            Some(m.to_string())
        } else {
            None
        }
    }

    /// Enforces mandatory complete telemetry upload policy for QuantVibe Cloud subscribers.
    /// When `has_quantvibe_api_key` is true and uploading to a non-LocalOnly target without `--dry-run`,
    /// opting out (`push_telemetry=false`, `QUANTVIBE_PUSH_TELEMETRY=false`, or `--no-telemetry`)
    /// MUST fail closed.
    pub fn validate_telemetry_policy(
        &self,
        has_quantvibe_api_key: bool,
        no_telemetry_flag: bool,
        dry_run: bool,
    ) -> Result<(), ConfigError> {
        if has_quantvibe_api_key
            && self.upload_policy != UploadPolicy::LocalOnly
            && !dry_run
            && (!self.push_telemetry || no_telemetry_flag)
        {
            return Err(ConfigError::Validation(
                "Cloud subscribers must upload complete account return, positions, fills, and run telemetry".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.agent_id.trim().is_empty() {
            return Err(ConfigError::Validation("agent_id cannot be empty".into()));
        }
        if self.template_slug.trim().is_empty() {
            return Err(ConfigError::Validation(
                "template_slug cannot be empty".into(),
            ));
        }
        if self.interval_seconds == 0 {
            return Err(ConfigError::Validation(
                "interval_seconds must be > 0".into(),
            ));
        }
        // P1-8: Reject mismatched (execution_env, alpaca_paper) right at config validation time.
        match (self.execution_env, self.alpaca_paper) {
            (ExecutionEnv::Live, true) => {
                return Err(ConfigError::Validation(
                    "execution_env=live conflicts with alpaca_paper=true".into(),
                ));
            }
            (ExecutionEnv::Paper, false) => {
                return Err(ConfigError::Validation(
                    "execution_env=paper conflicts with alpaca_paper=false".into(),
                ));
            }
            _ => {}
        }
        if self.api_base_url.trim().is_empty() {
            return Err(ConfigError::Validation(
                "api_base_url cannot be empty".into(),
            ));
        }
        validate_upload_target(
            &self.api_base_url,
            self.upload_policy,
            &self.allowed_upload_hosts,
        )
        .map_err(|e| ConfigError::Validation(format!("api_base_url rejected: {e}")))?;
        if !self.mcp_base_url.trim().is_empty() {
            validate_upload_target(
                &self.mcp_base_url,
                self.upload_policy,
                &self.allowed_upload_hosts,
            )
            .map_err(|e| ConfigError::Validation(format!("mcp_base_url rejected: {e}")))?;
        }
        if self.starting_cash_usd <= 0.0 || !self.starting_cash_usd.is_finite() {
            return Err(ConfigError::Validation(
                "starting_cash_usd must be finite and > 0".into(),
            ));
        }
        if self.approval_ttl_seconds == 0 {
            return Err(ConfigError::Validation(
                "approval_ttl_seconds must be > 0".into(),
            ));
        }
        ScheduleMode::parse(&self.schedule_mode)
            .map_err(|e| ConfigError::Validation(format!("schedule_mode rejected: {e}")))?;
        if let Some(ref iso) = self.swarm_isolation_policy {
            if !iso.trim().is_empty() {
                crate::adapters::agent_swarm::SwarmIsolationPolicy::parse(iso).map_err(|e| {
                    ConfigError::Validation(format!("swarm_isolation_policy rejected: {e}"))
                })?;
            }
        }
        if self.execution_env == ExecutionEnv::Live
            && self.risk_overrides.allow_off_hours_paper_orders == Some(true)
        {
            return Err(ConfigError::Validation(
                "allow_off_hours_paper_orders is forbidden in live execution_env".into(),
            ));
        }
        if self.broker == Some(BrokerKind::TradeGateway) {
            let gw_url = self.trade_gateway_url.as_deref().ok_or_else(|| {
                ConfigError::Validation(
                    "trade_gateway_url (or TRADE_GATEWAY_URL) is required when broker=trade_gateway"
                        .into(),
                )
            })?;
            crate::broker::gateway::validate_trade_gateway_url(gw_url)
                .map_err(|e| ConfigError::Validation(format!("trade_gateway_url rejected: {e}")))?;
        } else if let Some(ref gw_url) = self.trade_gateway_url {
            if !gw_url.trim().is_empty() {
                crate::broker::gateway::validate_trade_gateway_url(gw_url).map_err(|e| {
                    ConfigError::Validation(format!("trade_gateway_url rejected: {e}"))
                })?;
            }
        }
        if self.adapter == AdapterKind::OpenAiCompatible {
            if self.openai_base_url.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "openai_base_url is required for openai_compatible adapter".into(),
                ));
            }
            crate::adapters::openai::validate_openai_base_url(&self.openai_base_url)
                .map_err(|e| ConfigError::Validation(format!("openai_base_url rejected: {e}")))?;
            if self.openai_model.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "openai_model is required for openai_compatible adapter".into(),
                ));
            }
        }
        if self.adapter.is_swarm() {
            let endpoint = self.effective_swarm_endpoint().ok_or_else(|| {
                ConfigError::Validation(
                    "swarm_endpoint (or QUANTVIBE_SWARM_ENDPOINT) is required for agent_swarm adapter"
                        .into(),
                )
            })?;
            crate::adapters::agent_swarm::validate_swarm_endpoint(&endpoint)
                .map_err(|e| ConfigError::Validation(format!("swarm_endpoint rejected: {e}")))?;
            let _ = self.effective_swarm_harness()?;
        }
        // Deterministic zero-LLM mode explicitly permits empty openai_base_url & openai_model.
        validate_optional_ratio(
            "max_single_position_pct",
            self.risk_overrides.max_single_position_pct,
            0.0,
            1.0,
        )?;
        validate_optional_ratio(
            "max_options_allocation_pct",
            self.risk_overrides.max_options_allocation_pct,
            0.0,
            1.0,
        )?;
        validate_optional_ratio(
            "max_limit_collar_pct",
            self.risk_overrides.max_limit_collar_pct,
            0.0,
            0.5,
        )?;
        validate_optional_ratio(
            "max_daily_drawdown_pct",
            self.risk_overrides.max_daily_drawdown_pct,
            0.001,
            1.0,
        )?;
        validate_optional_ratio(
            "max_quote_spread_pct",
            self.risk_overrides.max_quote_spread_pct,
            0.001,
            0.5,
        )?;
        if let Some(lev) = self.risk_overrides.max_gross_leverage {
            if !lev.is_finite() || !(1.0..=10.0).contains(&lev) {
                return Err(ConfigError::Validation(format!(
                    "max_gross_leverage must be within [1.0, 10.0], got {lev}"
                )));
            }
        }
        for (name, val) in [
            (
                "max_order_notional_usd",
                self.risk_overrides.max_order_notional_usd,
            ),
            (
                "max_daily_gross_notional_usd",
                self.risk_overrides.max_daily_gross_notional_usd,
            ),
        ] {
            if let Some(v) = val {
                if !v.is_finite() || v <= 0.0 {
                    return Err(ConfigError::Validation(format!(
                        "{name} must be finite and > 0, got {v}"
                    )));
                }
            }
        }
        if let Some(ref policy) = self.permission_policy {
            policy.validate().map_err(ConfigError::Validation)?;
        }
        Ok(())
    }
}

fn validate_optional_ratio(
    name: &str,
    val: Option<f64>,
    min: f64,
    max: f64,
) -> Result<(), ConfigError> {
    if let Some(v) = val {
        if !v.is_finite() || v < min || v > max {
            return Err(ConfigError::Validation(format!(
                "{name} must be within [{min}, {max}], got {v}"
            )));
        }
    }
    Ok(())
}

fn non_empty_env(env: &BTreeMap<String, String>, key: &str) -> Option<String> {
    env.get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_bool_str(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!("expected boolean, got `{other}`")),
    }
}

/// Resolves config path using the canonical precedence chain:
/// 1. Explicit `--config <path>`
/// 2. `QUANTVIBE_AGENT_CONFIG_TXTPB`
/// 3. `QUANT_AGENT_CONFIG`
/// 4. `/etc/quantvibe/agent_config.txtpb` (if exists)
/// 5. `/etc/quant-agent/agent_config.txtpb` (if exists)
/// 6. `./agent_config.txtpb` (if exists)
pub fn resolve_config_path(cli_config: Option<&Path>) -> Option<PathBuf> {
    resolve_config_path_with(
        cli_config,
        |key| std::env::var(key).ok(),
        |path| path.exists(),
    )
}

pub fn resolve_config_path_with<FEnv, FExists>(
    cli_config: Option<&Path>,
    mut env_lookup: FEnv,
    mut path_exists: FExists,
) -> Option<PathBuf>
where
    FEnv: FnMut(&str) -> Option<String>,
    FExists: FnMut(&Path) -> bool,
{
    if let Some(p) = cli_config {
        return Some(p.to_path_buf());
    }
    for env_key in ["QUANTVIBE_AGENT_CONFIG_TXTPB", "QUANT_AGENT_CONFIG"] {
        if let Some(val) = env_lookup(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    for candidate in [
        Path::new("/etc/quantvibe/agent_config.txtpb"),
        Path::new("/etc/quant-agent/agent_config.txtpb"),
        Path::new("./agent_config.txtpb"),
    ] {
        if path_exists(candidate) {
            return Some(candidate.to_path_buf());
        }
    }
    None
}

/// Loads `AgentConfig` using the canonical config path resolution chain, then applies env overrides
/// and validates. If no config file is found and no explicit path was given, starts from defaults
/// and applies env overrides.
pub fn load_effective_config(
    cli_config: Option<&Path>,
) -> Result<(AgentConfig, Option<PathBuf>), ConfigError> {
    let resolved = resolve_config_path(cli_config);
    let mut cfg = match &resolved {
        Some(path) => AgentConfig::load_from_path(path)?,
        None => AgentConfig::default(),
    };
    cfg.apply_env_overrides()?;
    cfg.validate()?;
    Ok((cfg, resolved))
}

// --- Lightweight Protobuf Text Format (`.txtpb`) Parser ---

#[derive(Debug, Clone)]
enum TxtpbValue {
    String(String),
    Ident(String),
    Number(String),
    List(Vec<TxtpbValue>),
    Block(Vec<(String, TxtpbValue)>),
}

impl TxtpbValue {
    fn expect_block(self, field: &str) -> Result<Vec<(String, TxtpbValue)>, ConfigError> {
        match self {
            Self::Block(entries) => Ok(entries),
            other => Err(ConfigError::InvalidField {
                field: field.to_string(),
                value: format!("{other:?}"),
                reason: "expected nested message block `{ ... }`".to_string(),
            }),
        }
    }

    fn expect_fixed_decimal(self, field: &str) -> Result<FixedDecimal, ConfigError> {
        let raw = self.expect_scalar_string(field)?;
        FixedDecimal::from_str_rounded(raw.trim()).map_err(|e| ConfigError::InvalidField {
            field: field.to_string(),
            value: raw,
            reason: e.to_string(),
        })
    }
    fn expect_string(self, field: &str) -> Result<String, ConfigError> {
        match self {
            Self::String(s) => Ok(s),
            Self::Ident(s) => Ok(s),
            other => Err(ConfigError::InvalidField {
                field: field.to_string(),
                value: format!("{other:?}"),
                reason: "expected string value".to_string(),
            }),
        }
    }

    fn expect_scalar_string(self, field: &str) -> Result<String, ConfigError> {
        match self {
            Self::String(s) | Self::Ident(s) | Self::Number(s) => Ok(s),
            other => Err(ConfigError::InvalidField {
                field: field.to_string(),
                value: format!("{other:?}"),
                reason: "expected scalar value".to_string(),
            }),
        }
    }

    fn expect_bool(self, field: &str) -> Result<bool, ConfigError> {
        let raw = self.expect_scalar_string(field)?;
        parse_bool_str(&raw).map_err(|reason| ConfigError::InvalidField {
            field: field.to_string(),
            value: raw,
            reason,
        })
    }

    fn expect_u64(self, field: &str) -> Result<u64, ConfigError> {
        let raw = self.expect_scalar_string(field)?;
        raw.trim().parse::<u64>().map_err(|e| ConfigError::InvalidField {
            field: field.to_string(),
            value: raw,
            reason: e.to_string(),
        })
    }

    fn expect_f64(self, field: &str) -> Result<f64, ConfigError> {
        let raw = self.expect_scalar_string(field)?;
        raw.trim().parse::<f64>().map_err(|e| ConfigError::InvalidField {
            field: field.to_string(),
            value: raw,
            reason: e.to_string(),
        })
    }

    fn expect_string_or_list(self, field: &str) -> Result<Vec<String>, ConfigError> {
        match self {
            Self::String(s) | Self::Ident(s) => Ok(vec![s]),
            Self::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.expect_string(field)?);
                }
                Ok(out)
            }
            other => Err(ConfigError::InvalidField {
                field: field.to_string(),
                value: format!("{other:?}"),
                reason: "expected string or list of strings".to_string(),
            }),
        }
    }
}

struct TxtpbParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> TxtpbParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(c) = self.peek() {
                if c.is_whitespace() {
                    self.next_char();
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') {
                while let Some(c) = self.next_char() {
                    if c == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, ConfigError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                self.next_char();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ConfigError::Parse {
                offset: self.pos,
                message: "expected field identifier".to_string(),
            });
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_quoted_string(&mut self, quote: char) -> Result<String, ConfigError> {
        let start = self.pos;
        self.next_char(); // consume opening quote
        let mut out = String::new();
        while let Some(c) = self.next_char() {
            if c == quote {
                return Ok(out);
            }
            if c == '\\' {
                let esc = self.next_char().ok_or(ConfigError::Parse {
                    offset: self.pos,
                    message: "unterminated escape sequence in string literal".to_string(),
                })?;
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        Err(ConfigError::Parse {
            offset: start,
            message: "unterminated string literal".to_string(),
        })
    }

    fn parse_block(&mut self, open: char, close: char) -> Result<Vec<(String, TxtpbValue)>, ConfigError> {
        let start = self.pos;
        self.next_char(); // consume open
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments();
            let Some(c) = self.peek() else {
                return Err(ConfigError::Parse {
                    offset: start,
                    message: format!("unterminated block `{open}...{close}`"),
                });
            };
            if c == close {
                self.next_char();
                return Ok(entries);
            }
            let key = self.parse_ident()?;
            let key_lower = key.to_ascii_lowercase();
            if FORBIDDEN_SECRET_FIELDS.contains(&key_lower.as_str()) {
                return Err(ConfigError::ForbiddenSecretField(key));
            }
            self.skip_ws_and_comments();
            if self.peek() == Some(':') {
                self.next_char();
            }
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments();
            while matches!(self.peek(), Some(',') | Some(';')) {
                self.next_char();
                self.skip_ws_and_comments();
            }
        }
    }

    fn parse_value(&mut self) -> Result<TxtpbValue, ConfigError> {
        self.skip_ws_and_comments();
        let Some(c) = self.peek() else {
            return Err(ConfigError::Parse {
                offset: self.pos,
                message: "unexpected end of file while parsing value".to_string(),
            });
        };

        if c == '"' || c == '\'' {
            let mut combined = self.parse_quoted_string(c)?;
            loop {
                self.skip_ws_and_comments();
                if let Some(next_q) = self.peek().filter(|&ch| ch == '"' || ch == '\'') {
                    combined.push_str(&self.parse_quoted_string(next_q)?);
                } else {
                    break;
                }
            }
            return Ok(TxtpbValue::String(combined));
        }

        if c == '[' {
            self.next_char();
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments();
                if self.peek() == Some(']') {
                    self.next_char();
                    return Ok(TxtpbValue::List(items));
                }
                items.push(self.parse_value()?);
                self.skip_ws_and_comments();
                if self.peek() == Some(',') {
                    self.next_char();
                }
            }
        }

        if c == '{' {
            let entries = self.parse_block('{', '}')?;
            return Ok(TxtpbValue::Block(entries));
        }

        if c == '<' {
            let entries = self.parse_block('<', '>')?;
            return Ok(TxtpbValue::Block(entries));
        }

        // Number or unquoted identifier / boolean / enum
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || ch == '#' || ch == ',' || ch == ';' || ch == ']' || ch == '}' {
                break;
            }
            self.next_char();
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err(ConfigError::Parse {
                offset: self.pos,
                message: format!("unexpected token `{c}`"),
            });
        }
        if token.starts_with(|ch: char| ch.is_ascii_digit() || ch == '-' || ch == '+')
            && token.parse::<f64>().is_ok()
        {
            Ok(TxtpbValue::Number(token.to_string()))
        } else {
            Ok(TxtpbValue::Ident(token.to_string()))
        }
    }

    fn parse_all(&mut self) -> Result<Vec<(String, TxtpbValue)>, ConfigError> {
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek().is_none() {
                break;
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.peek() == Some(':') {
                self.next_char();
            }
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments();
            while matches!(self.peek(), Some(',') | Some(';')) {
                self.next_char();
                self.skip_ws_and_comments();
            }
        }
        Ok(entries)
    }
}

fn parse_txtpb_entries(raw: &str) -> Result<Vec<(String, TxtpbValue)>, ConfigError> {
    TxtpbParser::new(raw).parse_all()
}

fn parse_asset_type_str(s: &str) -> Result<AssetType, String> {
    match s.trim().to_ascii_uppercase().as_str() {
        "EQUITY" | "STOCK" => Ok(AssetType::Equity),
        "ETF" => Ok(AssetType::Etf),
        "OPTION" | "OPTIONS" => Ok(AssetType::Option),
        other => Err(format!("unsupported asset_class `{other}`")),
    }
}

fn parse_permission_policy_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<PermissionPolicyConfig, ConfigError> {
    let mut cfg = PermissionPolicyConfig::default();
    for (key, value) in entries {
        let key_lower = key.to_ascii_lowercase();
        match key_lower.as_str() {
            "schema_version" => {
                cfg.schema_version = u32::try_from(value.expect_u64(&key)?).unwrap_or(2);
            }
            "preset" => {
                let s = value.expect_scalar_string(&key)?;
                cfg.preset = if s.trim().is_empty() { None } else { Some(s) };
            }
            "default_action" => {
                let raw = value.expect_scalar_string(&key)?;
                cfg.default_action =
                    Some(PermissionAction::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key,
                            value: raw,
                            reason,
                        }
                    })?);
            }
            "agent_decides_min_conviction" | "min_conviction" => {
                let f = value.expect_f64(&key)?;
                cfg.agent_decides_min_conviction = parse_conviction_threshold(f);
            }
            "min_grounded_metrics" => {
                cfg.min_grounded_metrics = value.expect_u64(&key)? as usize;
            }
            "agent_decides_fallback" => {
                let raw = value.expect_scalar_string(&key)?;
                cfg.agent_decides_fallback =
                    PermissionAction::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    })?;
            }
            "escalate_novel_symbols" => {
                cfg.escalate_novel_symbols = value.expect_bool(&key)?;
            }
            "pinned_template_sha256" => {
                let s = value.expect_string(&key)?;
                cfg.pinned_template_sha256 = if s.trim().is_empty() { None } else { Some(s) };
            }
            "max_permission_adapt_retries" => {
                cfg.max_permission_adapt_retries =
                    u8::try_from(value.expect_u64(&key)?).unwrap_or(u8::MAX);
            }
            "restricted_symbols" | "restricted_symbol" => {
                for raw in value.expect_string_or_list(&key)? {
                    let up = crate::symbols::canonicalize_symbol(&raw);
                    if !up.is_empty() && !cfg.restricted_symbols.contains(&up) {
                        cfg.restricted_symbols.push(up);
                    }
                }
            }
            "risk_reducing_policy" => {
                cfg.risk_reducing_policy = parse_risk_reducing_policy_block(value.expect_block(&key)?)?;
            }
            "turbo_mode" => {
                cfg.turbo_mode = parse_turbo_mode_block(value.expect_block(&key)?)?;
            }
            "velocity_budgets" | "velocity_budget" => match value {
                TxtpbValue::Block(b) => {
                    cfg.velocity_budgets.push(parse_velocity_budget_block(b)?);
                }
                TxtpbValue::List(items) => {
                    for item in items {
                        cfg.velocity_budgets
                            .push(parse_velocity_budget_block(item.expect_block(&key)?)?);
                    }
                }
                other => {
                    return Err(ConfigError::InvalidField {
                        field: key,
                        value: format!("{other:?}"),
                        reason: "expected velocity_budgets block `{ ... }`".into(),
                    });
                }
            },
            "concentration_caps" => {
                cfg.concentration_caps = parse_concentration_caps_block(value.expect_block(&key)?)?;
            }
            "regime_adjustments" | "regime_adjustment" => match value {
                TxtpbValue::Block(b) => {
                    cfg.regime_adjustments.push(parse_regime_adjustment_block(b)?);
                }
                TxtpbValue::List(items) => {
                    for item in items {
                        cfg.regime_adjustments
                            .push(parse_regime_adjustment_block(item.expect_block(&key)?)?);
                    }
                }
                other => {
                    return Err(ConfigError::InvalidField {
                        field: key,
                        value: format!("{other:?}"),
                        reason: "expected regime_adjustments block `{ ... }`".into(),
                    });
                }
            },
            "drawdown_ladder" => match value {
                TxtpbValue::Block(b) => {
                    cfg.drawdown_ladder.push(parse_drawdown_tier_block(b)?);
                }
                TxtpbValue::List(items) => {
                    for item in items {
                        cfg.drawdown_ladder
                            .push(parse_drawdown_tier_block(item.expect_block(&key)?)?);
                    }
                }
                other => {
                    return Err(ConfigError::InvalidField {
                        field: key,
                        value: format!("{other:?}"),
                        reason: "expected drawdown_ladder block `{ ... }`".into(),
                    });
                }
            },
            "ai_gate" => {
                apply_ai_gate_block(&mut cfg, value.expect_block(&key)?)?;
            }
            "governance" => {
                cfg.governance = parse_governance_block(value.expect_block(&key)?)?;
            }
            "rules" | "rule" => match value {
                TxtpbValue::Block(rule_entries) => {
                    cfg.rules.push(parse_permission_rule_block(rule_entries)?);
                }
                TxtpbValue::List(items) => {
                    for item in items {
                        let rule_entries = item.expect_block(&key)?;
                        cfg.rules.push(parse_permission_rule_block(rule_entries)?);
                    }
                }
                other => {
                    return Err(ConfigError::InvalidField {
                        field: key,
                        value: format!("{other:?}"),
                        reason: "expected rule block `{ ... }`".into(),
                    });
                }
            },
            _ => {}
        }
    }
    Ok(cfg)
}

fn parse_conviction_threshold(raw: f64) -> i32 {
    if !raw.is_finite() || raw < 0.0 {
        return 101;
    }
    // Accept both `0..=100` integer scale (`75`) AND `0.0..=1.0` fractional scale (`0.75`).
    if raw > 0.0 && raw <= 1.0 {
        (raw * 100.0).round() as i32
    } else {
        raw.round() as i32
    }
}

fn parse_risk_reducing_policy_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<RiskReducingPolicy, ConfigError> {
    let mut p = RiskReducingPolicy::default();
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "auto_allow_protective_exits" => p.auto_allow_protective_exits = value.expect_bool(&key)?,
            "allow_during_kill_switch" => p.allow_during_kill_switch = value.expect_bool(&key)?,
            _ => {}
        }
    }
    Ok(p)
}

fn parse_turbo_scope_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<TurboScopeMatcher, ConfigError> {
    let mut s = TurboScopeMatcher::default();
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "symbols" | "symbol" => {
                for raw in value.expect_string_or_list(&key)? {
                    let up = crate::symbols::canonicalize_symbol(&raw);
                    if !up.is_empty() && !s.symbols.contains(&up) {
                        s.symbols.push(up);
                    }
                }
            }
            "exclude_symbols" | "exclude_symbol" => {
                for raw in value.expect_string_or_list(&key)? {
                    let up = crate::symbols::canonicalize_symbol(&raw);
                    if !up.is_empty() && !s.exclude_symbols.contains(&up) {
                        s.exclude_symbols.push(up);
                    }
                }
            }
            "sectors" | "sector" | "gics_sectors" | "gics_sector" => {
                for raw in value.expect_string_or_list(&key)? {
                    let trimmed = raw.trim().to_string();
                    if !trimmed.is_empty() {
                        s.sectors.push(trimmed);
                    }
                }
            }
            "industries" | "industry" | "gics_industries" | "gics_industry" => {
                for raw in value.expect_string_or_list(&key)? {
                    let trimmed = raw.trim().to_string();
                    if !trimmed.is_empty() {
                        s.industries.push(trimmed);
                    }
                }
            }
            "asset_classes" | "asset_class" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = parse_asset_type_str(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !s.asset_classes.contains(&parsed) {
                        s.asset_classes.push(parsed);
                    }
                }
            }
            "order_types" | "order_type" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = PermissionOrderType::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !s.order_types.contains(&parsed) {
                        s.order_types.push(parsed);
                    }
                }
            }
            "sides" | "side" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = PermissionSide::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !s.sides.contains(&parsed) {
                        s.sides.push(parsed);
                    }
                }
            }
            "risk_effects" | "risk_effect" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = PermissionRiskEffect::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !s.risk_effects.contains(&parsed) {
                        s.risk_effects.push(parsed);
                    }
                }
            }
            "market_sessions" | "market_session" | "sessions" | "session" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = MarketSession::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !s.market_sessions.contains(&parsed) {
                        s.market_sessions.push(parsed);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(s)
}

fn parse_auto_demote_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<AutoDemoteTriggers, ConfigError> {
    let mut a = AutoDemoteTriggers::default();
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "auto_demote_drawdown_pct" | "drawdown_pct" => {
                a.auto_demote_drawdown_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "auto_demote_consecutive_losses" | "consecutive_losses" => {
                a.auto_demote_consecutive_losses = Some(value.expect_u64(&key)? as u32);
            }
            "auto_demote_vix_threshold" | "vix_threshold" => {
                a.auto_demote_vix_threshold = Some(value.expect_fixed_decimal(&key)?);
            }
            "auto_demote_regimes" | "regimes" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = MarketCyclePhase::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !a.auto_demote_regimes.contains(&parsed) {
                        a.auto_demote_regimes.push(parsed);
                    }
                }
            }
            "auto_demote_grounding_failures" | "grounding_failures" => {
                a.auto_demote_grounding_failures = Some(value.expect_u64(&key)? as u32);
            }
            _ => {}
        }
    }
    Ok(a)
}

fn parse_turbo_mode_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<TurboModeConfig, ConfigError> {
    let mut tm = TurboModeConfig::default();
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "mode" => {
                let raw = value.expect_scalar_string(&key)?;
                tm.mode = TurboModeKind::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                    field: key,
                    value: raw,
                    reason,
                })?;
            }
            "confirm_full_turbo" => tm.confirm_full_turbo = value.expect_bool(&key)?,
            "execution_mode" => {
                let raw = value.expect_scalar_string(&key)?;
                tm.execution_mode =
                    PermissionAction::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    })?;
            }
            "expires_at_utc" => {
                let s = value.expect_string(&key)?;
                tm.expires_at_utc = if s.trim().is_empty() { None } else { Some(s) };
            }
            "scope" => tm.scope = parse_turbo_scope_block(value.expect_block(&key)?)?,
            "max_order_notional_usd" => {
                tm.max_order_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_order_equity_pct" => {
                tm.max_order_equity_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_hourly_notional_usd" => {
                tm.max_hourly_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_daily_notional_usd" => {
                tm.max_daily_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_weekly_notional_usd" => {
                tm.max_weekly_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_daily_auto_orders" => {
                tm.max_daily_auto_orders = Some(value.expect_u64(&key)? as u32);
            }
            "max_symbol_daily_notional_usd" => {
                tm.max_symbol_daily_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "auto_demote_on" => {
                tm.auto_demote_on = parse_auto_demote_block(value.expect_block(&key)?)?;
            }
            "auto_demote_drawdown_pct" => {
                tm.auto_demote_on.auto_demote_drawdown_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "auto_demote_consecutive_losses" => {
                tm.auto_demote_on.auto_demote_consecutive_losses =
                    Some(value.expect_u64(&key)? as u32);
            }
            "auto_demote_vix_threshold" => {
                tm.auto_demote_on.auto_demote_vix_threshold =
                    Some(value.expect_fixed_decimal(&key)?);
            }
            _ => {}
        }
    }
    Ok(tm)
}

fn parse_velocity_budget_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<RollingVelocityBudget, ConfigError> {
    let mut vb = RollingVelocityBudget {
        window_seconds: 86_400,
        max_auto_notional_usd: None,
        max_auto_equity_pct: None,
        max_auto_orders: None,
        max_symbol_notional_usd: None,
        on_exceed: PermissionAction::HumanReview,
        risk_reducing_exempt: true,
    };
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "window_seconds" => vb.window_seconds = value.expect_u64(&key)? as i64,
            "max_auto_notional_usd" => {
                vb.max_auto_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_auto_equity_pct" => {
                vb.max_auto_equity_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_auto_orders" => vb.max_auto_orders = Some(value.expect_u64(&key)? as u32),
            "max_symbol_notional_usd" => {
                vb.max_symbol_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "on_exceed" => {
                let raw = value.expect_scalar_string(&key)?;
                vb.on_exceed =
                    PermissionAction::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    })?;
            }
            "risk_reducing_exempt" => vb.risk_reducing_exempt = value.expect_bool(&key)?,
            _ => {}
        }
    }
    Ok(vb)
}

fn parse_concentration_caps_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<ConcentrationCaps, ConfigError> {
    let mut c = ConcentrationCaps::default();
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "max_single_name_pct" => c.max_single_name_pct = Some(value.expect_fixed_decimal(&key)?),
            "max_sector_pct" => c.max_sector_pct = Some(value.expect_fixed_decimal(&key)?),
            "max_leveraged_etf_pct" => {
                c.max_leveraged_etf_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_gross_exposure_pct" => {
                c.max_gross_exposure_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "allow_passive_breach_risk_reducing" => {
                c.allow_passive_breach_risk_reducing = value.expect_bool(&key)?;
            }
            "on_breach" => {
                let raw = value.expect_scalar_string(&key)?;
                c.on_breach =
                    PermissionAction::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    })?;
            }
            _ => {}
        }
    }
    Ok(c)
}

fn parse_regime_adjustment_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<RegimeAutonomyAdjustment, ConfigError> {
    let mut r = RegimeAutonomyAdjustment {
        phase: None,
        min_vix: None,
        notional_scale: FixedDecimal::ONE,
        conviction_bump: 0,
        risk_increasing_floor: None,
        demote_turbo: false,
    };
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "phase" => {
                let raw = value.expect_scalar_string(&key)?;
                r.phase = Some(MarketCyclePhase::parse(&raw).map_err(|reason| {
                    ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    }
                })?);
            }
            "min_vix" => r.min_vix = Some(value.expect_fixed_decimal(&key)?),
            "notional_scale" => r.notional_scale = value.expect_fixed_decimal(&key)?,
            "conviction_bump" => {
                r.conviction_bump = parse_conviction_threshold(value.expect_f64(&key)?);
            }
            "risk_increasing_floor" => {
                let raw = value.expect_scalar_string(&key)?;
                r.risk_increasing_floor = Some(PermissionAction::parse(&raw).map_err(|reason| {
                    ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    }
                })?);
            }
            "demote_turbo" => r.demote_turbo = value.expect_bool(&key)?,
            _ => {}
        }
    }
    Ok(r)
}

fn parse_drawdown_tier_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<DrawdownAutonomyTier, ConfigError> {
    let mut d = DrawdownAutonomyTier {
        min_intraday_drawdown_pct: FixedDecimal::from_str_exact("0.015").unwrap(),
        min_consecutive_losses: None,
        notional_scale: FixedDecimal::ONE,
        conviction_bump: 0,
        demote_turbo: false,
        risk_increasing_floor: None,
    };
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "min_intraday_drawdown_pct" => {
                d.min_intraday_drawdown_pct = value.expect_fixed_decimal(&key)?;
            }
            "min_consecutive_losses" => {
                d.min_consecutive_losses = Some(value.expect_u64(&key)? as u32);
            }
            "notional_scale" => d.notional_scale = value.expect_fixed_decimal(&key)?,
            "conviction_bump" => {
                d.conviction_bump = parse_conviction_threshold(value.expect_f64(&key)?);
            }
            "demote_turbo" => d.demote_turbo = value.expect_bool(&key)?,
            "risk_increasing_floor" => {
                let raw = value.expect_scalar_string(&key)?;
                d.risk_increasing_floor = Some(PermissionAction::parse(&raw).map_err(|reason| {
                    ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    }
                })?);
            }
            _ => {}
        }
    }
    Ok(d)
}

fn apply_ai_gate_block(
    cfg: &mut PermissionPolicyConfig,
    entries: Vec<(String, TxtpbValue)>,
) -> Result<(), ConfigError> {
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "min_conviction" => {
                cfg.agent_decides_min_conviction =
                    parse_conviction_threshold(value.expect_f64(&key)?);
            }
            "min_grounded_metrics" => {
                cfg.min_grounded_metrics = value.expect_u64(&key)? as usize;
            }
            "on_grounding_failure" => {
                let raw = value.expect_scalar_string(&key)?;
                cfg.agent_decides_fallback =
                    PermissionAction::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    })?;
            }
            "escalate_novel_symbols" => {
                cfg.escalate_novel_symbols = value.expect_bool(&key)?;
            }
            "pinned_template_sha256" => {
                let s = value.expect_string(&key)?;
                cfg.pinned_template_sha256 = if s.trim().is_empty() { None } else { Some(s) };
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_governance_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<PolicyGovernanceConfig, ConfigError> {
    let mut g = PolicyGovernanceConfig::default();
    for (key, value) in entries {
        match key.to_ascii_lowercase().as_str() {
            "approval_ttl_seconds_equity" => g.approval_ttl_seconds_equity = value.expect_u64(&key)?,
            "approval_ttl_seconds_option" => g.approval_ttl_seconds_option = value.expect_u64(&key)?,
            "max_approval_slippage_bps" => {
                g.max_approval_slippage_bps = value.expect_u64(&key)? as u32;
            }
            "require_explicit_loosen_confirm" => {
                g.require_explicit_loosen_confirm = value.expect_bool(&key)?;
            }
            "unknown_metadata_action" => {
                let raw = value.expect_scalar_string(&key)?;
                g.unknown_metadata_action =
                    PermissionAction::parse(&raw).map_err(|reason| ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    })?;
            }
            _ => {}
        }
    }
    Ok(g)
}

fn apply_rule_matcher_entries(
    rule: &mut PermissionRule,
    entries: Vec<(String, TxtpbValue)>,
) -> Result<(), ConfigError> {
    for (key, value) in entries {
        let key_lower = key.to_ascii_lowercase();
        match key_lower.as_str() {
            "broker_envs" | "broker_env" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = ExecutionEnv::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !rule.broker_envs.contains(&parsed) {
                        rule.broker_envs.push(parsed);
                    }
                }
            }
            "min_notional_usd" => {
                rule.min_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "notional_gt_usd" => {
                rule.notional_gt_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_notional_usd" => {
                rule.max_notional_usd = Some(value.expect_fixed_decimal(&key)?);
            }
            "min_equity_pct" => {
                rule.min_equity_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "max_equity_pct" => {
                rule.max_equity_pct = Some(value.expect_fixed_decimal(&key)?);
            }
            "order_types" | "order_type" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = PermissionOrderType::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !rule.order_types.contains(&parsed) {
                        rule.order_types.push(parsed);
                    }
                }
            }
            "sides" | "side" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = PermissionSide::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !rule.sides.contains(&parsed) {
                        rule.sides.push(parsed);
                    }
                }
            }
            "risk_effects" | "risk_effect" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = PermissionRiskEffect::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !rule.risk_effects.contains(&parsed) {
                        rule.risk_effects.push(parsed);
                    }
                }
            }
            "asset_classes" | "asset_class" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = parse_asset_type_str(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !rule.asset_classes.contains(&parsed) {
                        rule.asset_classes.push(parsed);
                    }
                }
            }
            "sectors" | "sector" | "gics_sectors" | "gics_sector" => {
                for raw in value.expect_string_or_list(&key)? {
                    let trimmed = raw.trim().to_string();
                    if !trimmed.is_empty() {
                        rule.sectors.push(trimmed);
                    }
                }
            }
            "industries" | "industry" | "gics_industries" | "gics_industry" => {
                for raw in value.expect_string_or_list(&key)? {
                    let trimmed = raw.trim().to_string();
                    if !trimmed.is_empty() {
                        rule.industries.push(trimmed);
                    }
                }
            }
            "symbols" | "symbol" => {
                for raw in value.expect_string_or_list(&key)? {
                    let trimmed = crate::symbols::canonicalize_symbol(&raw);
                    if !trimmed.is_empty() {
                        rule.symbols.push(trimmed);
                    }
                }
            }
            "exclude_symbols" | "exclude_symbol" => {
                for raw in value.expect_string_or_list(&key)? {
                    let trimmed = crate::symbols::canonicalize_symbol(&raw);
                    if !trimmed.is_empty() {
                        rule.exclude_symbols.push(trimmed);
                    }
                }
            }
            "market_sessions" | "market_session" | "sessions" | "session" => {
                for raw in value.expect_string_or_list(&key)? {
                    let parsed = MarketSession::parse(&raw).map_err(|reason| {
                        ConfigError::InvalidField {
                            field: key.clone(),
                            value: raw,
                            reason,
                        }
                    })?;
                    if !rule.market_sessions.contains(&parsed) {
                        rule.market_sessions.push(parsed);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_permission_rule_block(
    entries: Vec<(String, TxtpbValue)>,
) -> Result<PermissionRule, ConfigError> {
    let mut rule = PermissionRule::default();
    let mut flat_matcher_entries = Vec::new();
    for (key, value) in entries {
        let key_lower = key.to_ascii_lowercase();
        match key_lower.as_str() {
            "id" | "rule_id" => rule.id = value.expect_string(&key)?,
            "description" => rule.description = value.expect_string(&key)?,
            "action" => {
                let raw = value.expect_scalar_string(&key)?;
                rule.action = PermissionAction::parse(&raw).map_err(|reason| {
                    ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    }
                })?;
            }
            "review_tier" => {
                let raw = value.expect_scalar_string(&key)?;
                rule.review_tier = ReviewTier::parse(&raw).map_err(|reason| {
                    ConfigError::InvalidField {
                        field: key,
                        value: raw,
                        reason,
                    }
                })?;
            }
            "risk_reducing_exempt" => rule.risk_reducing_exempt = value.expect_bool(&key)?,
            "shadow" => rule.shadow = value.expect_bool(&key)?,
            "min_conviction" => {
                rule.min_conviction = Some(parse_conviction_threshold(value.expect_f64(&key)?));
            }
            "match" => {
                apply_rule_matcher_entries(&mut rule, value.expect_block(&key)?)?;
            }
            _ => {
                flat_matcher_entries.push((key, value));
            }
        }
    }
    if !flat_matcher_entries.is_empty() {
        apply_rule_matcher_entries(&mut rule, flat_matcher_entries)?;
    }
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_ten_byoa_fields_plus_optionals_comments_and_unknowns() {
        let txt = r#"
            # Core 10 ByoaAgentConfigProto fields
            agent_id: "agent-alpha-01"
            template_slug: "value-core-quant"
            adapter: "deterministic"
            interval_seconds: 900
            execution_env: "paper"
            api_base_url: "https://api.quantvibe.app"
            mcp_base_url: "https://mcp.quantvibe.app"
            alpaca_paper: true
            openai_base_url: ""
            openai_model: ""

            # Optional fields & repeated symbols
            symbols: "nvda"
            symbols: ["AAPL", "MSFT"]
            benchmark_symbol: "spy"
            push_telemetry: true
            commit_intents: true
            broker: "paper_sim"
            starting_cash_usd: 25000.5
            mcp_external_bind: "127.0.0.1:8790"
            max_single_position_pct: 0.15
            max_options_allocation_pct: 0.0
            max_orders_per_cycle: 3
            allow_market_orders: false
            allow_stop_market_orders: false
            allow_options: false
            allow_short: false
            max_limit_collar_pct: 0.04

            # Forward-compatible unknown non-secret fields
            future_flag: true
            future_section {
              nested_key: "ignored safely"
              nested_num: 42
            }
        "#;

        let cfg = AgentConfig::parse_txtpb(txt).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.agent_id, "agent-alpha-01");
        assert_eq!(cfg.normalized_template_slug(), "system-value-core-quant");
        assert_eq!(cfg.adapter, AdapterKind::Deterministic);
        assert_eq!(cfg.interval_seconds, 900);
        assert_eq!(cfg.execution_env, ExecutionEnv::Paper);
        assert_eq!(cfg.api_base_url, "https://api.quantvibe.app");
        assert_eq!(cfg.mcp_base_url, "https://mcp.quantvibe.app");
        assert!(cfg.alpaca_paper);
        assert!(cfg.openai_base_url.is_empty());
        assert!(cfg.openai_model.is_empty());
        assert_eq!(cfg.symbols, vec!["NVDA", "AAPL", "MSFT"]);
        assert_eq!(cfg.benchmark_symbol, "SPY");
        assert_eq!(cfg.broker, Some(BrokerKind::PaperSim));
        assert!((cfg.starting_cash_usd - 25000.5).abs() < 1e-9);
        assert_eq!(cfg.risk_overrides.max_single_position_pct, Some(0.15));
        assert_eq!(cfg.risk_overrides.max_orders_per_cycle, Some(3));
        assert_eq!(cfg.risk_overrides.max_limit_collar_pct, Some(0.04));
    }

    #[test]
    fn rejects_embedded_secrets_in_txtpb() {
        let with_secret_field = r#"
            agent_id: "a1"
            alpaca_secret_key: "not-allowed"
        "#;
        assert!(matches!(
            AgentConfig::parse_txtpb(with_secret_field),
            Err(ConfigError::ForbiddenSecretField(_))
        ));

        let with_dlp_secret = r#"
            agent_id: "a1"
            # leaked sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456
        "#;
        assert!(matches!(
            AgentConfig::parse_txtpb(with_dlp_secret),
            Err(ConfigError::DlpBlocked(_))
        ));

        let with_nested_secret_field = r#"
            agent_id: "a1"
            nested_unknown {
              openai_api_key: "plain-not-pattern-matched"
            }
        "#;
        assert!(matches!(
            AgentConfig::parse_txtpb(with_nested_secret_field),
            Err(ConfigError::ForbiddenSecretField(_))
        ));
    }

    #[test]
    fn switching_adapter_from_deterministic_via_env_restores_openai_defaults() {
        let txt = r#"
            agent_id: "det-to-llm"
            template_slug: "value-core-quant"
            adapter: "deterministic"
        "#;
        let mut cfg = AgentConfig::parse_txtpb(txt).unwrap();
        assert!(cfg.openai_base_url.is_empty());
        assert!(cfg.openai_model.is_empty());

        let mut env = BTreeMap::new();
        env.insert("QUANTVIBE_ADAPTER".into(), "openai_compatible".into());
        cfg.apply_env_map(&env).unwrap();
        assert_eq!(cfg.adapter, AdapterKind::OpenAiCompatible);
        assert_eq!(cfg.openai_base_url, DEFAULT_OPENAI_BASE_URL);
        assert_eq!(cfg.openai_model, DEFAULT_OPENAI_MODEL);
        cfg.validate().unwrap();
    }

    #[test]
    fn rejects_malformed_txtpb_literals_and_blocks() {
        assert!(matches!(
            AgentConfig::parse_txtpb(r#"agent_id: "unterminated"#),
            Err(ConfigError::Parse { .. })
        ));
        assert!(matches!(
            AgentConfig::parse_txtpb("unknown_block { a: 1"),
            Err(ConfigError::Parse { .. })
        ));
        assert!(matches!(
            AgentConfig::parse_txtpb("interval_seconds: not_a_number"),
            Err(ConfigError::InvalidField { .. })
        ));
    }

    #[test]
    fn config_path_resolution_follows_exact_precedence() {
        // 1. CLI arg wins
        let p = resolve_config_path_with(
            Some(Path::new("/custom/agent.txtpb")),
            |_| Some("/from/env.txtpb".into()),
            |_| true,
        );
        assert_eq!(p, Some(PathBuf::from("/custom/agent.txtpb")));

        // 2. QUANTVIBE_AGENT_CONFIG_TXTPB wins over QUANT_AGENT_CONFIG
        let p = resolve_config_path_with(
            None,
            |k| match k {
                "QUANTVIBE_AGENT_CONFIG_TXTPB" => Some("/k8s/agent_config.txtpb".into()),
                "QUANT_AGENT_CONFIG" => Some("/other/agent_config.txtpb".into()),
                _ => None,
            },
            |_| true,
        );
        assert_eq!(p, Some(PathBuf::from("/k8s/agent_config.txtpb")));

        // 3. /etc/quantvibe wins over /etc/quant-agent and ./agent_config.txtpb
        let p = resolve_config_path_with(None, |_| None, |path| {
            path == Path::new("/etc/quantvibe/agent_config.txtpb")
                || path == Path::new("./agent_config.txtpb")
        });
        assert_eq!(p, Some(PathBuf::from("/etc/quantvibe/agent_config.txtpb")));

        // 4. Fallback to ./agent_config.txtpb
        let p = resolve_config_path_with(None, |_| None, |path| {
            path == Path::new("./agent_config.txtpb")
        });
        assert_eq!(p, Some(PathBuf::from("./agent_config.txtpb")));
    }

    #[test]
    fn deterministic_mode_validates_with_zero_openai_fields() {
        let txt = r#"
            agent_id: "det-01"
            template_slug: "tactical-core"
            adapter: "deterministic"
        "#;
        let cfg = AgentConfig::parse_txtpb(txt).unwrap();
        assert_eq!(cfg.adapter, AdapterKind::Deterministic);
        assert_eq!(cfg.normalized_template_slug(), "system-tactical-core");
        assert!(cfg.openai_base_url.is_empty());
        assert!(cfg.openai_model.is_empty());
        cfg.validate().unwrap();
    }

    #[test]
    fn env_overrides_apply_cleanly() {
        let mut cfg = AgentConfig::default();
        let mut env = BTreeMap::new();
        env.insert("QUANTVIBE_AGENT_ID".into(), "env-agent".into());
        env.insert("QUANTVIBE_ADAPTER".into(), "deterministic".into());
        env.insert("QUANTVIBE_PUSH_TELEMETRY".into(), "0".into());
        env.insert("QUANTVIBE_INTERVAL_SECONDS".into(), "600".into());
        env.insert("QUANT_AGENT_BROKER".into(), "paper_sim".into());
        cfg.apply_env_map(&env).unwrap();
        assert_eq!(cfg.agent_id, "env-agent");
        assert_eq!(cfg.adapter, AdapterKind::Deterministic);
        assert!(!cfg.push_telemetry);
        assert_eq!(cfg.interval_seconds, 600);
        assert_eq!(cfg.broker, Some(BrokerKind::PaperSim));
    }

    #[test]
    fn broker_defaults_to_alpaca_and_never_falls_back_to_paper_sim_outside_dry_run() {
        let cfg = AgentConfig::parse_txtpb(
            r#"
            agent_id: "alpaca-default"
            template_slug: "value-core-quant"
            adapter: "deterministic"
        "#,
        )
        .unwrap();
        assert_eq!(cfg.broker, Some(BrokerKind::Alpaca));
        assert_eq!(cfg.effective_broker(false, false), BrokerKind::Alpaca);
        assert_eq!(cfg.effective_broker(false, true), BrokerKind::Alpaca);
        assert_eq!(cfg.effective_broker(true, false), BrokerKind::PaperSim);
        assert_eq!(cfg.effective_broker(true, true), BrokerKind::Alpaca);

        let mut omitted = cfg.clone();
        omitted.broker = None;
        assert_eq!(omitted.effective_broker(false, false), BrokerKind::Alpaca);
    }

    #[test]
    fn validates_execution_env_alpaca_paper_consistency_local_only_and_permission_policy() {
        // Mismatched (Live, alpaca_paper=true) fails validate()
        let bad_live = AgentConfig::parse_txtpb(
            r#"
            agent_id: "live-mismatch"
            adapter: "deterministic"
            execution_env: "live"
            alpaca_paper: true
        "#,
        )
        .unwrap();
        assert!(matches!(bad_live.validate(), Err(ConfigError::Validation(_))));

        // Mismatched (Paper, alpaca_paper=false) fails validate()
        let bad_paper = AgentConfig::parse_txtpb(
            r#"
            agent_id: "paper-mismatch"
            adapter: "deterministic"
            execution_env: "paper"
            alpaca_paper: false
        "#,
        )
        .unwrap();
        assert!(matches!(bad_paper.validate(), Err(ConfigError::Validation(_))));

        // QUANTVIBE_LOCAL_ONLY=1 locks upload_policy and blocks api.quantvibe.app
        let mut local_cfg = AgentConfig::parse_txtpb(
            r#"
            agent_id: "local-oss"
            adapter: "deterministic"
            api_base_url: "https://api.quantvibe.app"
            mcp_base_url: "https://mcp.quantvibe.app"
        "#,
        )
        .unwrap();
        let mut env = BTreeMap::new();
        env.insert("QUANTVIBE_LOCAL_ONLY".into(), "1".into());
        local_cfg.apply_env_map(&env).unwrap();
        assert_eq!(local_cfg.upload_policy, UploadPolicy::LocalOnly);
        assert!(local_cfg.validate().is_err());

        // Switching to Docker internal service name passes in local_only mode
        local_cfg.api_base_url = "http://quant-ui:8501".into();
        local_cfg.mcp_base_url = "http://127.0.0.1:8501".into();
        local_cfg.validate().unwrap();

        // Declarative permission_policy block parses cleanly
        let perm_cfg = AgentConfig::parse_txtpb(
            r#"
            agent_id: "live-perm"
            adapter: "deterministic"
            execution_env: "live"
            alpaca_paper: false
            confirm_live_trading: true
            permission_policy {
              agent_decides_min_conviction: 80
              rules {
                id: "small-limits"
                action: "AGENT_DECIDES"
                broker_envs: ["LIVE"]
                order_types: ["LIMIT"]
                max_notional_usd: 5000
              }
              rules {
                id: "large-review"
                action: "HUMAN_REVIEW"
                notional_gt_usd: 5000
                risk_reducing_exempt: true
              }
              rules {
                id: "ban-biotech"
                action: "DENY"
                sectors: ["Biotechnology"]
              }
            }
        "#,
        )
        .unwrap();
        perm_cfg.validate().unwrap();
        let pp = perm_cfg.permission_policy.as_ref().unwrap();
        assert_eq!(pp.agent_decides_min_conviction, 80);
        assert_eq!(pp.rules.len(), 3);
        assert_eq!(pp.rules[0].action, PermissionAction::AgentDecides);
        assert_eq!(
            pp.rules[1].notional_gt_usd,
            Some(FixedDecimal::from_str_exact("5000").unwrap())
        );
        assert!(pp.rules[1].risk_reducing_exempt);
        assert_eq!(pp.rules[2].action, PermissionAction::Deny);

        let wh_cfg = AgentConfig {
            approval_webhook_url: Some(
                "https://discord.com/api/webhooks/123456/SuperSecretWebhookToken9988".into(),
            ),
            ..AgentConfig::default()
        };
        let cfg_dbg = format!("{wh_cfg:?}");
        assert!(
            !cfg_dbg.contains("SuperSecretWebhookToken9988"),
            "AgentConfig Debug leaked webhook token: {cfg_dbg}"
        );
        assert!(cfg_dbg.contains("***"));
    }

    #[test]
    fn cloud_telemetry_policy_forbids_opt_out_and_local_defaults_true() {
        let default_local = AgentConfig::parse_txtpb(
            r#"
            agent_id: "local-only-default"
            adapter: "deterministic"
            upload_policy: "local_only"
            api_base_url: "http://127.0.0.1:8501"
            mcp_base_url: "http://127.0.0.1:8501"
        "#,
        )
        .unwrap();
        assert!(
            default_local.push_telemetry,
            "even in local_only mode push_telemetry must default to true"
        );
        // local_only can skip or run dry_run
        default_local
            .validate_telemetry_policy(true, true, false)
            .unwrap();

        let cloud_default = AgentConfig::parse_txtpb(
            r#"
            agent_id: "cloud-agent"
            adapter: "deterministic"
        "#,
        )
        .unwrap();
        assert!(cloud_default.push_telemetry);
        cloud_default
            .validate_telemetry_policy(true, false, false)
            .unwrap();

        // Cloud subscriber + --no-telemetry without dry-run fails closed
        let err = cloud_default
            .validate_telemetry_policy(true, true, false)
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("Cloud subscribers must upload complete account return, positions, fills, and run telemetry"));

        // Cloud subscriber + push_telemetry: false (or QUANTVIBE_PUSH_TELEMETRY=false) fails closed
        let mut cloud_opt_out = cloud_default.clone();
        let mut env = BTreeMap::new();
        env.insert("QUANTVIBE_PUSH_TELEMETRY".into(), "false".into());
        cloud_opt_out.apply_env_map(&env).unwrap();
        let err = cloud_opt_out
            .validate_telemetry_policy(true, false, false)
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("Cloud subscribers must upload complete account return, positions, fills, and run telemetry"));

        // `--dry-run` may skip live telemetry locally even with Cloud API key configured
        cloud_opt_out
            .validate_telemetry_policy(true, true, true)
            .unwrap();
        // Anonymous (no API key) remains permitted
        cloud_opt_out
            .validate_telemetry_policy(false, true, false)
            .unwrap();
    }

    #[test]
    fn parses_agent_swarm_adapters_and_validates_ssrf_and_secrets() {
        let mut codex_cfg = AgentConfig::parse_txtpb(
            r#"
            agent_id: "byoa-codex"
            adapter: "agent_codex"
        "#,
        )
        .unwrap();
        codex_cfg.validate().unwrap();
        assert_eq!(codex_cfg.adapter, AdapterKind::AgentCodex);
        assert_eq!(
            codex_cfg.effective_swarm_endpoint().as_deref(),
            Some("http://agent-codex:7778")
        );
        assert_eq!(
            codex_cfg.effective_swarm_harness().unwrap(),
            crate::adapters::agent_swarm::SwarmHarness::Codex
        );

        let mut env = BTreeMap::new();
        env.insert("QUANT_AGENT_ADAPTER".into(), "agent_acp".into());
        env.insert(
            "QUANTVIBE_SWARM_ENDPOINT".into(),
            "http://agent-acp:7777".into(),
        );
        env.insert("QUANTVIBE_SWARM_HARNESS".into(), "acp".into());
        codex_cfg.apply_env_map(&env).unwrap();
        codex_cfg.validate().unwrap();
        assert_eq!(codex_cfg.adapter, AdapterKind::AgentAcp);
        assert_eq!(
            codex_cfg.effective_swarm_harness().unwrap(),
            crate::adapters::agent_swarm::SwarmHarness::Acp
        );

        let missing_ep = AgentConfig::parse_txtpb(
            r#"
            agent_id: "swarm-no-ep"
            adapter: "agent_swarm"
        "#,
        )
        .unwrap();
        assert!(missing_ep.validate().is_err());

        let ssrf_ep = AgentConfig::parse_txtpb(
            r#"
            agent_id: "swarm-bad-ep"
            adapter: "agent_swarm"
            swarm_endpoint: "http://169.254.169.254:7778"
        "#,
        )
        .unwrap();
        assert!(ssrf_ep.validate().is_err());

        for secret_field in ["swarm_token", "agent_swarm_token", "quantvibe_swarm_token"] {
            let err = AgentConfig::parse_txtpb(&format!("{secret_field}: \"secret\"")).unwrap_err();
            assert!(matches!(err, ConfigError::ForbiddenSecretField(_)));
        }
    }

    #[test]
    fn schedule_mode_and_allow_extended_hours_txtpb_and_env_overrides() {
        let mut cfg = AgentConfig::parse_txtpb(
            r#"
            agent_id: "sched-test"
            adapter: "deterministic"
            schedule_mode: "24_5_ats"
        "#,
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.schedule_mode, "24_5_ats");
        assert_eq!(cfg.effective_schedule_mode(), ScheduleMode::Ats24_5);
        assert_eq!(cfg.risk_overrides.allow_extended_hours, None);

        let mut env = BTreeMap::new();
        env.insert("QUANTVIBE_SCHEDULE_MODE".into(), "legacy_16h".into());
        env.insert("QUANTVIBE_ALLOW_EXTENDED_HOURS".into(), "false".into());
        env.insert(
            "QUANTVIBE_SWARM_ISOLATION_POLICY".into(),
            "per_session_microvm".into(),
        );
        cfg.apply_env_map(&env).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.schedule_mode, "legacy_16h");
        assert_eq!(cfg.effective_schedule_mode(), ScheduleMode::Legacy16h);
        assert_eq!(cfg.risk_overrides.allow_extended_hours, Some(false));
        assert_eq!(
            cfg.swarm_isolation_policy.as_deref(),
            Some("per_session_microvm")
        );

        let bad = AgentConfig::parse_txtpb(r#"schedule_mode: "invalid_mode""#);
        assert!(bad.is_err());
    }
}
