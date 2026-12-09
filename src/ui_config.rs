//! Persistent non-secret Web UI configuration overrides, composable prompt modules,
//! and bounded run/fill history stored atomically at `0600` in the local state dir.
//!
//! Because Docker Compose mounts `agent_config.txtpb` read-only (`:ro`), all user
//! edits made in the local Web UI are stored in `ui_overrides_<scope>.json` (strictly
//! DLP-scanned to forbid secrets) and layered on top of the base config before each
//! trading cycle.

use crate::broker::BrokerFill;
use crate::config::{AdapterKind, AgentConfig, BrokerKind, ExecutionEnv, RiskOverrides, UploadPolicy};
use crate::dlp::{mask_sensitive_for_persistence, scan_json, DlpScanMode};
use crate::engine::CycleSummary;
use crate::state::{
    acquire_exclusive_lock, agent_state_scope, atomic_write_json_0600, default_state_dir,
    read_json_or_default, resolve_velocity_ledger_path, STATE_LOCK_TIMEOUT,
};
use crate::symbols::canonicalize_symbol;
use crate::templates::{compute_content_sha256, ParsedTemplate};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MAX_UI_RUN_HISTORY: usize = 30;
pub const MAX_UI_FILL_HISTORY: usize = 100;

/// Controls how the user's local agent composes its active strategy prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PromptMode {
    /// Start from the selected bundled strategy template, append enabled prompt
    /// modules, and optionally append custom instructions.
    #[default]
    BundledPlusModules,
    /// Replace the bundled prompt body completely with `custom_system_prompt`
    /// (plus any enabled prompt modules) — full user autonomy.
    CustomOverride,
}

impl PromptMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BundledPlusModules => "bundled_plus_modules",
            Self::CustomOverride => "custom_override",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bundled_plus_modules" | "bundled_plus_custom" | "bundled" | "default" => {
                Ok(Self::BundledPlusModules)
            }
            "custom_override" | "custom" => Ok(Self::CustomOverride),
            other => Err(format!(
                "unsupported prompt_mode `{other}`; expected bundled_plus_modules or custom_override"
            )),
        }
    }
}

/// Static catalog descriptor for a toggleable local prompt module.
#[derive(Debug, Clone, Serialize)]
pub struct PromptModuleSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub default_enabled: bool,
    pub prompt_markdown: &'static str,
}

pub const PROMPT_MODULES: &[PromptModuleSpec] = &[
    PromptModuleSpec {
        id: "stand_pat_discipline",
        name: "First-Class Stand-Pat Discipline",
        summary: "Emit orders: [] whenever existing holdings and sizing are optimal; never churn capital.",
        default_enabled: true,
        prompt_markdown: "- **First-Class Stand-Pat Discipline:** Emit `orders: []` whenever no new setup improves portfolio risk-adjusted return. Never trade merely to show activity.",
    },
    PromptModuleSpec {
        id: "dexter_grounding_strict",
        name: "Strict Dexter <= 1.0% Numerical Grounding",
        summary: "Require every cited numeric metric to match verified GroundTruthPacks within <= 1.0%.",
        default_enabled: true,
        prompt_markdown: "- **Strict Dexter Grounding:** Every metric in `cited_metrics` and `reviewed_investments` MUST match the fetched `GroundTruthPack` within `<= 1.0%` relative error. Omit unavailable figures rather than guessing.",
    },
    PromptModuleSpec {
        id: "limit_orders_only",
        name: "Limit & Stop-Limit Execution Only",
        summary: "Never emit MARKET or STOP-market orders; stay inside the configured limit price collar.",
        default_enabled: true,
        prompt_markdown: "- **Limit-Only Execution:** Emit strictly `LIMIT` or `STOP_LIMIT` orders aligned to valid market ticks within the configured price collar. Never propose `MARKET` or `STOP` orders.",
    },
    PromptModuleSpec {
        id: "defined_risk_exits",
        name: "Explicit Targets & Invalidation Stops",
        summary: "Document profit target and thesis invalidation stop level for every entry.",
        default_enabled: true,
        prompt_markdown: "- **Defined Risk & Exit Plan:** Every opening trade must specify a quantitative target price, invalidation stop level, and asymmetric risk/reward rationale.",
    },
    PromptModuleSpec {
        id: "tax_aware_long_term",
        name: "Low-Turnover Multi-Quarter Compounding",
        summary: "Prefer holding high-conviction compounders through short-term noise unless thesis breaks.",
        default_enabled: true,
        prompt_markdown: "- **Multi-Quarter Compounding Horizon:** Favor durable moat compounders and low portfolio turnover. Trim only on thesis deterioration, valuation excess, or concentration breaches.",
    },
    PromptModuleSpec {
        id: "macro_regime_overlay",
        name: "Macro Regime & Volatility Risk Scaling",
        summary: "Scale position sizing conservatively during elevated VIX or bear-trend stress regimes.",
        default_enabled: true,
        prompt_markdown: "- **Macro Regime Awareness:** Respect active VIX stress and market-cycle regime signals; tighten single-position sizing and preserve liquidity during drawdown regimes.",
    },
    PromptModuleSpec {
        id: "earnings_blackout_guard",
        name: "Earnings Blackout Guard (5 Sessions)",
        summary: "Avoid initiating new directional entries within 5 trading sessions of upcoming earnings.",
        default_enabled: false,
        prompt_markdown: "- **Earnings Blackout Guard:** Avoid opening new directional entries within 5 trading sessions of an upcoming earnings release unless explicitly structured as a defined-risk hedge.",
    },
];

pub fn default_enabled_prompt_modules() -> Vec<String> {
    PROMPT_MODULES
        .iter()
        .filter(|m| m.default_enabled)
        .map(|m| m.id.to_string())
        .collect()
}

pub fn valid_prompt_module_ids() -> Vec<&'static str> {
    PROMPT_MODULES.iter().map(|m| m.id).collect()
}

/// Non-secret local UI configuration overrides persisted at `0600`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UiConfigOverrides {
    #[serde(default = "default_ui_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub template_slug: Option<String>,
    #[serde(default)]
    pub prompt_mode: Option<PromptMode>,
    #[serde(default)]
    pub enabled_prompt_modules: Option<Vec<String>>,
    #[serde(default)]
    pub custom_system_prompt: Option<String>,
    #[serde(default)]
    pub adapter: Option<AdapterKind>,
    #[serde(default)]
    pub openai_base_url: Option<String>,
    #[serde(default)]
    pub openai_model: Option<String>,
    #[serde(default)]
    pub swarm_endpoint: Option<String>,
    #[serde(default)]
    pub swarm_harness: Option<String>,
    #[serde(default)]
    pub swarm_model: Option<String>,
    #[serde(default)]
    pub mcp_external_bind: Option<String>,
    #[serde(default)]
    pub broker: Option<BrokerKind>,
    #[serde(default)]
    pub trade_gateway_url: Option<String>,
    #[serde(default)]
    pub execution_env: Option<ExecutionEnv>,
    #[serde(default)]
    pub alpaca_paper: Option<bool>,
    #[serde(default)]
    pub confirm_live_trading: Option<bool>,
    #[serde(default)]
    pub interval_seconds: Option<u64>,
    #[serde(default)]
    pub symbols: Option<Vec<String>>,
    #[serde(default)]
    pub benchmark_symbol: Option<String>,
    #[serde(default)]
    pub upload_policy: Option<UploadPolicy>,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub manage_only_configured_symbols: Option<bool>,
    #[serde(default)]
    pub sync_all_account_fills: Option<bool>,
    #[serde(default)]
    pub schedule_mode: Option<String>,
    #[serde(default)]
    pub risk_overrides: Option<RiskOverrides>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub updated_at_utc: String,
}

fn default_ui_schema() -> u32 {
    1
}

/// Applies non-secret Web UI overrides onto a loaded `AgentConfig`.
pub fn apply_ui_overrides(cfg: &mut AgentConfig, ov: &UiConfigOverrides) {
    if let Some(ref slug) = ov.template_slug {
        let trimmed = slug.trim();
        if !trimmed.is_empty() {
            cfg.template_slug = trimmed.to_string();
        }
    }
    if let Some(mode) = ov.prompt_mode {
        cfg.prompt_mode = mode;
    }
    if let Some(ref mods) = ov.enabled_prompt_modules {
        let valid = valid_prompt_module_ids();
        cfg.enabled_prompt_modules = mods
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| valid.contains(&s.as_str()))
            .collect();
    }
    if let Some(ref prompt) = ov.custom_system_prompt {
        let trimmed = prompt.trim();
        cfg.custom_system_prompt = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(adapter) = ov.adapter {
        let prev = cfg.adapter;
        cfg.adapter = adapter;
        if prev == AdapterKind::Deterministic && adapter == AdapterKind::OpenAiCompatible {
            if cfg.openai_base_url.trim().is_empty() {
                cfg.openai_base_url = crate::config::DEFAULT_OPENAI_BASE_URL.to_string();
            }
            if cfg.openai_model.trim().is_empty() {
                cfg.openai_model = crate::config::DEFAULT_OPENAI_MODEL.to_string();
            }
        }
    }
    if let Some(ref url) = ov.openai_base_url {
        cfg.openai_base_url = url.trim().to_string();
    }
    if let Some(ref model) = ov.openai_model {
        cfg.openai_model = model.trim().to_string();
    }
    if let Some(ref ep) = ov.swarm_endpoint {
        let trimmed = ep.trim();
        cfg.swarm_endpoint = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(ref h) = ov.swarm_harness {
        let trimmed = h.trim();
        cfg.swarm_harness = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(ref m) = ov.swarm_model {
        let trimmed = m.trim();
        cfg.swarm_model = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(ref bind) = ov.mcp_external_bind {
        let trimmed = bind.trim();
        if !trimmed.is_empty() {
            cfg.mcp_external_bind = trimmed.to_string();
        }
    }
    if let Some(broker) = ov.broker {
        cfg.broker = Some(broker);
    }
    if let Some(ref gw_url) = ov.trade_gateway_url {
        let trimmed = gw_url.trim();
        cfg.trade_gateway_url = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(env) = ov.execution_env {
        cfg.execution_env = env;
    }
    if let Some(paper) = ov.alpaca_paper {
        cfg.alpaca_paper = paper;
    }
    if let Some(confirm) = ov.confirm_live_trading {
        cfg.confirm_live_trading = confirm;
    }
    if let Some(interval) = ov.interval_seconds {
        if interval > 0 {
            cfg.interval_seconds = interval;
        }
    }
    if let Some(ref syms) = ov.symbols {
        let mut clean = Vec::new();
        for s in syms {
            let canon = canonicalize_symbol(s);
            if !canon.is_empty() && !clean.contains(&canon) {
                clean.push(canon);
            }
        }
        cfg.symbols = clean;
    }
    if let Some(ref bench) = ov.benchmark_symbol {
        let canon = canonicalize_symbol(bench);
        if !canon.is_empty() {
            cfg.benchmark_symbol = canon;
        }
    }
    if let Some(policy) = ov.upload_policy {
        cfg.upload_policy = policy;
    }
    if let Some(ref api_url) = ov.api_base_url {
        let trimmed = api_url.trim();
        if !trimmed.is_empty() {
            cfg.api_base_url = trimmed.to_string();
        }
    }
    if let Some(manage_only) = ov.manage_only_configured_symbols {
        cfg.manage_only_configured_symbols = manage_only;
    }
    if let Some(sync_all) = ov.sync_all_account_fills {
        cfg.sync_all_account_fills = sync_all;
    }
    if let Some(ref mode_raw) = ov.schedule_mode {
        if let Ok(parsed) = crate::permission::ScheduleMode::parse(mode_raw) {
            cfg.schedule_mode = parsed.as_str().to_string();
        }
    }
    if let Some(ref risk_ov) = ov.risk_overrides {
        merge_risk_overrides(&mut cfg.risk_overrides, risk_ov);
    }
}

fn merge_risk_overrides(dst: &mut RiskOverrides, src: &RiskOverrides) {
    if src.max_single_position_pct.is_some() {
        dst.max_single_position_pct = src.max_single_position_pct;
    }
    if src.max_options_allocation_pct.is_some() {
        dst.max_options_allocation_pct = src.max_options_allocation_pct;
    }
    if src.max_orders_per_cycle.is_some() {
        dst.max_orders_per_cycle = src.max_orders_per_cycle;
    }
    if src.allow_market_orders.is_some() {
        dst.allow_market_orders = src.allow_market_orders;
    }
    if src.allow_stop_market_orders.is_some() {
        dst.allow_stop_market_orders = src.allow_stop_market_orders;
    }
    if src.allow_options.is_some() {
        dst.allow_options = src.allow_options;
    }
    if src.allow_short.is_some() {
        dst.allow_short = src.allow_short;
    }
    if src.allow_short_options.is_some() {
        dst.allow_short_options = src.allow_short_options;
    }
    if src.allow_margin.is_some() {
        dst.allow_margin = src.allow_margin;
    }
    if src.max_gross_leverage.is_some() {
        dst.max_gross_leverage = src.max_gross_leverage;
    }
    if src.max_limit_collar_pct.is_some() {
        dst.max_limit_collar_pct = src.max_limit_collar_pct;
    }
    if src.max_order_notional_usd.is_some() {
        dst.max_order_notional_usd = src.max_order_notional_usd;
    }
    if src.max_daily_drawdown_pct.is_some() {
        dst.max_daily_drawdown_pct = src.max_daily_drawdown_pct;
    }
    if src.max_orders_per_day.is_some() {
        dst.max_orders_per_day = src.max_orders_per_day;
    }
    if src.max_daily_gross_notional_usd.is_some() {
        dst.max_daily_gross_notional_usd = src.max_daily_gross_notional_usd;
    }
    if src.allow_extended_hours.is_some() {
        dst.allow_extended_hours = src.allow_extended_hours;
    }
    if src.require_bracket_on_entry.is_some() {
        dst.require_bracket_on_entry = src.require_bracket_on_entry;
    }
    if src.auto_place_exit_orders.is_some() {
        dst.auto_place_exit_orders = src.auto_place_exit_orders;
    }
    if src.wash_sale_policy.is_some() {
        dst.wash_sale_policy = src.wash_sale_policy;
    }
    if src.allow_off_hours_paper_orders.is_some() {
        dst.allow_off_hours_paper_orders = src.allow_off_hours_paper_orders;
    }
    if src.enforce_pdt_guard.is_some() {
        dst.enforce_pdt_guard = src.enforce_pdt_guard;
    }
    if src.max_quote_age_seconds.is_some() {
        dst.max_quote_age_seconds = src.max_quote_age_seconds;
    }
    if src.max_quote_spread_pct.is_some() {
        dst.max_quote_spread_pct = src.max_quote_spread_pct;
    }
}

/// Composes the final local strategy template by applying the user's enabled
/// prompt modules and optional custom system prompt override.
/// When no custom prompt or non-default modules are configured, returns
/// `base_template` completely unchanged (preserving original `content_sha256`).
pub fn compose_effective_template(
    mut base_template: ParsedTemplate,
    cfg: &AgentConfig,
) -> ParsedTemplate {
    let custom_prompt = cfg
        .custom_system_prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_custom_modules = !cfg.enabled_prompt_modules.is_empty();
    let uses_custom_override = cfg.prompt_mode == PromptMode::CustomOverride && custom_prompt.is_some();

    if !uses_custom_override && custom_prompt.is_none() && !has_custom_modules {
        return base_template;
    }

    let mut sections: Vec<String> = Vec::new();
    if uses_custom_override {
        sections.push(custom_prompt.unwrap_or_default().to_string());
    } else {
        sections.push(base_template.body_markdown.clone());
        if let Some(extra) = custom_prompt {
            sections.push(format!("## User Custom Strategy Instructions\n\n{extra}"));
        }
    }

    if has_custom_modules {
        let mut mod_lines = Vec::new();
        for spec in PROMPT_MODULES {
            if cfg
                .enabled_prompt_modules
                .iter()
                .any(|id| id.eq_ignore_ascii_case(spec.id))
            {
                mod_lines.push(spec.prompt_markdown);
            }
        }
        if !mod_lines.is_empty() {
            sections.push(format!(
                "## Enabled Local Prompt Modules\n\n{}",
                mod_lines.join("\n")
            ));
        }
    }

    let composed_body = sections.join("\n\n");
    base_template.body_markdown = composed_body.clone();
    base_template.raw_markdown = composed_body;
    base_template.content_sha256 = compute_content_sha256(&base_template.raw_markdown);
    base_template
}

pub fn resolve_ui_overrides_path(base_cfg: &AgentConfig) -> PathBuf {
    let scope = agent_state_scope(&base_cfg.agent_id, ExecutionEnv::Paper);
    let stem = format!("ui_overrides_{scope}.json");
    if let Some(dir) = default_state_dir() {
        return dir.join(stem);
    }
    PathBuf::from(format!("./.quant-agent-{stem}"))
}

pub fn resolve_ui_history_path(cfg: &AgentConfig) -> PathBuf {
    let scope = agent_state_scope(&cfg.agent_id, cfg.execution_env);
    let ledger = resolve_velocity_ledger_path(cfg);
    match ledger.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(format!("ui_history_{scope}.json")),
        None => PathBuf::from(format!("ui_history_{scope}.json")),
    }
}

#[derive(Debug, Clone)]
pub struct UiOverridesStore {
    path: PathBuf,
}

impl UiOverridesStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(base_cfg: &AgentConfig) -> Self {
        Self::new(resolve_ui_overrides_path(base_cfg))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> std::io::Result<UiConfigOverrides> {
        read_json_or_default(&self.path)
    }

    pub fn save(&self, overrides: &UiConfigOverrides) -> Result<(), String> {
        // Hard secret-hygiene check: refuse to store any secret pattern in non-secret UI overrides!
        let report = scan_json(overrides, DlpScanMode::ConfigFile)
            .map_err(|e| format!("failed to serialize UI overrides: {e}"))?;
        if !report.passed {
            return Err(format!(
                "refused to save UI overrides: detected {} potential secret pattern(s); store API keys exclusively in the Write-Only API Key Vault",
                report.violations.len()
            ));
        }
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)
            .map_err(|e| format!("failed to lock UI overrides file: {e}"))?;
        let mut copy = overrides.clone();
        copy.updated_at_utc = Utc::now().to_rfc3339();
        atomic_write_json_0600(&self.path, &copy)
            .map_err(|e| format!("failed to persist UI overrides: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiReviewedSymbol {
    pub symbol: String,
    pub verdict: String,
    pub outcome: String,
    pub conviction: i32,
    pub spot_price: Option<f64>,
    pub decision_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiRunRecord {
    pub run_id: String,
    pub completed_at_utc: String,
    pub template_slug: String,
    pub adapter: String,
    pub broker: String,
    pub dry_run: bool,
    pub orders_proposed: usize,
    pub orders_approved: usize,
    pub orders_pending: usize,
    pub orders_pending_approval: usize,
    pub orders_rejected: usize,
    pub fills_executed: usize,
    pub delayed_fills_synced: usize,
    pub dexter_passed: bool,
    pub grounding_score: f64,
    pub max_rel_error_pct: f64,
    pub checked_metrics: usize,
    pub equity_nav: f64,
    pub cash: f64,
    pub realized_pnl: f64,
    pub unrealized_pnl: f64,
    pub invested_pct: f64,
    pub cash_pct: f64,
    pub posture: String,
    pub telemetry_pushed: bool,
    #[serde(default)]
    pub telemetry_errors: Vec<String>,
    #[serde(default)]
    pub subscription_warnings: Vec<String>,
    #[serde(default)]
    pub reviewed_symbols: Vec<UiReviewedSymbol>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiFillRecord {
    pub client_fill_id: String,
    pub broker_order_ref: String,
    pub symbol: String,
    pub side: String,
    pub order_type: String,
    pub quantity: f64,
    pub fill_price: f64,
    pub notional: f64,
    pub realized_pnl: f64,
    pub executed_at_utc: String,
    #[serde(default)]
    pub rationale: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UiHistoryFile {
    #[serde(default = "default_ui_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub recent_runs: Vec<UiRunRecord>,
    #[serde(default)]
    pub recent_fills: Vec<UiFillRecord>,
    #[serde(default)]
    pub updated_at_utc: String,
}

#[derive(Debug, Clone)]
pub struct UiHistoryStore {
    path: PathBuf,
}

impl UiHistoryStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(cfg: &AgentConfig) -> Self {
        Self::new(resolve_ui_history_path(cfg))
    }

    pub fn load(&self) -> UiHistoryFile {
        read_json_or_default(&self.path).unwrap_or_default()
    }

    pub fn record_cycle(
        &self,
        summary: &CycleSummary,
        extra_synced_fills: &[BrokerFill],
        invested_pct: f64,
        cash_pct: f64,
        posture: &str,
        reviewed_symbols: Vec<UiReviewedSymbol>,
    ) {
        let Ok(_guard) = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT) else {
            return;
        };
        let mut history = self.load();
        let rec = UiRunRecord {
            run_id: summary.run_id.clone(),
            completed_at_utc: Utc::now().to_rfc3339(),
            template_slug: summary.template_slug.clone(),
            adapter: summary.adapter.clone(),
            broker: summary.broker.clone(),
            dry_run: summary.dry_run,
            orders_proposed: summary.orders_proposed,
            orders_approved: summary.orders_approved,
            orders_pending: summary.orders_pending,
            orders_pending_approval: summary.orders_pending_approval.len(),
            orders_rejected: summary.orders_rejected.len(),
            fills_executed: summary.fills_executed.len(),
            delayed_fills_synced: summary.delayed_fills_synced,
            dexter_passed: summary.dexter_report.passed,
            grounding_score: summary.dexter_report.grounding_score,
            max_rel_error_pct: summary.dexter_report.max_rel_error_pct,
            checked_metrics: summary.dexter_report.checked_count,
            equity_nav: summary.post_trade_snapshot.equity_nav.to_f64(),
            cash: summary.post_trade_snapshot.cash.to_f64(),
            realized_pnl: summary.post_trade_snapshot.realized_pnl.to_f64(),
            unrealized_pnl: summary.post_trade_snapshot.unrealized_pnl.to_f64(),
            invested_pct,
            cash_pct,
            posture: posture.to_string(),
            telemetry_pushed: summary.telemetry_pushed,
            telemetry_errors: summary
                .telemetry_errors
                .iter()
                .map(|e| mask_sensitive_for_persistence(e, &[]))
                .collect(),
            subscription_warnings: summary
                .subscription_warnings
                .iter()
                .map(|w| mask_sensitive_for_persistence(w, &[]))
                .collect(),
            reviewed_symbols: reviewed_symbols
                .into_iter()
                .take(20)
                .map(|mut r| {
                    r.decision_reason = mask_sensitive_for_persistence(&r.decision_reason, &[]);
                    r
                })
                .collect(),
        };
        history.recent_runs.insert(0, rec);
        history.recent_runs.truncate(MAX_UI_RUN_HISTORY);

        for fill in summary
            .fills_executed
            .iter()
            .chain(extra_synced_fills.iter())
        {
            if history
                .recent_fills
                .iter()
                .any(|f| f.client_fill_id == fill.client_fill_id)
            {
                continue;
            }
            history.recent_fills.insert(
                0,
                UiFillRecord {
                    client_fill_id: fill.client_fill_id.clone(),
                    broker_order_ref: fill.broker_order_ref.clone(),
                    symbol: fill.symbol.clone(),
                    side: fill.side.as_wire_str().to_string(),
                    order_type: fill.order_type.as_wire_str().to_string(),
                    quantity: fill.quantity.to_f64(),
                    fill_price: fill.fill_price.to_f64(),
                    notional: fill.notional.to_f64(),
                    realized_pnl: fill.realized_pnl.to_f64(),
                    executed_at_utc: fill.executed_at_utc.clone(),
                    rationale: mask_sensitive_for_persistence(fill.rationale.trim(), &[]),
                },
            );
        }
        history.recent_fills.truncate(MAX_UI_FILL_HISTORY);
        history.updated_at_utc = Utc::now().to_rfc3339();
        let _ = atomic_write_json_0600(&self.path, &history);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates::get_bundled_template;

    #[test]
    fn ui_overrides_reject_secret_patterns_and_compose_custom_prompts() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiOverridesStore::new(dir.path().join("ui_overrides.json"));

        let dirty = UiConfigOverrides {
            custom_system_prompt: Some("Use sk-proj-CanaryLeak12345678901234567890".into()),
            ..Default::default()
        };
        assert!(store.save(&dirty).is_err());

        let clean = UiConfigOverrides {
            template_slug: Some("system-long-term-player".into()),
            prompt_mode: Some(PromptMode::BundledPlusModules),
            enabled_prompt_modules: Some(vec![
                "stand_pat_discipline".into(),
                "earnings_blackout_guard".into(),
            ]),
            custom_system_prompt: Some("Prefer wide-moat compounders with ROIC > 20%.".into()),
            symbols: Some(vec!["brk-b".into(), "NVDA".into()]),
            ..Default::default()
        };
        store.save(&clean).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.template_slug.as_deref(), Some("system-long-term-player"));

        let mut cfg = AgentConfig::default();
        apply_ui_overrides(&mut cfg, &loaded);
        assert_eq!(cfg.symbols, vec!["BRK.B", "NVDA"]);

        let base = get_bundled_template("system-long-term-player").unwrap();
        let composed = compose_effective_template(base.clone(), &cfg);
        assert!(composed.body_markdown.contains("Long-Term Compounder"));
        assert!(composed.body_markdown.contains("Prefer wide-moat compounders"));
        assert!(composed.body_markdown.contains("Earnings Blackout Guard"));
        assert_ne!(composed.content_sha256, base.content_sha256);

        // CustomOverride mode replaces bundled body completely
        cfg.prompt_mode = PromptMode::CustomOverride;
        let replaced = compose_effective_template(base, &cfg);
        assert!(!replaced.body_markdown.contains("Long-Term Compounder"));
        assert!(replaced.body_markdown.contains("Prefer wide-moat compounders"));
    }

    #[test]
    fn ui_fill_record_deserializes_without_rationale_for_backwards_compat() {
        let raw = r#"{
            "client_fill_id": "alpaca-ord-1",
            "broker_order_ref": "ord-1",
            "symbol": "BRK.B",
            "side": "BUY",
            "order_type": "LIMIT",
            "quantity": 2.0,
            "fill_price": 480.0,
            "notional": 960.0,
            "realized_pnl": 0.0,
            "executed_at_utc": "2026-04-17T18:30:00Z"
        }"#;
        let rec: UiFillRecord = serde_json::from_str(raw).unwrap();
        assert_eq!(rec.symbol, "BRK.B");
        assert!(rec.rationale.is_empty());
    }
}
