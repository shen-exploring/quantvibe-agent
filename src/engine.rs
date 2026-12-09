use crate::adapters::agent_swarm::{AgentSwarmAdapter, SwarmAdapterMode, SwarmIsolationPolicy};
use crate::adapters::codex::CodexCliAdapter;
use crate::adapters::deterministic::DeterministicAdapter;
use crate::adapters::mcp_external::McpExternalAdapter;
use crate::adapters::openai::OpenAiCompatibleAdapter;
use crate::adapters::{
    AdapterDecision, AdapterError, CycleContext, DecisionAdapter, MarketSessionContext,
    OrderAdjustment,
};
use crate::approvals::{
    is_definitive_broker_rejection, notify_pending_approval_webhook, today_et_session_start_utc,
    ApprovalError, ApprovalMetadata, ApprovalQueue, PendingApprovalRecord,
};
use crate::broker::alpaca::{parse_occ_option_symbol_full, AlpacaBroker};
use crate::broker::gateway::TradeGatewayBroker;
use crate::broker::paper_sim::PaperSimBroker;
use crate::broker::{
    AssetSpec, Broker, BrokerError, BrokerFill, DailyOrderStats, LiveQuote, MarketClock,
    OpenOrder, OrderSubmission, ReplaceOrderRequest,
};
use crate::config::{AdapterKind, AgentConfig, BrokerKind, ConfigError, ExecutionEnv};
use crate::decimal::{DecimalError, DecimalValue, FixedDecimal};
use crate::dexter::{
    filter_cited_metrics, verify_execution_grounding, verify_grounding, DexterReport,
};
use crate::dlp::{redact_secrets, scan_json, scan_text, DlpScanMode, DlpScanReport};
use crate::exit_manager::{
    build_exit_order_intent, deterministic_exit_client_order_id, ExitOrderManager,
    OrderFillCallbackEvent, UnprotectedHolding,
};
use crate::permission::{
    build_order_permission_input, build_permission_prompt_summary, build_sector_by_symbol,
    clamp_retry_conviction, compute_sliding_window_totals, evaluate_permission,
    extract_market_regime_and_vix, extract_symbol_sector_industry,
    infer_us_market_session_with_mode, ledger_required_for_effect,
    resolve_effective_schedule_mode, velocity_ledger_enforced, MarketSession,
    PermissionFeedback, PermissionInputContext, PermissionOutcome, PermissionRiskEffect,
    PermissionSide, PermissionVerdict, ProFormaBook, TurboModeKind, VelocityEntry, VelocityLedger,
};
use crate::quantvibe_client::{
    compute_intent_commit_sha256, QuantVibeClient, QuantVibeClientError, MAX_FILLS_PER_BATCH,
};
use crate::risk::{
    compute_order_exposure_notional, evaluate_order_batch_with_context, required_price_tick,
    AccountSnapshot, AssetType, OrderClass, OrderIntent, OrderSide, OrderType, RejectedOrder,
    RiskEvalContext, RiskPolicy,
};
use crate::secrets::{SecretKeyName, SecretStore};
use crate::state::{
    candidate_sentinel_paths, classify_fill_outcome, AgentRuntimeState, PendingExitPlan,
    PendingExitPlanStatus, PendingOrderRecord, RuntimeStateStore,
};
use crate::symbols::{canonicalize_symbol, split_cited_metric_key, symbols_equal};
use crate::templates::{
    get_bundled_template, parse_template_markdown, ParsedTemplate, TemplateError,
    TemplateRiskProfile,
};
use crate::ui_config::{compose_effective_template, UiHistoryStore, UiReviewedSymbol};
use crate::wire::{
    format_occ_option_symbol, GroundTruthPackProto, HydratedOptionChain, HydratedOptionContract,
    StrategyTemplateVersionProto, SyncedAgentConfigSnapshot, SyncedNotificationsWire,
    SyncedRiskPolicyWire, TelemetryConfigSyncRequest, TelemetryFillProto,
    TelemetryFillsBatchRequest, TelemetryIntentCommitRequest, TelemetryPositionProto,
    TelemetryRunRequest, TelemetrySnapshotRequest,
};
use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::America::New_York;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("template error: {0}")]
    Template(#[from] TemplateError),
    #[error("decimal conversion error: {0}")]
    Decimal(#[from] DecimalError),
    #[error("broker error: {0}")]
    Broker(#[from] BrokerError),
    #[error("adapter error: {0}")]
    Adapter(#[from] AdapterError),
    #[error("QuantVibe client error: {0}")]
    Client(#[from] QuantVibeClientError),
    #[error("approval queue error: {0}")]
    Approval(#[from] ApprovalError),
    #[error("simulated broker telemetry blocked for non-loopback endpoint: {0}")]
    SimulatedTelemetryBlocked(String),
    #[error("pre-flight DLP check blocked telemetry push ({} violation(s))", .0.violations.len())]
    DlpBlocked(DlpScanReport),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CycleOptions {
    pub dry_run: bool,
    pub no_telemetry: bool,
    pub allow_live: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionAdaptationAttempt {
    pub initial_orders: Vec<OrderIntent>,
    pub feedback: Vec<PermissionFeedback>,
    pub adapted_orders: Vec<OrderIntent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CycleSummary {
    pub run_id: String,
    pub agent_id: String,
    pub template_slug: String,
    pub template_version: String,
    pub template_sha256: String,
    pub adapter: String,
    pub broker: String,
    pub dry_run: bool,
    pub telemetry_pushed: bool,
    pub intent_commit_id: Option<String>,
    pub intent_commit_ids: Vec<String>,
    pub orders_proposed: usize,
    pub orders_approved: usize,
    pub orders_cancelled: usize,
    pub orders_skipped_duplicate: usize,
    #[serde(default)]
    pub orders_adjusted: usize,
    pub orders_pending: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprotected_holdings: Vec<UnprotectedHolding>,
    pub orders_pending_approval: Vec<PendingApprovalRecord>,
    pub orders_rejected: Vec<RejectedOrder>,
    pub permission_feedback: Vec<PermissionFeedback>,
    pub permission_verdicts: Vec<PermissionVerdict>,
    pub permission_adaptation_attempts: Vec<PermissionAdaptationAttempt>,
    pub fills_executed: Vec<BrokerFill>,
    pub delayed_fills_synced: usize,
    /// Redacted, non-fatal post-execution telemetry failures (never abort the cycle).
    pub telemetry_errors: Vec<String>,
    /// Non-fatal HTTP 402 QuantVibe Intel subscription warnings (surfaced with pack_id and upgrade_url).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscription_warnings: Vec<String>,
    pub dexter_report: DexterReport,
    pub post_trade_snapshot: AccountSnapshot,
}

/// Deterministic agent-scoped `client_order_id` prefix (`qv-{sha256(agent_id)[..8]}-`, 12 chars).
pub fn agent_order_id_prefix(agent_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(agent_id.trim().as_bytes());
    let digest = hex::encode(h.finalize());
    format!("qv-{}-", &digest[..8])
}

/// Computes a deterministic, agent-scoped, Alpaca-compliant (`<= 48` chars; exact 32 chars)
/// `client_order_id`: `qv-{sha256(agent_id)[..8]}-{det_hash20}`.
/// Deterministic per `(agent_id, cycle_id, order_index, symbol, side, order_type, qty, limit, stop)`
/// so HTTP retries / timeout recoveries via `by_client_order_id` remain strictly idempotent.
pub fn compute_agent_client_order_id(
    agent_id: &str,
    cycle_id: &str,
    order_index: usize,
    order: &OrderIntent,
) -> String {
    let prefix = agent_order_id_prefix(agent_id);
    let mut preimage = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        agent_id.trim(),
        cycle_id.trim(),
        order_index,
        canonicalize_symbol(&order.symbol),
        order.side.as_wire_str(),
        order.order_type.as_wire_str(),
        order.quantity,
        order
            .limit_price
            .map(|p| p.to_string())
            .unwrap_or_default(),
        order.stop_price.map(|p| p.to_string()).unwrap_or_default(),
    );
    if order.order_class.is_some()
        || order.take_profit_price.is_some()
        || order.stop_loss_price.is_some()
        || order.stop_loss_limit_price.is_some()
    {
        preimage.push_str(&format!(
            "|{}|{}|{}|{}",
            order
                .order_class
                .map(crate::risk::OrderClass::as_wire_str)
                .unwrap_or(""),
            order
                .take_profit_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
            order
                .stop_loss_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
            order
                .stop_loss_limit_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
        ));
    }
    let mut h = Sha256::new();
    h.update(preimage.as_bytes());
    let digest = hex::encode(h.finalize());
    format!("{prefix}{}", &digest[..20])
}

fn env_is_truthy(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        )
    })
}

/// Public truthiness check for boolean environment flags (`true`/`1`/`yes`/`on`).
pub fn env_flag_is_truthy(key: &str) -> bool {
    env_is_truthy(key)
}

/// Builds a strictly non-secret, canonical configuration snapshot of the local AI trader for
/// one-way telemetry sync to QuantVibe Cloud UI.
///
/// Broker credentials, LLM API keys, gateway tokens, webhook URLs, and local filesystem paths
/// are structurally excluded from this payload.
pub fn build_synced_config_snapshot(
    config: &AgentConfig,
    paused: bool,
    kill_switch_active: bool,
    strict_swarm_only: bool,
    config_updated_at_utc: Option<&str>,
) -> SyncedAgentConfigSnapshot {
    let template_slug = config.normalized_template_slug();
    let tpl_profile = get_bundled_template(&template_slug)
        .map(|t| t.risk_profile)
        .unwrap_or_default();
    let policy = RiskPolicy::from_template_and_overrides(&tpl_profile, &config.risk_overrides)
        .unwrap_or_default();

    let adapter_str = match config.adapter {
        AdapterKind::Deterministic => "deterministic",
        AdapterKind::OpenAiCompatible => {
            if strict_swarm_only {
                "agent_acp"
            } else {
                "openai_compatible"
            }
        }
        AdapterKind::AgentCodex | AdapterKind::CodexCli => "agent_codex",
        AdapterKind::AgentAcp | AdapterKind::McpExternal => "agent_acp",
        AdapterKind::AgentSwarm => "agent_swarm",
    };

    let harness_str = match config.adapter {
        AdapterKind::Deterministic => "deterministic".to_string(),
        AdapterKind::OpenAiCompatible if !strict_swarm_only => "openai_compatible".to_string(),
        AdapterKind::CodexCli => "codex".to_string(),
        AdapterKind::McpExternal => "acp".to_string(),
        _ => config
            .effective_swarm_harness()
            .map(|h| h.as_str().to_string())
            .unwrap_or_else(|_| "auto".to_string()),
    };

    let model_str = match config.adapter {
        AdapterKind::Deterministic => String::new(),
        AdapterKind::OpenAiCompatible if !strict_swarm_only => config.openai_model.trim().to_string(),
        _ => config.effective_swarm_model().unwrap_or_default(),
    };

    let broker_str = match config.broker {
        Some(BrokerKind::TradeGateway) | None => "trade_gateway",
        Some(BrokerKind::Alpaca) => "alpaca",
        Some(BrokerKind::PaperSim) => "paper_sim",
    };

    let autonomy_mode = match (config.execution_env, config.permission_policy.as_ref()) {
        (ExecutionEnv::Paper, _) => "PAPER_AUTONOMOUS",
        (ExecutionEnv::Live, Some(pol))
            if pol.turbo_mode.mode == TurboModeKind::Full && pol.turbo_mode.confirm_full_turbo =>
        {
            "FULL_AGENT_CONTROL"
        }
        (ExecutionEnv::Live, Some(pol)) if pol.turbo_mode.mode == TurboModeKind::Limited => {
            "LIMITED_TURBO"
        }
        (ExecutionEnv::Live, _) => "HUMAN_REVIEW",
    };

    let mut symbols: Vec<String> = config
        .symbols
        .iter()
        .map(|s| canonicalize_symbol(s))
        .filter(|s| !s.is_empty())
        .collect();
    symbols.sort();
    symbols.dedup();

    let mut modules = config.enabled_prompt_modules.clone();
    modules.sort();
    modules.dedup();

    let custom_prompt = config
        .custom_system_prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(16_000).collect::<String>());

    let risk_policy = SyncedRiskPolicyWire {
        max_single_position_pct: policy.max_single_position_pct.to_f64(),
        max_options_allocation_pct: policy.max_options_allocation_pct.to_f64(),
        max_order_notional_usd: policy.max_order_notional_usd.map(|d| d.to_f64()),
        max_daily_drawdown_pct: policy.max_daily_drawdown_pct.to_f64(),
        max_daily_gross_notional_usd: policy.max_daily_gross_notional_usd.map(|d| d.to_f64()),
        max_orders_per_cycle: policy.max_orders_per_cycle,
        max_orders_per_day: policy.max_orders_per_day,
        max_limit_collar_pct: policy.max_limit_collar_pct.to_f64(),
        max_gross_leverage: policy.max_gross_leverage.to_f64(),
        allow_options: policy.allow_options,
        allow_short: policy.allow_short,
        allow_short_options: policy.allow_short_options,
        allow_margin: policy.allow_margin,
        allow_market_orders: policy.allow_market_orders,
        allow_stop_market_orders: policy.allow_stop_market_orders,
        allow_extended_hours: policy.allow_extended_hours,
        enforce_pdt_guard: policy.enforce_pdt_guard,
        require_bracket_on_entry: policy.require_bracket_on_entry,
        auto_place_exit_orders: policy.auto_place_exit_orders,
        wash_sale_policy: policy.wash_sale_policy.as_str().to_string(),
    };

    let notifications = SyncedNotificationsWire {
        notify_hub_configured: crate::notify::NotifyHubConfig::from_env().is_some(),
        bark_configured: crate::notify::BarkConfig::from_env().is_some(),
    };

    let mut snap = SyncedAgentConfigSnapshot {
        schema_version: 1,
        agent_id: config.agent_id.clone(),
        execution_env: config.execution_env.as_str().to_ascii_lowercase(),
        autonomy_mode: autonomy_mode.to_string(),
        adapter: adapter_str.to_string(),
        harness: harness_str,
        model: model_str,
        broker: broker_str.to_string(),
        template_slug,
        prompt_mode: config.prompt_mode.as_str().to_string(),
        enabled_prompt_modules: modules,
        custom_system_prompt: custom_prompt,
        interval_seconds: config.interval_seconds,
        exit_monitor_interval_secs: config.exit_monitor_interval_secs,
        schedule_mode: config.effective_schedule_mode().as_str().to_string(),
        symbols,
        benchmark_symbol: canonicalize_symbol(&config.benchmark_symbol),
        manage_only_configured_symbols: config.manage_only_configured_symbols,
        sync_all_account_fills: config.sync_all_account_fills,
        push_telemetry: config.push_telemetry,
        commit_intents: config.commit_intents,
        upload_policy: config.upload_policy.as_str().to_string(),
        paused,
        kill_switch_active,
        strict_swarm_only,
        notifications,
        risk_policy,
        config_updated_at_utc: String::new(),
        config_sha256: String::new(),
    };

    // Deterministic SHA-256 over canonical fields (excluding timestamps/sha itself).
    if let Ok(canonical) = serde_json::to_vec(&snap) {
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        snap.config_sha256 = hex::encode(hasher.finalize());
    }
    snap.config_updated_at_utc = config_updated_at_utc
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    snap
}

pub fn build_config_sync_request(
    config: &AgentConfig,
    paused: bool,
    kill_switch_active: bool,
    strict_swarm_only: bool,
    config_updated_at_utc: Option<&str>,
    source: &str,
) -> TelemetryConfigSyncRequest {
    let now = Utc::now();
    let synced_at_utc = now.to_rfc3339();
    let snap = build_synced_config_snapshot(
        config,
        paused,
        kill_switch_active,
        strict_swarm_only,
        config_updated_at_utc,
    );
    let sha_short: String = snap.config_sha256.chars().take(16).collect();
    let idempotency_key = format!(
        "cfg-{}-{}-{}",
        sha_short,
        now.timestamp_millis(),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    TelemetryConfigSyncRequest {
        agent_id: config.agent_id.clone(),
        idempotency_key,
        source: source.trim().to_string(),
        synced_at_utc,
        config: snap,
    }
}

/// Checks dynamic local kill-switch state (P0-11): `QUANTVIBE_KILL_SWITCH=true` OR
/// presence of configured `kill_switch_file` / `QUANTVIBE_KILL_SWITCH_FILE` / scoped default.
pub fn is_kill_switch_active(config: &AgentConfig) -> bool {
    if env_is_truthy("QUANTVIBE_KILL_SWITCH") {
        return true;
    }
    candidate_sentinel_paths(
        config,
        config.kill_switch_file.as_deref(),
        "QUANTVIBE_KILL_SWITCH_FILE",
        "kill_switch",
    )
    .into_iter()
    .any(|p| p.exists())
}

/// Checks 0ms local Turbo revocation state: `QUANTVIBE_TURBO_REVOKED=true` OR presence of
/// `config.turbo_revoke_file` / `QUANTVIBE_TURBO_REVOKE_FILE` / scoped default.
pub fn is_turbo_revoked(config: &AgentConfig) -> bool {
    if env_is_truthy("QUANTVIBE_TURBO_REVOKED") {
        return true;
    }
    candidate_sentinel_paths(
        config,
        config.turbo_revoke_file.as_deref(),
        "QUANTVIBE_TURBO_REVOKE_FILE",
        "turbo_revoked",
    )
    .into_iter()
    .any(|p| p.exists())
}

/// Single shared velocity-ledger path resolver (engine + approvals + CLI).
pub use crate::state::resolve_velocity_ledger_path;

/// Clamps a remote template's `TemplateRiskProfile` against a local/bundled baseline so remote
/// template fetches can NEVER silently loosen risk bounds (P1-5).
pub fn clamp_remote_risk_profile(
    remote: &TemplateRiskProfile,
    baseline: &TemplateRiskProfile,
) -> TemplateRiskProfile {
    TemplateRiskProfile {
        allow_options: remote.allow_options && baseline.allow_options,
        allow_short: remote.allow_short && baseline.allow_short,
        max_single_position_pct: remote
            .max_single_position_pct
            .min(baseline.max_single_position_pct),
        max_options_allocation_pct: remote
            .max_options_allocation_pct
            .min(baseline.max_options_allocation_pct),
        max_orders_per_cycle: remote
            .max_orders_per_cycle
            .min(baseline.max_orders_per_cycle),
        allow_market_orders: remote.allow_market_orders && baseline.allow_market_orders,
        allow_stop_market_orders: remote.allow_stop_market_orders
            && baseline.allow_stop_market_orders,
        max_limit_collar_pct: remote
            .max_limit_collar_pct
            .min(baseline.max_limit_collar_pct),
        allow_extended_hours: remote.allow_extended_hours && baseline.allow_extended_hours,
        require_bracket_on_entry: remote.require_bracket_on_entry
            || baseline.require_bracket_on_entry,
        auto_place_exit_orders: remote.auto_place_exit_orders
            || baseline.auto_place_exit_orders,
        wash_sale_policy: remote.wash_sale_policy.stricter(baseline.wash_sale_policy),
    }
}

pub fn build_broker_from_config(
    config: &AgentConfig,
    opts: CycleOptions,
) -> Result<Box<dyn Broker>, BrokerError> {
    build_broker_from_config_with_secrets(config, opts, &SecretStore::default_store())
}

pub fn build_broker_from_config_with_secrets(
    config: &AgentConfig,
    opts: CycleOptions,
    secret_store: &SecretStore,
) -> Result<Box<dyn Broker>, BrokerError> {
    // Broker API keys (`ALPACA_*`) are NEVER stored in quant-agent's local vault;
    // env fallback exists strictly for legacy CLI/unit tests when not in strict gateway mode.
    let strict_gateway_only = env_is_truthy("QUANTVIBE_STRICT_GATEWAY_ONLY");
    let alpaca_key = std::env::var("ALPACA_API_KEY").unwrap_or_default();
    let alpaca_secret = std::env::var("ALPACA_SECRET_KEY").unwrap_or_default();
    let has_alpaca_key = !alpaca_key.trim().is_empty();
    let has_alpaca_secret = !alpaca_secret.trim().is_empty();
    let has_alpaca_creds = has_alpaca_key && has_alpaca_secret;
    let base_override = std::env::var("ALPACA_BASE_URL").ok();
    let confirm_live =
        config.confirm_live_trading || env_is_truthy("QUANTVIBE_CONFIRM_LIVE_TRADING");

    let gateway_url = config
        .trade_gateway_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("TRADE_GATEWAY_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            std::env::var("QUANTVIBE_TRADE_GATEWAY_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let gateway_token = secret_store.resolve_runtime_secret(SecretKeyName::TradeGatewayToken);

    let wants_gateway = config.broker == Some(BrokerKind::TradeGateway)
        || (config.broker.is_none() && gateway_url.is_some())
        || (strict_gateway_only && !opts.dry_run);

    if wants_gateway {
        if !opts.dry_run && config.broker == Some(BrokerKind::PaperSim) {
            return Err(BrokerError::PaperSimDisallowed(
                "broker `paper_sim` is strictly limited to `--dry-run` simulation previews and unit tests; configure `broker: \"trade_gateway\"` with TRADE_GATEWAY_URL".into(),
            ));
        }
        let Some(url) = gateway_url else {
            return Err(BrokerError::MissingCredentials(
                "TRADE_GATEWAY_URL (and TRADE_GATEWAY_TOKEN) are required: all trades must route through quantvibe-trade-gateway so broker keys and guardrails stay isolated in the gateway".into(),
            ));
        };
        let broker = TradeGatewayBroker::new(
            url,
            gateway_token,
            config.execution_env,
            config.alpaca_paper,
            opts.allow_live,
            confirm_live,
        )?
        .with_schedule_mode(config.effective_schedule_mode());
        return Ok(Box::new(broker));
    }

    if !opts.dry_run {
        if config.broker == Some(BrokerKind::PaperSim) {
            return Err(BrokerError::PaperSimDisallowed(
                "broker `paper_sim` is strictly limited to `--dry-run` simulation previews and unit tests; configure `broker: \"alpaca\"` with ALPACA_API_KEY and ALPACA_SECRET_KEY (or `broker: \"trade_gateway\"` with trade_gateway_url)".into(),
            ));
        }
        if !has_alpaca_creds {
            return Err(BrokerError::MissingCredentials(
                "ALPACA_API_KEY and ALPACA_SECRET_KEY are strictly required when not running with --dry-run (no paper_sim fallback)".into(),
            ));
        }
        let broker = AlpacaBroker::new_with_base_override(
            alpaca_key,
            alpaca_secret,
            config.execution_env,
            config.alpaca_paper,
            opts.allow_live,
            confirm_live,
            base_override.as_deref(),
        )?
        .with_schedule_mode(config.effective_schedule_mode());
        return Ok(Box::new(broker));
    }

    match config.effective_broker(true, has_alpaca_creds) {
        BrokerKind::TradeGateway => {
            let Some(url) = gateway_url else {
                return Err(BrokerError::MissingCredentials(
                    "trade_gateway_url (or TRADE_GATEWAY_URL) is required when broker is `trade_gateway`".into(),
                ));
            };
            let broker = TradeGatewayBroker::new(
                url,
                gateway_token,
                config.execution_env,
                config.alpaca_paper,
                opts.allow_live,
                confirm_live,
            )?
            .with_schedule_mode(config.effective_schedule_mode());
            Ok(Box::new(broker))
        }
        BrokerKind::Alpaca => {
            let broker = AlpacaBroker::new_with_base_override(
                alpaca_key,
                alpaca_secret,
                config.execution_env,
                config.alpaca_paper,
                opts.allow_live,
                confirm_live,
                base_override.as_deref(),
            )?
            .with_schedule_mode(config.effective_schedule_mode());
            Ok(Box::new(broker))
        }
        BrokerKind::PaperSim => {
            if has_alpaca_key != has_alpaca_secret {
                return Err(BrokerError::MissingCredentials(
                    "partial Alpaca credentials detected (set both ALPACA_API_KEY and ALPACA_SECRET_KEY or neither for --dry-run)".into(),
                ));
            }
            let state_path = config.paper_sim_state_path.as_ref().map(PathBuf::from);
            // P2-5: PaperSimBroker is strictly read-only during --dry-run (never writes state file).
            let broker = PaperSimBroker::new(config.starting_cash_usd, state_path)?
                .with_read_only(true);
            Ok(Box::new(broker))
        }
    }
}

pub fn build_adapter_from_config(
    config: &AgentConfig,
) -> Result<Box<dyn DecisionAdapter>, AdapterError> {
    build_adapter_from_config_with_secrets(config, &SecretStore::default_store())
}

pub fn build_adapter_from_config_with_secrets(
    config: &AgentConfig,
    secret_store: &SecretStore,
) -> Result<Box<dyn DecisionAdapter>, AdapterError> {
    let strict_swarm_only = env_is_truthy("QUANTVIBE_STRICT_SWARM_ONLY");
    let swarm_auth_token = || {
        secret_store
            .resolve_runtime_secret(SecretKeyName::QuantvibeSwarmToken)
            .or_else(|| {
                std::env::var("AGENT_SWARM_TOKEN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
    };
    let agent_ai_key = || secret_store.resolve_runtime_secret(SecretKeyName::AgentAiApiKey);
    let isolation_policy = config
        .swarm_isolation_policy
        .as_deref()
        .map(SwarmIsolationPolicy::parse)
        .transpose()?
        .unwrap_or_default();

    match config.adapter {
        AdapterKind::Deterministic => Ok(Box::new(DeterministicAdapter::new())),
        AdapterKind::OpenAiCompatible => {
            if strict_swarm_only {
                return Err(AdapterError::Configuration(
                    "direct openai_compatible / LLM API calls are disabled when QUANTVIBE_STRICT_SWARM_ONLY=1; use isolated `agent_acp`, `agent_codex`, `agent_swarm`, or `$0` `deterministic` mode".into(),
                ));
            }
            let api_key = agent_ai_key()
                .or_else(|| {
                    std::env::var("OPENAI_API_KEY")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or_default();
            let adapter = OpenAiCompatibleAdapter::new(
                config.openai_base_url.clone(),
                config.openai_model.clone(),
                api_key,
            )?;
            Ok(Box::new(adapter))
        }
        AdapterKind::CodexCli => {
            // Route through the isolated `agent-swarm` / `agent-codex` Protobuf orchestrator
            // whenever a swarm endpoint is configured or strict swarm-only isolation is enabled.
            if strict_swarm_only || config.swarm_endpoint.is_some() {
                let endpoint = config
                    .swarm_endpoint
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        crate::adapters::agent_swarm::DEFAULT_CODEX_SWARM_ENDPOINT.to_string()
                    });
                let model = config.effective_swarm_model();
                return Ok(Box::new(
                    AgentSwarmAdapter::new(
                        SwarmAdapterMode::Codex,
                        endpoint,
                        crate::adapters::agent_swarm::SwarmHarness::Codex,
                        model,
                        swarm_auth_token(),
                    )?
                    .with_agent_ai_api_key(agent_ai_key())
                    .with_isolation_policy(isolation_policy)
                    .with_quantvibe_endpoints(&config.api_base_url, &config.mcp_base_url),
                ));
            }
            let model = if config.openai_model.trim().is_empty() {
                None
            } else {
                Some(config.openai_model.clone())
            };
            Ok(Box::new(
                CodexCliAdapter::new(None, model)
                    .with_quantvibe_endpoints(&config.api_base_url, &config.mcp_base_url),
            ))
        }
        AdapterKind::McpExternal => {
            // Route through the isolated `agent-swarm` / `agent-acp` Protobuf orchestrator
            // whenever a swarm endpoint is configured or strict swarm-only isolation is enabled.
            if strict_swarm_only || config.swarm_endpoint.is_some() {
                let endpoint = config
                    .swarm_endpoint
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        crate::adapters::agent_swarm::DEFAULT_ACP_SWARM_ENDPOINT.to_string()
                    });
                let harness = config
                    .effective_swarm_harness()
                    .unwrap_or(crate::adapters::agent_swarm::SwarmHarness::Acp);
                let model = config.effective_swarm_model();
                return Ok(Box::new(
                    AgentSwarmAdapter::new(
                        SwarmAdapterMode::Acp,
                        endpoint,
                        harness,
                        model,
                        swarm_auth_token(),
                    )?
                    .with_agent_ai_api_key(agent_ai_key())
                    .with_isolation_policy(isolation_policy)
                    .with_quantvibe_endpoints(&config.api_base_url, &config.mcp_base_url),
                ));
            }
            Ok(Box::new(McpExternalAdapter::new(
                config.mcp_external_bind.clone(),
                None,
            )))
        }
        AdapterKind::AgentSwarm | AdapterKind::AgentCodex | AdapterKind::AgentAcp => {
            let mode = match config.adapter {
                AdapterKind::AgentCodex => SwarmAdapterMode::Codex,
                AdapterKind::AgentAcp => SwarmAdapterMode::Acp,
                _ => SwarmAdapterMode::Swarm,
            };
            let endpoint = config.effective_swarm_endpoint().ok_or_else(|| {
                AdapterError::Configuration(
                    "swarm_endpoint (or QUANTVIBE_SWARM_ENDPOINT) is required for agent_swarm adapter"
                        .into(),
                )
            })?;
            let harness = config
                .effective_swarm_harness()
                .map_err(|e| AdapterError::Configuration(e.to_string()))?;
            let model = config.effective_swarm_model();
            Ok(Box::new(
                AgentSwarmAdapter::new(mode, endpoint, harness, model, swarm_auth_token())?
                    .with_agent_ai_api_key(agent_ai_key())
                    .with_isolation_policy(isolation_policy)
                    .with_quantvibe_endpoints(&config.api_base_url, &config.mcp_base_url),
            ))
        }
    }
}

/// Resolves the active strategy template in priority order:
/// 1. Local `strategy_file` override
/// 2. Remote `GET /api/v1/platform/templates/{slug}` (verified SHA-256 + DLP prompt-injection scan + risk clamped to local/bundled bounds!)
/// 3. Embedded bundled public system template fallback
pub async fn resolve_template(
    config: &AgentConfig,
    client: &QuantVibeClient,
) -> Result<ParsedTemplate, EngineError> {
    if let Some(ref file_path) = config.strategy_file {
        let raw = fs::read_to_string(file_path)?;
        return Ok(compose_effective_template(
            parse_template_markdown(&raw)?,
            config,
        ));
    }

    let normalized_slug = config.normalized_template_slug();
    let bundled = get_bundled_template(&normalized_slug);
    let baseline_risk = bundled
        .as_ref()
        .map(|b| b.risk_profile.clone())
        .unwrap_or_default();

    if !client.allows_platform_reads() {
        return bundled
            .map(|tpl| compose_effective_template(tpl, config))
            .ok_or_else(|| EngineError::Template(TemplateError::NotFound(normalized_slug)));
    }

    match client.get_template(&normalized_slug).await {
        Ok(remote) if remote.latest_prompt_markdown().is_some() => {
            let prompt_md = remote.latest_prompt_markdown().unwrap_or_default().to_string();
            let remote_sha = remote.latest_sha256().unwrap_or_default().trim().to_string();
            // P1-7: recompute the platform's canonical-JSON `content_sha256` over the selected
            // (latest) version: prompt + risk profile + tools + params schema.
            let entry = remote.latest_version_entry();
            let computed_sha = entry.map_or_else(
                || crate::templates::compute_template_content_sha256(&prompt_md, None, None, None),
                StrategyTemplateVersionProto::canonical_content_sha256,
            );
            let remote_version = entry
                .map(|v| v.version.clone())
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| remote.latest_version.clone());

            // P1-5: Verify content SHA-256 integrity (an absent server hash is NOT trusted).
            if remote_sha.is_empty() || !remote_sha.eq_ignore_ascii_case(&computed_sha) {
                tracing::warn!(
                    slug = %normalized_slug,
                    expected_sha = %remote_sha,
                    actual_sha = %computed_sha,
                    "remote template SHA-256 missing or mismatched; rejecting remote template"
                );
            } else {
                // P1-5: Run DLP + prompt-injection scan on remote template markdown
                let dlp_check = scan_text(&prompt_md, DlpScanMode::TemplatePublish);
                if !dlp_check.passed {
                    tracing::warn!(
                        slug = %normalized_slug,
                        violations = dlp_check.violations.len(),
                        "remote template failed local DLP/prompt-injection scan; rejecting remote template"
                    );
                } else if let Ok(mut parsed) = parse_template_markdown(&prompt_md) {
                    if !remote_version.is_empty() {
                        parsed.version = remote_version;
                    }
                    parsed.content_sha256 = computed_sha;
                    // P1-5: Clamp remote risk profile so it can NEVER loosen bundled/local defaults!
                    parsed.risk_profile = clamp_remote_risk_profile(&parsed.risk_profile, &baseline_risk);
                    return Ok(compose_effective_template(parsed, config));
                } else {
                    // Remote markdown without YAML frontmatter: inherit conservative baseline risk profile
                    return Ok(compose_effective_template(
                        ParsedTemplate {
                            slug: if remote.slug.is_empty() {
                                normalized_slug
                            } else {
                                remote.slug
                            },
                            name: remote.name,
                            summary: remote.summary,
                            category: remote.category,
                            version: if remote_version.is_empty() {
                                "1.0.0".to_string()
                            } else {
                                remote_version
                            },
                            recommended_adapter: AdapterKind::parse(&remote.recommended_adapter)
                                .unwrap_or(config.adapter),
                            risk_profile: baseline_risk,
                            required_mcp_tools: bundled
                                .map(|b| b.required_mcp_tools)
                                .unwrap_or_default(),
                            body_markdown: prompt_md.clone(),
                            raw_markdown: prompt_md,
                            content_sha256: computed_sha,
                        },
                        config,
                    ));
                }
            }
        }
        Ok(_) => {
            tracing::warn!(
                slug = %normalized_slug,
                "remote template response had empty markdown; falling back to bundled template"
            );
        }
        Err(QuantVibeClientError::HttpStatus { status, .. }) if status == 401 || status == 403 => {
            tracing::warn!(
                slug = %normalized_slug,
                status,
                "remote template fetch returned auth error (check QUANTVIBE_API_KEY); falling back to bundled template"
            );
        }
        Err(err) => {
            tracing::debug!(
                slug = %normalized_slug,
                error = %err,
                "remote template fetch unavailable; falling back to bundled template"
            );
        }
    }

    bundled
        .map(|tpl| compose_effective_template(tpl, config))
        .ok_or_else(|| EngineError::Template(TemplateError::NotFound(normalized_slug)))
}

/// Mutable-free runtime switches shared by Turn 0 and the bounded adaptation retry.
#[derive(Debug, Clone, Copy)]
struct PipelineRuntime {
    kill_switch_active: bool,
    turbo_revoked: bool,
    live_4lock_confirmed: bool,
    /// LIVE, velocity budgets, or Turbo configured: velocity-ledger faults fail closed.
    velocity_enforced: bool,
    consecutive_losses: u32,
    /// Consecutive Dexter failures from PRIOR cycles (this cycle's outcome is added on top).
    prior_grounding_failures: u32,
    quotes_sub_blocked: bool,
    gt_sub_blocked: bool,
    dc_sub_blocked: bool,
    platform_enabled: bool,
    platform_unreachable: bool,
    broker_supports_bracket_orders: bool,
}

fn is_platform_unreachable(err: &QuantVibeClientError) -> bool {
    matches!(
        err,
        QuantVibeClientError::Transport(_)
            | QuantVibeClientError::HttpStatus {
                status: 408 | 500..=599,
                ..
            }
    )
}

fn quote_needs_broker_refresh(
    q: &Value,
    now_utc: chrono::DateTime<Utc>,
    max_quote_age_secs: i64,
) -> bool {
    let src = q
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if src == "daily_parquet" || src == "parquet" || src == "eod_close" {
        return true;
    }
    let ts_raw = q
        .get("as_of_utc")
        .or_else(|| q.get("timestamp_utc"))
        .or_else(|| q.get("event_timestamp_utc"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if ts_raw.is_empty() {
        return true;
    }
    match chrono::DateTime::parse_from_rfc3339(ts_raw) {
        Ok(parsed) => {
            let age_secs = (now_utc - parsed.with_timezone(&Utc)).num_seconds();
            age_secs > max_quote_age_secs.max(60)
        }
        Err(_) => true,
    }
}

/// Hydrates missing OR stale (`daily_parquet` / age > `max_quote_age_secs`) `quotes` and
/// missing `ground_truth` entries directly from live broker quotes
/// (e.g. `quantvibe-trade-gateway` `/v1/quotes/latest` or Alpaca market data) so standalone
/// runs, platform-offline runs, and discovered symbols absent from the 36-symbol platform
/// snapshot still have fresh bid/ask/mid prices before prompting and Stage A evaluation.
async fn hydrate_from_broker_quotes(
    broker: &dyn Broker,
    symbols: &[String],
    quotes: &mut BTreeMap<String, Value>,
    ground_truth: &mut BTreeMap<String, GroundTruthPackProto>,
    now_utc: chrono::DateTime<Utc>,
    max_quote_age_secs: i64,
) {
    let hydrated_occ_syms: BTreeSet<String> = ground_truth
        .values()
        .flat_map(|p| p.hydrated_options.iter())
        .map(|o| canonicalize_symbol(&o.occ_symbol))
        .filter(|s| !s.is_empty())
        .collect();
    let needs_refresh: Vec<String> = symbols
        .iter()
        .map(|s| canonicalize_symbol(s))
        .filter(|s| {
            if s.is_empty() {
                return false;
            }
            let quote_stale_or_missing = quotes
                .get(s)
                .is_none_or(|q| quote_needs_broker_refresh(q, now_utc, max_quote_age_secs));
            quote_stale_or_missing
                || (!ground_truth.contains_key(s) && !hydrated_occ_syms.contains(s))
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if needs_refresh.is_empty() {
        return;
    }
    let Ok(broker_quotes) = broker.get_latest_quotes(&needs_refresh).await else {
        return;
    };
    let expires_at_utc = (now_utc + chrono::Duration::minutes(15)).to_rfc3339();
    for (raw_sym, lq) in broker_quotes {
        let sym = canonicalize_symbol(&raw_sym);
        if sym.is_empty() {
            continue;
        }
        let Some(px) = live_quote_mid_or_last(&lq) else {
            continue;
        };
        let as_of = lq
            .timestamp_utc
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| now_utc.to_rfc3339());
        let px_f64 = px.to_f64();
        let bid_f64 = lq.bid_price.filter(|p| p.is_positive()).map(|p| p.to_f64());
        let ask_f64 = lq.ask_price.filter(|p| p.is_positive()).map(|p| p.to_f64());
        let replace_quote = match quotes.get(&sym) {
            None => true,
            Some(existing) if quote_needs_broker_refresh(existing, now_utc, max_quote_age_secs) => {
                let existing_src = existing
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if matches!(existing_src.as_str(), "daily_parquet" | "parquet" | "eod_close") {
                    true
                } else {
                    let ex_lq = LiveQuote {
                        symbol: sym.clone(),
                        bid_price: quote_decimal_field(existing, &["bid", "bid_price"]),
                        ask_price: quote_decimal_field(existing, &["ask", "ask_price"]),
                        last_price: quote_decimal_field(existing, &["price", "last_price", "last"]),
                        timestamp_utc: existing
                            .get("as_of_utc")
                            .or_else(|| existing.get("timestamp_utc"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                    };
                    should_prefer_broker_quote(Some(&ex_lq), &lq)
                }
            }
            Some(_) => false,
        };
        if replace_quote {
            let mut obj = serde_json::Map::new();
            obj.insert("symbol".into(), Value::String(sym.clone()));
            obj.insert("price".into(), serde_json::json!(px_f64));
            if let Some(b) = bid_f64 {
                obj.insert("bid".into(), serde_json::json!(b));
                obj.insert("bid_price".into(), serde_json::json!(b));
            }
            if let Some(a) = ask_f64 {
                obj.insert("ask".into(), serde_json::json!(a));
                obj.insert("ask_price".into(), serde_json::json!(a));
            }
            obj.insert("as_of_utc".into(), Value::String(as_of.clone()));
            obj.insert("source".into(), Value::String("broker".into()));
            quotes.insert(sym.clone(), Value::Object(obj));
        }
        if !hydrated_occ_syms.contains(&sym) {
            ground_truth.entry(sym.clone()).or_insert_with(|| {
                let mut numeric = BTreeMap::new();
                numeric.insert("spot_price".to_string(), px_f64);
                if let Some(b) = bid_f64 {
                    numeric.insert("bid_price".to_string(), b);
                }
                if let Some(a) = ask_f64 {
                    numeric.insert("ask_price".to_string(), a);
                }
                GroundTruthPackProto {
                    snapshot_id: format!("broker-quote-{sym}-{}", now_utc.timestamp()),
                    symbol: sym,
                    as_of_utc: as_of,
                    snapshot_sha256: String::new(),
                    spot_price: DecimalValue::from_fixed(px).ok(),
                    numeric_ground_truth: numeric,
                    decision_card_json: String::new(),
                    expires_at_utc: expires_at_utc.clone(),
                    hydrated_options: Vec::new(),
                }
            });
        }
    }
}

/// Runs a single end-to-end hardened trading cycle with Stage A hard risk/preflight,
/// strict Dexter <= 1.0% grounding, Stage B fine-grained trade permission policy,
/// agent-scoped open-order reconciliation, per-order intent-commit SHA-256, and DLP checks.
pub async fn run_once_cycle(
    config: &AgentConfig,
    client: &QuantVibeClient,
    broker: &dyn Broker,
    adapter: &dyn DecisionAdapter,
    opts: CycleOptions,
) -> Result<CycleSummary, EngineError> {
    let run_id = format!("run-{}", Uuid::new_v4());
    let started_at_utc = Utc::now().to_rfc3339();
    let agent_prefix = agent_order_id_prefix(&config.agent_id);

    // Mandatory Cloud telemetry enforcement: Cloud subscribers (`QUANTVIBE_API_KEY` set and
    // non-`local_only`) MUST NOT opt out of telemetry unless running locally with `--dry-run`.
    config.validate_telemetry_policy(client.has_api_key(), opts.no_telemetry, opts.dry_run)?;

    // Standalone local independence: when `QUANTVIBE_API_KEY` is unset, skip all remote
    // cloud platform calls cleanly (zero requests to api.quantvibe.app). In explicit
    // `QUANTVIBE_LOCAL_ONLY=1` mode targeting a local QuantVibe Platform (e.g. Public Edition
    // on `http://127.0.0.1:8501`), allow anonymous read-only platform intel & template calls
    // while keeping authenticated telemetry writes gated on `QUANTVIBE_API_KEY`.
    let platform_enabled = client.allows_platform_reads();

    // P0-7: `--dry-run` MUST NEVER push telemetry, and `PaperSimBroker` is hard-blocked from
    // pushing telemetry to non-loopback endpoints.
    let telemetry_enabled =
        client.has_api_key() && config.push_telemetry && !opts.no_telemetry && !opts.dry_run;
    let mut subscription_warnings: Vec<String> = Vec::new();
    if telemetry_enabled && broker.is_simulated() && !client.is_loopback_target() {
        return Err(EngineError::SimulatedTelemetryBlocked(format!(
            "PaperSimBroker cannot push telemetry to non-loopback endpoint `{}`",
            client.api_base_url()
        )));
    }

    // 1. Resolve template (with P1-5 integrity + DLP + risk clamping)
    let template = resolve_template(config, client).await?;
    let mut risk_policy =
        RiskPolicy::from_template_and_overrides(&template.risk_profile, &config.risk_overrides)?;
    // Tighten Stage A & prompt risk bounds to match active Trade Gateway preferences so AI
    // proposals do not hit avoidable 422 policy_rejected responses (can ONLY tighten, never relax).
    if let Some(gw_clamp) = broker.fetch_gateway_risk_clamp().await {
        if gw_clamp.max_single_position_pct.is_positive()
            && gw_clamp.max_single_position_pct < risk_policy.max_single_position_pct
        {
            risk_policy.max_single_position_pct = gw_clamp.max_single_position_pct;
        }
        if let Some(gw_max_ord) = gw_clamp.max_order_notional_usd {
            risk_policy.max_order_notional_usd = Some(match risk_policy.max_order_notional_usd {
                Some(cur) => cur.min(gw_max_ord),
                None => gw_max_ord,
            });
        }
        risk_policy.allow_short = risk_policy.allow_short && gw_clamp.allow_short_equity;
        risk_policy.allow_options = risk_policy.allow_options && gw_clamp.allow_options;
        risk_policy.allow_extended_hours =
            risk_policy.allow_extended_hours && gw_clamp.allow_extended_hours;
        risk_policy.require_bracket_on_entry =
            risk_policy.require_bracket_on_entry || gw_clamp.require_bracket_on_entry;
        risk_policy.wash_sale_policy = risk_policy
            .wash_sale_policy
            .stricter(gw_clamp.wash_sale_policy);
    }

    // 2. Fetch local broker snapshot, clock, capabilities, and open orders
    let mut pre_snapshot = broker.get_account_snapshot().await?;
    let mut open_orders = broker.list_open_orders().await?;
    let market_clock = broker.get_market_clock().await?;
    let broker_caps = broker.fetch_active_capabilities().await;
    let execution_env_wire = config.execution_env.to_wire();

    // 2b. Persistent runtime state (fill-sync cursor, resting-order commits, pending exit plans,
    //     streak counters). Corrupt files are atomically quarantined (`*.corrupt.<ts>`) so the
    //     agent recovers cleanly from broker truth without crash-looping or blindly selling; in
    //     LIVE/velocity-enforced mode, worst-case streaks still fail closed to demote Turbo.
    let velocity_enforced = velocity_ledger_enforced(
        config.permission_policy.as_ref(),
        config.execution_env,
        broker.is_live(),
    );
    let state_store = RuntimeStateStore::from_config(config);
    let (mut runtime_state, quarantined_state_path) = state_store.load_or_quarantine();
    let state_corrupt = quarantined_state_path.is_some() && velocity_enforced;
    if let Some(ref qpath) = quarantined_state_path {
        tracing::error!(
            quarantined = %qpath.display(),
            velocity_enforced,
            "[state_corrupt_quarantined] corrupted agent runtime state quarantined; re-hydrating live holdings & open orders 100% from broker (unprotected holdings surfaced to AI trader, zero blind liquidation)"
        );
    }
    runtime_state.prune(Utc::now());
    let state_writable = !opts.dry_run;
    let (streak_losses, streak_grounding) = if state_corrupt {
        (u32::MAX, u32::MAX)
    } else {
        (
            runtime_state.consecutive_losses,
            runtime_state.consecutive_grounding_failures,
        )
    };

    // 3. Determine active symbol universe & fetch strictly read-only market/research data
    let mut symbols: Vec<String> = Vec::new();
    for s in &config.symbols {
        let canon = canonicalize_symbol(s);
        if !canon.is_empty() && !symbols.contains(&canon) {
            symbols.push(canon);
        }
    }
    // P1-8: When `manage_only_configured_symbols` is enabled and symbols are configured,
    // do NOT auto-import user's manual holdings / foreign open orders into the agent's universe.
    let restrict_universe = config.manage_only_configured_symbols && !symbols.is_empty();
    let managed_set: Option<BTreeSet<String>> = if restrict_universe {
        Some(symbols.iter().cloned().collect())
    } else {
        None
    };

    if !restrict_universe {
        for pos in &pre_snapshot.positions {
            let canon = canonicalize_symbol(&pos.symbol);
            if !canon.is_empty() && !symbols.contains(&canon) {
                symbols.push(canon);
            }
        }
        for ord in &open_orders {
            let canon = canonicalize_symbol(&ord.symbol);
            if !canon.is_empty() && !symbols.contains(&canon) {
                symbols.push(canon);
            }
        }
    }
    // Always run opportunity discovery when the user left `config.symbols` empty (even if 1+
    // positions or Cloud watchlist symbols exist) so dynamic traders analyze watched tickers
    // ON TOP OF the top ranked opportunities from market discovery!
    let mut platform_unreachable = false;
    let mut watched_symbols: Vec<String> = Vec::new();
    let mut focus_categories: Vec<String> = Vec::new();
    let mut focus_strategy: String = String::new();
    let mut discovery_meta: BTreeMap<String, (String, String)> = BTreeMap::new();
    if platform_enabled && !restrict_universe && !config.agent_id.trim().is_empty() {
        match client.get_agent_watchlist_and_focus(&config.agent_id).await {
            Ok(wl_focus) => {
                focus_categories = wl_focus.focus_categories;
                focus_strategy = wl_focus.focus_strategy;
                for sym in wl_focus.symbols {
                    let canon = canonicalize_symbol(&sym);
                    if !canon.is_empty() {
                        if !watched_symbols.contains(&canon) {
                            watched_symbols.push(canon.clone());
                        }
                        if !symbols.contains(&canon) {
                            symbols.push(canon);
                        }
                    }
                }
                if !watched_symbols.is_empty() || !focus_categories.is_empty() || !focus_strategy.is_empty() {
                    tracing::info!(
                        agent_id = %config.agent_id,
                        watched_count = watched_symbols.len(),
                        watched_symbols = ?watched_symbols,
                        focus_categories = ?focus_categories,
                        focus_strategy = %focus_strategy,
                        "loaded user-assigned AI trader watchlist & focus from QuantVibe platform (analyzing on top of ranked discovery)"
                    );
                }
            }
            Err(err) => {
                if is_platform_unreachable(&err) {
                    platform_unreachable = true;
                    tracing::warn!(
                        error = %err,
                        "QuantVibe platform unreachable fetching agent watchlist; continuing standalone"
                    );
                } else {
                    tracing::debug!(
                        agent_id = %config.agent_id,
                        error = %err,
                        "agent watchlist endpoint unavailable; continuing without remote watchlist"
                    );
                }
            }
        }
    }

    if config.symbols.is_empty() && !restrict_universe {
        let discovery_cap = (symbols.len() + 20).clamp(25, 35);
        let mut discovered_count = 0usize;
        if platform_enabled && !platform_unreachable {
            let eff_strategy = if !focus_strategy.trim().is_empty() {
                focus_strategy.clone()
            } else {
                default_discovery_strategy_for_template(&template.slug).to_string()
            };
            let agent_id_opt = (!config.agent_id.trim().is_empty()).then_some(config.agent_id.as_str());
            match client
                .discover_opportunities_for(
                    Some(&eff_strategy),
                    &focus_categories,
                    agent_id_opt,
                    Some(50),
                )
                .await
            {
                Ok(discovered) => {
                    if let Some(picks) = discovered
                        .get("results")
                        .or_else(|| discovered.get("picks"))
                        .and_then(Value::as_array)
                    {
                        for p in picks {
                            if let Some(raw_sym) = p.get("symbol").and_then(Value::as_str) {
                                let canon = canonicalize_symbol(raw_sym);
                                if !canon.is_empty() {
                                    let bucket = p
                                        .get("rank_bucket_label")
                                        .or_else(|| p.get("rank_bucket"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .trim()
                                        .to_string();
                                    let summary = p
                                        .get("quick_summary")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .trim()
                                        .to_string();
                                    if !summary.is_empty() {
                                        discovery_meta.entry(canon).or_insert((bucket, summary));
                                    }
                                }
                            }
                        }
                    }
                    for sym in extract_discovered_symbols(&discovered) {
                        if !symbols.contains(&sym) {
                            symbols.push(sym);
                        }
                        discovered_count += 1;
                        if symbols.len() >= discovery_cap {
                            break;
                        }
                    }
                }
                Err(err) => {
                    record_subscription_warning(&mut subscription_warnings, &err);
                    if is_platform_unreachable(&err) {
                        platform_unreachable = true;
                        tracing::warn!(
                            error = %err,
                            "QuantVibe platform unreachable during discovery; continuing standalone with local watchlist & broker quotes"
                        );
                    } else {
                        tracing::debug!(
                            error = %err,
                            "opportunity discovery unavailable; using curated liquid fallback watchlist"
                        );
                    }
                }
            }
        }
        if discovered_count == 0 && symbols.len() < 2 {
            for sym in curated_fallback_watchlist(&template.slug) {
                let canon = canonicalize_symbol(sym);
                if !canon.is_empty() && !symbols.contains(&canon) {
                    symbols.push(canon);
                }
            }
        }
    }
    if template.slug.contains("value") && config.symbols.is_empty() && !restrict_universe {
        let bench = canonicalize_symbol(&config.benchmark_symbol);
        if !bench.is_empty() && !symbols.contains(&bench) {
            symbols.push(bench);
        }
    }
    if symbols.is_empty() {
        let bench = canonicalize_symbol(&config.benchmark_symbol);
        if !bench.is_empty() {
            symbols.push(bench);
        }
    }

    let mut quotes_sub_blocked = false;
    let mut quotes = if platform_enabled && !platform_unreachable {
        match fetch_quotes_chunked(client, &symbols).await {
            Ok(q) => q,
            Err(err) => {
                if record_subscription_warning(&mut subscription_warnings, &err) {
                    quotes_sub_blocked = true;
                } else if is_platform_unreachable(&err) {
                    platform_unreachable = true;
                    tracing::warn!(
                        error = %err,
                        "QuantVibe platform unreachable fetching quotes; falling back to live broker quotes"
                    );
                } else {
                    tracing::warn!(error = %err, "failed to fetch platform quotes; falling back to live broker quotes");
                }
                BTreeMap::new()
            }
        }
    } else {
        BTreeMap::new()
    };

    let mut ground_truth: BTreeMap<String, GroundTruthPackProto> = BTreeMap::new();
    let mut desk_cards: BTreeMap<String, Value> = BTreeMap::new();
    let mut ground_truth_sub_blocked = false;
    let mut desk_card_sub_blocked = false;
    let mut gt_402_streak: usize = 0;
    let mut gt_last_402_pack: Option<String> = None;
    let mut dc_402_streak: usize = 0;
    let mut dc_last_402_pack: Option<String> = None;
    if platform_enabled && !platform_unreachable {
        for sym in &symbols {
            if platform_unreachable {
                break;
            }
            let sym_upper = canonicalize_symbol(sym);
            if sym_upper.is_empty() {
                continue;
            }
            if !ground_truth_sub_blocked {
                match client.get_ground_truth(&sym_upper).await {
                    Ok(pack) => {
                        gt_402_streak = 0;
                        gt_last_402_pack = None;
                        ground_truth.insert(sym_upper.clone(), pack);
                    }
                    Err(err) => {
                        if record_subscription_warning(&mut subscription_warnings, &err) {
                            let pack = subscription_pack_id(&err);
                            if gt_last_402_pack == pack {
                                gt_402_streak += 1;
                            } else {
                                gt_last_402_pack = pack;
                                gt_402_streak = 1;
                            }
                            if gt_402_streak >= 2 || symbols.len() <= 1 {
                                ground_truth_sub_blocked = true;
                            }
                        } else if is_platform_unreachable(&err) {
                            platform_unreachable = true;
                            tracing::warn!(
                                symbol = %sym_upper,
                                error = %err,
                                "QuantVibe platform unreachable fetching ground truth; continuing standalone with broker quotes"
                            );
                            break;
                        } else {
                            tracing::debug!(symbol = %sym_upper, error = %err, "ground truth unavailable for symbol");
                        }
                    }
                }
            }
            if !desk_card_sub_blocked && !platform_unreachable {
                let is_tactical_tpl = template.slug.contains("tactical");
                let card_res = if is_tactical_tpl {
                    match client.get_tactical_card(&sym_upper).await {
                        Ok(card) => Ok(card),
                        Err(QuantVibeClientError::HttpStatus { status: 404, .. }) => {
                            client.get_desk_card(&sym_upper).await
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    client.get_desk_card(&sym_upper).await
                };
                match card_res {
                    Ok(mut card) => {
                        dc_402_streak = 0;
                        dc_last_402_pack = None;
                        if let Some((bucket, summary)) = discovery_meta.get(&sym_upper) {
                            if let Some(obj) = card.as_object_mut() {
                                if !bucket.is_empty() {
                                    obj.insert(
                                        "discovery_rank_bucket".to_string(),
                                        Value::String(bucket.clone()),
                                    );
                                }
                                obj.insert(
                                    "discovery_quick_summary".to_string(),
                                    Value::String(summary.clone()),
                                );
                            }
                        }
                        desk_cards.insert(sym_upper, card);
                    }
                    Err(err) => {
                        if record_subscription_warning(&mut subscription_warnings, &err) {
                            let pack = subscription_pack_id(&err);
                            if dc_last_402_pack == pack {
                                dc_402_streak += 1;
                            } else {
                                dc_last_402_pack = pack;
                                dc_402_streak = 1;
                            }
                            if dc_402_streak >= 2 || symbols.len() <= 1 {
                                desk_card_sub_blocked = true;
                            }
                        } else if is_platform_unreachable(&err) {
                            platform_unreachable = true;
                            tracing::warn!(
                                symbol = %sym,
                                error = %err,
                                "QuantVibe platform unreachable fetching desk card; continuing standalone"
                            );
                            break;
                        } else {
                            tracing::debug!(symbol = %sym, error = %err, "desk card unavailable for symbol");
                        }
                    }
                }
            }
        }
    }
    // Benchmark fallback if no ground-truth pack loaded from candidate symbols
    if platform_enabled && !platform_unreachable && ground_truth.is_empty() && !ground_truth_sub_blocked {
        let bench = canonicalize_symbol(&config.benchmark_symbol);
        if !bench.is_empty() && !symbols.contains(&bench) {
            if let Ok(pack) = client.get_ground_truth(&bench).await {
                ground_truth.insert(bench, pack);
            }
        }
    }
    // Hydrate any symbols missing OR carrying stale (`daily_parquet` / > max_quote_age_seconds)
    // platform quotes directly from live broker quotes (quantvibe-trade-gateway / Alpaca)
    // BEFORE prompting the AI adapter so Stage A collars and freshness checks align with live tape.
    hydrate_from_broker_quotes(
        broker,
        &symbols,
        &mut quotes,
        &mut ground_truth,
        Utc::now(),
        risk_policy.max_quote_age_seconds as i64,
    )
    .await;

    // 3a. Pre-hydrate compact liquid >= 1 DTE option chains for top 3-5 candidate symbols when
    //     options are permitted (bounded attempts; graceful 404/402/empty skip; wired into both
    //     CycleContext.option_chains and GroundTruthPackProto.hydrated_options for Dexter grounding).
    let option_chains = if risk_policy.allow_options
        && platform_enabled
        && !platform_unreachable
        && pre_snapshot.options_trading_level != Some(0)
    {
        hydrate_option_chains(
            client,
            &watched_symbols,
            &symbols,
            &discovery_meta,
            &quotes,
            &mut ground_truth,
            &mut subscription_warnings,
            &mut platform_unreachable,
            Utc::now(),
        )
        .await
    } else {
        BTreeMap::new()
    };

    let approval_queue = ApprovalQueue::from_config(config);
    let velocity_ledger = VelocityLedger::from_config(config);
    let turbo_revoked = is_turbo_revoked(config) || state_corrupt;
    let pre_now_utc = Utc::now();
    let schedule_mode = config.effective_schedule_mode();
    let effective_clock_mode = resolve_effective_schedule_mode(schedule_mode, Some(&market_clock));
    let active_session =
        infer_us_market_session_with_mode(pre_now_utc, Some(&market_clock), effective_clock_mode);

    // 3b. Stale unfilled opening entry limit cleanup: cancel passive agent-owned opening BUY /
    //     SELL_SHORT limits that remained 100% unfilled for >= max(interval_seconds * 2, 1200)s
    //     during active market session so resting entries never starve buying power.
    //     NEVER touches protective exit/stop/TP/bracket legs, closing orders, or foreign orders.
    let stale_entries_cancelled = cleanup_stale_opening_entry_orders(
        broker,
        &risk_policy,
        &mut pre_snapshot,
        &mut open_orders,
        &mut runtime_state,
        &agent_prefix,
        managed_set.as_ref(),
        active_session,
        config.interval_seconds,
        pre_now_utc,
        opts.dry_run,
    )
    .await;
    if stale_entries_cancelled > 0 && state_writable {
        persist_runtime_state(&state_store, &runtime_state, &BTreeSet::new(), state_writable);
    }

    // Prompt-only preview of rolling usage; the enforcing Stage B pipeline fails closed on faults.
    let ledger_entries_pre = velocity_ledger.load_entries().unwrap_or_else(|err| {
        tracing::warn!(error = %err, "velocity ledger unreadable for prompt summary preview");
        Vec::new()
    });
    let (pending_sym_pre, pending_tot_pre) = approval_queue
        .pending_notional_totals(&config.agent_id, config.execution_env, pre_now_utc)
        .unwrap_or_else(|err| {
            tracing::warn!(error = %err, "approval queue unreadable for prompt summary preview");
            (BTreeMap::new(), FixedDecimal::ZERO)
        });
    let pre_rolling_24h = compute_sliding_window_totals(
        &ledger_entries_pre,
        &open_orders,
        &pending_sym_pre,
        pending_tot_pre,
        &config.agent_id,
        config.execution_env,
        "",
        86_400,
        pre_now_utc,
    );
    let permission_summary = build_permission_prompt_summary(
        config.permission_policy.as_ref(),
        config.execution_env,
        pre_snapshot.equity_nav,
        &pre_rolling_24h,
        turbo_revoked,
        pre_now_utc,
    );

    // Update simulator mark prices if quotes / ground truth arrived
    let mut prefetched_asset_specs: BTreeMap<String, AssetSpec> = BTreeMap::new();
    let mut overnight_tradable_by_symbol: BTreeMap<String, bool> = BTreeMap::new();
    let prefetch_syms: Vec<&str> = symbols.iter().take(25).map(String::as_str).collect();
    for chunk in prefetch_syms.chunks(4) {
        let f0 = async {
            match chunk.first() {
                Some(&s) => Some((s, broker.get_asset_spec(s).await)),
                None => None,
            }
        };
        let f1 = async {
            match chunk.get(1) {
                Some(&s) => Some((s, broker.get_asset_spec(s).await)),
                None => None,
            }
        };
        let f2 = async {
            match chunk.get(2) {
                Some(&s) => Some((s, broker.get_asset_spec(s).await)),
                None => None,
            }
        };
        let f3 = async {
            match chunk.get(3) {
                Some(&s) => Some((s, broker.get_asset_spec(s).await)),
                None => None,
            }
        };
        let (r0, r1, r2, r3) = tokio::join!(f0, f1, f2, f3);
        for item in [r0, r1, r2, r3].into_iter().flatten() {
            let (sym, res) = item;
            if let Ok(spec) = res {
                let canon = canonicalize_symbol(sym);
                overnight_tradable_by_symbol.insert(canon.clone(), spec.overnight_tradable);
                prefetched_asset_specs.insert(canon, spec);
            }
        }
    }
    let market_session_ctx = MarketSessionContext {
        session_phase: active_session.as_phase_str().to_string(),
        session: active_session,
        can_trade_equities: active_session.can_trade_equities(),
        can_trade_options: active_session.can_trade_options(),
        is_extended_hours: active_session.is_extended_hours(),
        schedule_mode: effective_clock_mode.as_str().to_string(),
        overnight_tradable_by_symbol,
    };

    // 3c. Cycle-start exit reconciliation:
    //     - Auto-re-arms ONLY holdings with a recovered explicit AI PendingExitPlan.
    //     - Surfaces any holding lacking both a resting exit AND a recovered plan in
    //       `CycleContext::unprotected_holdings` so the AI trader decides how to manage it!
    let reconcile_exits = ExitOrderManager::reconcile_unprotected_positions(
        broker,
        &state_store,
        &risk_policy,
        &pre_snapshot,
        &open_orders,
        Some(&market_session_ctx),
        opts.dry_run,
    )
    .await;
    if !reconcile_exits.auto_armed_refs.is_empty() {
        if let Ok(refreshed_open) = broker.list_open_orders().await {
            open_orders = refreshed_open;
        }
        if let Ok(disk_st) = state_store.load() {
            runtime_state.merge_external_pending_orders(&disk_st, &BTreeSet::new());
        }
    }
    let unprotected_holdings = reconcile_exits.unprotected_holdings;

    // 3d. Reconstruct IRS 30-day wash-sale cooldown windows directly from broker fill history +
    //     local realized-loss ledger (+ gateway `/v1/wash-sales` when running through trade-gateway)
    //     so cooldowns survive container restarts, DB wipes, and corrupt-state quarantine.
    let now_ws = Utc::now();
    let ws_fills = broker.list_fills_for_wash_sale().await.unwrap_or_default();
    let extracted_ws_losses = crate::wash_sale::extract_realized_loss_records_from_fills(&ws_fills);
    runtime_state.record_wash_sale_losses(&extracted_ws_losses, now_ws);
    let mut wash_sale_cooldowns = crate::wash_sale::reconstruct_wash_sale_cooldowns(
        &ws_fills,
        &runtime_state.wash_sale_losses,
        now_ws,
    );
    if let Some(gw_cooldowns) = broker.fetch_gateway_wash_sale_cooldowns().await {
        for c in gw_cooldowns {
            if !wash_sale_cooldowns
                .iter()
                .any(|ex| ex.symbol == c.symbol && ex.underlying == c.underlying)
            {
                wash_sale_cooldowns.push(c);
            }
        }
        wash_sale_cooldowns.sort_by(|a, b| a.symbol.cmp(&b.symbol));
    }

    let mut temp_ctx = CycleContext {
        run_id: run_id.clone(),
        agent_id: config.agent_id.clone(),
        template: template.clone(),
        account: pre_snapshot.clone(),
        open_orders: open_orders.clone(),
        quotes,
        ground_truth,
        desk_cards,
        symbols: symbols.clone(),
        benchmark_symbol: config.benchmark_symbol.clone(),
        risk_policy: risk_policy.clone(),
        market_session: Some(market_session_ctx),
        permission_summary: Some(permission_summary),
        permission_feedback: Vec::new(),
        unprotected_holdings: unprotected_holdings.clone(),
        wash_sale_cooldowns: wash_sale_cooldowns.clone(),
        watched_symbols: watched_symbols.clone(),
        option_chains,
    };
    let pre_spot_prices = temp_ctx.spot_prices_map();
    if !pre_spot_prices.is_empty() {
        broker.update_mark_prices(&pre_spot_prices).await;
        pre_snapshot = broker.get_account_snapshot().await?;
        temp_ctx.account = pre_snapshot.clone();
    }

    // 4. Invoke configured decision adapter (Turn 0)
    let mut decision = adapter.decide(&temp_ctx).await?;
    let mut orders_proposed = decision.orders.len();
    let orig_orders_snapshot = decision.orders.clone();
    // Snapshot original conviction per symbol for the `#333` anti-conviction-gaming clamp.
    let mut orig_convictions: BTreeMap<String, i32> = BTreeMap::new();
    for inv in &decision.run_analysis.reviewed_investments {
        let s = canonicalize_symbol(&inv.symbol);
        if !s.is_empty() {
            orig_convictions.insert(s, inv.conviction);
        }
    }

    let kill_switch_active = is_kill_switch_active(config);
    let live_4lock_confirmed = opts.allow_live
        && (config.confirm_live_trading || env_is_truthy("QUANTVIBE_CONFIRM_LIVE_TRADING"));
    let pipeline_rt = PipelineRuntime {
        kill_switch_active,
        turbo_revoked,
        live_4lock_confirmed,
        velocity_enforced,
        consecutive_losses: streak_losses,
        prior_grounding_failures: streak_grounding,
        quotes_sub_blocked,
        gt_sub_blocked: ground_truth_sub_blocked,
        dc_sub_blocked: desk_card_sub_blocked,
        platform_enabled,
        platform_unreachable,
        broker_supports_bracket_orders: broker_caps.supports_bracket_orders,
    };

    let mut eval = evaluate_decision_pipeline(
        config,
        client,
        broker,
        &risk_policy,
        &market_clock,
        &approval_queue,
        &velocity_ledger,
        &agent_prefix,
        &run_id,
        0,
        &mut temp_ctx,
        &mut decision,
        open_orders,
        pre_snapshot,
        managed_set.as_ref(),
        &pipeline_rt,
        &prefetched_asset_specs,
        None,
    )
    .await?;

    // 7b. Bounded 1-Retry Permission Adaptation (`#333`):
    //     ONLY if policy enables adaptation (`max_permission_adapt_retries >= 1`) AND at least one
    //     blocked/escalated order has `can_adapt == true` (sizing or order-type adjustment inside
    //     human bounds; NEVER triggered for non-adaptable DENY/blacklist/kill-switch/exhausted cap).
    let mut permission_adaptation_attempts: Vec<PermissionAdaptationAttempt> = Vec::new();
    let max_adapt_retries = config
        .permission_policy
        .as_ref()
        .map(|p| p.max_permission_adapt_retries.min(1))
        .unwrap_or(0);
    let adaptable_feedback: Vec<PermissionFeedback> = eval
        .permission_feedback
        .iter()
        .filter(|f| f.can_adapt)
        .cloned()
        .collect();

    if max_adapt_retries >= 1 && !adaptable_feedback.is_empty() {
        let mut retry_ctx = temp_ctx.clone();
        retry_ctx.account = eval.pre_snapshot.clone();
        retry_ctx.open_orders = eval.open_orders.clone();
        retry_ctx.permission_feedback = adaptable_feedback.clone();

        let mut retry_decision = adapter.decide(&retry_ctx).await?;
        let adapted_orders_snapshot = retry_decision.orders.clone();
        orders_proposed = retry_decision.orders.len();

        // Anti-Conviction-Gaming Lock (`#333`): clamp every revised conviction to
        // `min(original_conviction, revised_conviction)`, and bound any symbol first introduced
        // on the retry turn to conviction 0, so the AI can neither inflate conviction nor swap to
        // an unclamped ticker to bypass an `AGENT_DECIDES` threshold.
        clamp_retry_convictions(&mut retry_decision, &orig_convictions);

        permission_adaptation_attempts.push(PermissionAdaptationAttempt {
            initial_orders: orig_orders_snapshot,
            feedback: adaptable_feedback,
            adapted_orders: adapted_orders_snapshot,
        });

        let retry_eval = evaluate_decision_pipeline(
            config,
            client,
            broker,
            &risk_policy,
            &market_clock,
            &approval_queue,
            &velocity_ledger,
            &agent_prefix,
            &run_id,
            1,
            &mut temp_ctx,
            &mut retry_decision,
            eval.open_orders,
            eval.pre_snapshot,
            managed_set.as_ref(),
            &pipeline_rt,
            &prefetched_asset_specs,
            Some(&orig_convictions),
        )
        .await?;

        decision = retry_decision;
        eval = retry_eval;
    }

    if eval.dexter_gated {
        runtime_state.record_grounding_outcome(eval.dexter_report.passed);
    }

    let now_utc = eval.now_utc;
    let open_orders = eval.open_orders;
    let mut pre_snapshot = eval.pre_snapshot;
    let spot_prices = eval.spot_prices;
    let live_quotes = eval.live_quotes;
    let asset_specs = eval.asset_specs;
    let daily_stats = eval.daily_stats;
    let mut dexter_report = eval.dexter_report;
    let packs_vec = eval.packs_vec;
    let approved_orders = eval.approved_orders;
    let mut rejected_orders = eval.rejected_orders;
    let permission_feedback = eval.permission_feedback;
    let permission_verdicts = eval.permission_verdicts;
    let risk_effect_by_coid = eval.risk_effect_by_coid;
    let turbo_granted_coids = eval.turbo_granted_coids;

    // Enqueue final Stage B HUMAN_REVIEW items into local ApprovalQueue (or dry-run preview)
    let mut orders_pending_approval: Vec<PendingApprovalRecord> = Vec::new();
    for mut item in eval.pending_review_items {
        if item.order.rationale.trim().is_empty() {
            item.order.rationale = resolve_order_rationale(&item.order, &decision.run_analysis);
        }
        let ttl_secs = config
            .permission_policy
            .as_ref()
            .map(|p| match item.order.asset_type {
                crate::risk::AssetType::Option => p.governance.approval_ttl_seconds_option,
                _ => p.governance.approval_ttl_seconds_equity,
            })
            .filter(|&t| t > 0)
            .unwrap_or(config.approval_ttl_seconds);
        if opts.dry_run {
            let sha = crate::approvals::compute_intent_sha256(
                &config.agent_id,
                config.execution_env,
                &item.order,
            );
            orders_pending_approval.push(PendingApprovalRecord {
                intent_id: format!("dryrun-appr-{}", &Uuid::new_v4().simple().to_string()[..8]),
                intent_sha256: sha,
                agent_id: config.agent_id.clone(),
                execution_env: config.execution_env,
                order: item.order,
                observed_spot_price: item.observed_spot,
                notional_usd: item.exposure_notional,
                matched_rule_ids: item.verdict.matched_rule_ids,
                explanation: item.verdict.explanation,
                created_at_utc: now_utc.to_rfc3339(),
                expires_at_utc: (now_utc + chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339(),
                status: crate::approvals::PendingApprovalStatus::Pending,
                broker_order_ref: None,
                resolved_at_utc: None,
                resolution_note: Some("dry-run preview (not persisted)".into()),
                sector: item.sector,
                industry: item.industry,
            });
        } else {
            let rec = approval_queue.enqueue_with_metadata(
                &config.agent_id,
                config.execution_env,
                item.order,
                item.observed_spot,
                item.exposure_notional,
                item.verdict.matched_rule_ids,
                item.verdict.explanation,
                ttl_secs,
                now_utc,
                ApprovalMetadata {
                    sector: item.sector,
                    industry: item.industry,
                },
            )?;
            if let Some(ref webhook) = config.approval_webhook_url {
                if let Err(err) = notify_pending_approval_webhook(webhook, &rec).await {
                    tracing::warn!(
                        intent_id = %rec.intent_id,
                        error = %err,
                        "approval webhook notification failed (intent remains queued locally)"
                    );
                }
            }
            tracing::info!(
                intent_id = %rec.intent_id,
                symbol = %rec.order.symbol,
                notional_usd = %rec.notional_usd,
                sha256 = %rec.intent_sha256,
                "Stage B permission policy queued order for human approval"
            );
            orders_pending_approval.push(rec);
        }
    }

    let risk_ctx = RiskEvalContext {
        now_utc,
        open_orders: &open_orders,
        agent_order_prefix: Some(&agent_prefix),
        market_clock: Some(&market_clock),
        asset_specs: &asset_specs,
        live_quotes: &live_quotes,
        daily_stats: daily_stats.as_ref(),
        kill_switch_active,
        kill_switch_allow_risk_reducing: config.kill_switch_allow_risk_reducing,
        is_live: broker.is_live(),
        managed_symbols_allowlist: managed_set.as_ref(),
        schedule_mode: effective_clock_mode,
        broker_supports_bracket_orders: broker_caps.supports_bracket_orders,
        wash_sale_cooldowns: &wash_sale_cooldowns,
    };

    // 8. Local DLP pre-flight scan BEFORE any telemetry push or broker commit
    if telemetry_enabled {
        let dlp_analysis = scan_json(&decision.run_analysis, DlpScanMode::TelemetryPayload)?;
        if !dlp_analysis.passed {
            return Err(EngineError::DlpBlocked(dlp_analysis));
        }
        let dlp_orders = scan_json(&approved_orders, DlpScanMode::TelemetryPayload)?;
        if !dlp_orders.passed {
            return Err(EngineError::DlpBlocked(dlp_orders));
        }
        let dlp_metrics = scan_json(
            &(&decision.cited_metrics, &decision.ground_truth_snapshot_id),
            DlpScanMode::TelemetryPayload,
        )?;
        if !dlp_metrics.passed {
            return Err(EngineError::DlpBlocked(dlp_metrics));
        }
    }

    // Collect tracked exit & entry order IDs from PendingExitPlans so agent-managed exits
    // (gateway `exit_*` orders and tracked bracket/OCO child legs) participate cleanly in
    // cancel-before-close without being misclassified as foreign manual orders.
    let mut tracked_exit_order_ids: HashSet<String> = HashSet::new();
    let mut tracked_entry_order_ids: HashSet<String> = HashSet::new();
    for plan in runtime_state.pending_exit_plans.values() {
        if !plan.entry_order_id.trim().is_empty() {
            tracked_entry_order_ids.insert(plan.entry_order_id.clone());
        }
        for eid in &plan.exit_order_ids {
            if !eid.trim().is_empty() {
                tracked_exit_order_ids.insert(eid.clone());
            }
        }
    }

    // 9. P0-1 & P0-2: Agent-scoped Open-Order Reconciliation (NEVER cancels foreign/manual orders;
    //    verifies terminal status + final_filled_qty on EVERY cancelled order; fails closed on poll error!)
    let reconciliation = reconcile_open_orders(
        broker,
        &risk_policy,
        &mut pre_snapshot,
        &spot_prices,
        &open_orders,
        &agent_prefix,
        &tracked_exit_order_ids,
        &tracked_entry_order_ids,
        approved_orders,
        &mut rejected_orders,
        &risk_ctx,
        opts.dry_run,
    )
    .await?;
    let approved_orders = reconciliation.orders_to_submit;
    let orders_cancelled = stale_entries_cancelled + reconciliation.orders_cancelled;
    let orders_skipped_duplicate = reconciliation.orders_skipped_duplicate;

    // 9b. Execute deterministic AI resting-exit `order_adjustments` (modify target/stop via
    //     `replace_order` with verified cancel+replace fallback, OR attach resting exit to an
    //     `UNPROTECTED_HOLDING` when `order_id == None`). Skip symbols that already have a
    //     closing `SELL` approved in `approved_orders` so adjustments never fight an early close.
    let closing_symbols_in_batch: BTreeSet<String> = approved_orders
        .iter()
        .filter(|o| o.side == OrderSide::Sell)
        .map(|o| canonicalize_symbol(&o.symbol))
        .filter(|s| !s.is_empty())
        .collect();
    let orders_adjusted = if !opts.dry_run
        && dexter_report.passed
        && !decision.order_adjustments.is_empty()
    {
        execute_order_adjustments(
            config,
            broker,
            &broker_caps,
            &pre_snapshot,
            &open_orders,
            managed_set.as_ref(),
            &closing_symbols_in_batch,
            temp_ctx.market_session.as_ref(),
            &run_id,
            &decision.order_adjustments,
            &mut runtime_state,
        )
        .await
    } else {
        0
    };

    // 10. Per-order pre-trade SHA-256 intent commit (`#326` #1) + local broker execution
    let mut intent_commit_ids: Vec<String> = Vec::new();
    let mut fill_commit_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut fills_executed = Vec::new();
    let mut orders_pending: usize = 0;
    let mut telemetry_errors: Vec<String> = Vec::new();
    let mut submit_attempts: usize = 0;

    let mut completed_pending_refs: BTreeSet<String> = BTreeSet::new();
    if !opts.dry_run {
        for (idx, order) in approved_orders.iter().enumerate() {
            let risk_effect = risk_effect_by_coid
                .get(&order.client_order_id)
                .copied()
                .unwrap_or_else(|| {
                    // Never classified in Stage B (should not happen): classify conservatively.
                    ProFormaBook::new(&pre_snapshot.positions, &open_orders, Some(&agent_prefix))
                        .classify(order)
                        .1
                });

            // P1-2: check kill switch & Turbo revocation before writing ledger or committing intent.
            if is_kill_switch_active(config)
                && !(config.kill_switch_allow_risk_reducing
                    && risk_effect == PermissionRiskEffect::RiskReducing)
            {
                tracing::warn!(symbol = %order.symbol, "kill switch engaged before submission; blocking order");
                rejected_orders.push(RejectedOrder {
                    order: order.clone(),
                    code: "KILL_SWITCH_ACTIVE".to_string(),
                    reason: "kill switch engaged immediately before broker submission".to_string(),
                });
                continue;
            }
            if turbo_granted_coids.contains(&order.client_order_id) && is_turbo_revoked(config) {
                tracing::warn!(symbol = %order.symbol, "Turbo revoked before submission; blocking Turbo-granted order");
                rejected_orders.push(RejectedOrder {
                    order: order.clone(),
                    code: "TURBO_REVOKED_BEFORE_SUBMIT".to_string(),
                    reason: "Turbo Mode was revoked after Stage B granted this order; not submitting".to_string(),
                });
                continue;
            }

            let spot = spot_prices.get(&order.symbol).copied();
            let order_notional = compute_order_exposure_notional(
                order,
                spot.or(order.limit_price).unwrap_or(FixedDecimal::ZERO),
            );

            // P0-2: persist the velocity intent BEFORE intent commit and broker submission.
            let must_persist_ledger = ledger_required_for_effect(
                config.permission_policy.as_ref(),
                config.execution_env,
                broker.is_live(),
                risk_effect,
            );
            let ledger_entry = VelocityEntry {
                timestamp_utc: Utc::now().to_rfc3339(),
                agent_id: config.agent_id.clone(),
                execution_env: config.execution_env,
                symbol: order.symbol.clone(),
                notional_usd: order_notional,
                risk_effect,
                client_order_id: order.client_order_id.clone(),
            };
            let ledger_persisted = match velocity_ledger.record_entry(ledger_entry, Utc::now()) {
                Ok(()) => true,
                Err(err) if must_persist_ledger => {
                    tracing::error!(
                        symbol = %order.symbol,
                        path = %velocity_ledger.path().display(),
                        error = %err,
                        "velocity ledger persist failed; aborting submission fail-closed"
                    );
                    rejected_orders.push(RejectedOrder {
                        order: order.clone(),
                        code: "VELOCITY_LEDGER_IO_ERROR".to_string(),
                        reason: format!(
                            "failed to persist velocity ledger {} before submission: {err}",
                            velocity_ledger.path().display()
                        ),
                    });
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        symbol = %order.symbol,
                        error = %err,
                        "velocity ledger persist failed (not enforced for this order); continuing"
                    );
                    false
                }
            };

            let mut order_commit_pair: Option<(String, String)> = None;
            if telemetry_enabled && config.commit_intents {
                let reveal_nonce = Uuid::new_v4().to_string();
                let commit_sha256 = compute_intent_commit_sha256(
                    &config.agent_id,
                    &order.symbol,
                    order.side.as_wire_str(),
                    &reveal_nonce,
                );
                let commit_req = TelemetryIntentCommitRequest {
                    agent_id: config.agent_id.clone(),
                    idempotency_key: format!("commit-{run_id}-{idx}"),
                    commit_sha256,
                    client_committed_at_utc: Utc::now().to_rfc3339(),
                };
                // The client honors `Retry-After` on 429/503. On final failure we degrade
                // cleanly: the order is still submitted (its fill is simply unverified) and
                // every already-submitted order keeps its tracking.
                match client.commit_intent(&config.agent_id, &commit_req).await {
                    Ok(commit_resp) if !commit_resp.intent_commit_id.is_empty() => {
                        intent_commit_ids.push(commit_resp.intent_commit_id.clone());
                        order_commit_pair = Some((commit_resp.intent_commit_id, reveal_nonce));
                    }
                    Ok(_) => {
                        telemetry_errors.push(format!(
                            "intent commit for {} returned an empty intent_commit_id",
                            order.symbol
                        ));
                    }
                    Err(err) => {
                        let msg = redact_secrets(&err.to_string(), &[]);
                        tracing::warn!(
                            symbol = %order.symbol,
                            error = %msg,
                            "pre-trade intent commit failed; submitting without commit (fill will be unverified)"
                        );
                        telemetry_errors.push(format!("intent commit failed for {}: {msg}", order.symbol));
                    }
                }
            }

            // P1-2: re-check IMMEDIATELY before broker.submit_order() (in case toggled during commit).
            if is_kill_switch_active(config)
                && !(config.kill_switch_allow_risk_reducing
                    && risk_effect == PermissionRiskEffect::RiskReducing)
            {
                if ledger_persisted {
                    let _ = velocity_ledger.remove_entry(&order.client_order_id);
                }
                rejected_orders.push(RejectedOrder {
                    order: order.clone(),
                    code: "KILL_SWITCH_ACTIVE".to_string(),
                    reason: "kill switch engaged immediately before broker submission".to_string(),
                });
                continue;
            }
            if turbo_granted_coids.contains(&order.client_order_id) && is_turbo_revoked(config) {
                if ledger_persisted {
                    let _ = velocity_ledger.remove_entry(&order.client_order_id);
                }
                rejected_orders.push(RejectedOrder {
                    order: order.clone(),
                    code: "TURBO_REVOKED_BEFORE_SUBMIT".to_string(),
                    reason: "Turbo Mode was revoked after Stage B granted this order; not submitting".to_string(),
                });
                continue;
            }

            let close_avg_cost = if risk_effect == PermissionRiskEffect::RiskReducing {
                pre_snapshot
                    .positions
                    .iter()
                    .find(|p| symbols_equal(&p.symbol, &order.symbol))
                    .map(|p| p.avg_cost)
                    .filter(|c| c.is_positive())
            } else {
                None
            };

            let effective_rationale = resolve_order_rationale(order, &decision.run_analysis);
            submit_attempts += 1;
            match broker.submit_order(order, spot).await {
                Ok(OrderSubmission::Filled(mut fill)) => {
                    if is_generic_or_empty_fill_rationale(&fill.rationale)
                        && !effective_rationale.is_empty()
                    {
                        fill.rationale = effective_rationale;
                    }
                    if fill.realized_pnl.is_zero() {
                        if let Some(avg_cost) = close_avg_cost {
                            fill.realized_pnl = compute_close_realized_pnl(&fill, avg_cost);
                        }
                    }
                    if let Some(pair) = order_commit_pair {
                        fill_commit_map.insert(fill.client_fill_id.clone(), pair);
                    }
                    runtime_state.add_realized_pnl(fill.realized_pnl);
                    runtime_state.apply_fill_outcome(classify_fill_outcome(&fill, close_avg_cost));
                    if fill.side == OrderSide::Sell && fill.realized_pnl.is_negative() {
                        let loss_recs = crate::wash_sale::extract_realized_loss_records_from_fills(
                            std::slice::from_ref(fill.as_ref()),
                        );
                        runtime_state.record_wash_sale_losses(&loss_recs, Utc::now());
                    }

                    // Persist PendingExitPlan for opening BUY entries & trigger idempotent exit
                    // arming on instant fill (no-op if broker bracket or gateway already armed it!).
                    let is_opening_buy = order.side == OrderSide::Buy
                        && risk_effect != PermissionRiskEffect::RiskReducing;
                    let has_explicit_exit_plan =
                        order.take_profit_price.is_some() || order.stop_loss_price.is_some();
                    if is_opening_buy && has_explicit_exit_plan {
                        let now_iso = Utc::now().to_rfc3339();
                        let bracket_native = order.order_class == Some(OrderClass::Bracket);
                        let plan = PendingExitPlan {
                            entry_order_id: fill.broker_order_ref.clone(),
                            client_order_id: order.client_order_id.clone(),
                            symbol: canonicalize_symbol(&order.symbol),
                            asset_type: order.asset_type,
                            side: order.side,
                            qty: fill.quantity,
                            entry_price: Some(fill.fill_price),
                            take_profit_price: order.take_profit_price,
                            stop_loss_price: order.stop_loss_price,
                            stop_loss_limit_price: order.stop_loss_limit_price,
                            bracket_attached_natively: bracket_native,
                            exit_order_ids: Vec::new(),
                            status: if bracket_native {
                                PendingExitPlanStatus::ProtectedByNativeBracket
                            } else {
                                PendingExitPlanStatus::AwaitingEntryFill
                            },
                            created_at_utc: now_iso.clone(),
                            updated_at_utc: now_iso,
                        };
                        runtime_state.record_pending_exit_plan(plan);
                        if !bracket_native && risk_policy.auto_place_exit_orders {
                            persist_runtime_state(
                                &state_store,
                                &runtime_state,
                                &completed_pending_refs,
                                state_writable,
                            );
                            let instant_ev = OrderFillCallbackEvent {
                                fill_id: fill.client_fill_id.clone(),
                                order_id: fill.broker_order_ref.clone(),
                                client_order_id: order.client_order_id.clone(),
                                parent_order_id: None,
                                plugin_id: broker.name().to_string(),
                                symbol: canonicalize_symbol(&fill.symbol),
                                asset_type: match fill.asset_type {
                                    AssetType::Option => "option".to_string(),
                                    _ => "equity".to_string(),
                                },
                                side: "buy".to_string(),
                                filled_qty: fill.quantity.to_string(),
                                filled_avg_price: fill.fill_price.to_string(),
                                order_status: "filled".to_string(),
                                order_class: order
                                    .order_class
                                    .unwrap_or_default()
                                    .as_wire_str()
                                    .to_string(),
                                has_active_child_legs: false,
                                armed_exit_order_ids: Vec::new(),
                                occurred_at_utc: fill.executed_at_utc.clone(),
                            };
                            if let Ok(outcome) = ExitOrderManager::on_entry_fill(
                                broker,
                                &state_store,
                                &risk_policy,
                                &instant_ev,
                            )
                            .await
                            {
                                tracing::info!(
                                    symbol = %fill.symbol,
                                    outcome = ?outcome,
                                    "post-instant-fill automatic exit reconciliation complete"
                                );
                                if let Ok(disk_st) = state_store.load() {
                                    runtime_state.merge_external_pending_orders(
                                        &disk_st,
                                        &completed_pending_refs,
                                    );
                                }
                            }
                        }
                    }

                    fills_executed.push(*fill);
                }
                Ok(OrderSubmission::Pending {
                    broker_order_ref,
                    status,
                    ..
                }) => {
                    orders_pending += 1;
                    // P1-10: persist the commit/reveal pair + AI rationale so a delayed fill on a
                    // later cycle reveals the exact intent commit, preserves the AI reasoning, and
                    // updates the loss streak once.
                    let (commit_id, nonce) = order_commit_pair.unwrap_or_default();
                    let now_iso = Utc::now().to_rfc3339();
                    runtime_state.record_pending_order(
                        &broker_order_ref,
                        PendingOrderRecord {
                            client_order_id: order.client_order_id.clone(),
                            symbol: order.symbol.clone(),
                            side: order.side,
                            intent_commit_id: commit_id,
                            intent_reveal_nonce: nonce,
                            close_avg_cost,
                            created_at_utc: now_iso.clone(),
                            streak_applied: false,
                            rationale: effective_rationale,
                            run_id: run_id.clone(),
                            completed: false,
                        },
                    );
                    let is_opening_buy = order.side == OrderSide::Buy
                        && risk_effect != PermissionRiskEffect::RiskReducing;
                    let has_explicit_exit_plan =
                        order.take_profit_price.is_some() || order.stop_loss_price.is_some();
                    if is_opening_buy && has_explicit_exit_plan {
                        let bracket_native = order.order_class == Some(OrderClass::Bracket);
                        runtime_state.record_pending_exit_plan(PendingExitPlan {
                            entry_order_id: broker_order_ref.clone(),
                            client_order_id: order.client_order_id.clone(),
                            symbol: canonicalize_symbol(&order.symbol),
                            asset_type: order.asset_type,
                            side: order.side,
                            qty: order.quantity,
                            entry_price: order.limit_price.or(spot),
                            take_profit_price: order.take_profit_price,
                            stop_loss_price: order.stop_loss_price,
                            stop_loss_limit_price: order.stop_loss_limit_price,
                            bracket_attached_natively: bracket_native,
                            exit_order_ids: Vec::new(),
                            status: PendingExitPlanStatus::AwaitingEntryFill,
                            created_at_utc: now_iso.clone(),
                            updated_at_utc: now_iso,
                        });
                    }
                    tracing::info!(
                        symbol = %order.symbol,
                        broker_order_ref = %broker_order_ref,
                        status = %status,
                        "order accepted by broker and resting/non-terminal; skipping phantom fill telemetry"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        symbol = %order.symbol,
                        client_order_id = %order.client_order_id,
                        error = %err,
                        "broker rejected or failed order; recording rejection and preserving telemetry for any completed fills"
                    );
                    if ledger_persisted && is_definitive_broker_rejection(&err) {
                        if let Err(rm_err) = velocity_ledger.remove_entry(&order.client_order_id) {
                            tracing::warn!(
                                error = %rm_err,
                                "failed to remove rejected order from velocity ledger (conservative over-count)"
                            );
                        }
                    }
                    rejected_orders.push(RejectedOrder {
                        order: order.clone(),
                        code: "BROKER_ORDER_REJECTED".to_string(),
                        reason: err.to_string(),
                    });
                }
            }
        }
        persist_runtime_state(
            &state_store,
            &runtime_state,
            &completed_pending_refs,
            state_writable,
        );
    }

    let intent_commit_id = intent_commit_ids.first().cloned();

    // 11. Refresh post-trade local broker snapshot & push one-way telemetry. Post-execution
    //     telemetry is strictly best-effort: failures are logged (redacted) and never abort the
    //     cycle after orders were submitted.
    let mut post_trade_snapshot = broker.get_account_snapshot().await?;
    let completed_at_utc = Utc::now().to_rfc3339();
    let mut fill_ids_this_cycle: BTreeSet<String> = BTreeSet::new();

    if telemetry_enabled && !fills_executed.is_empty() {
        let report = push_fills_batched(
            config,
            client,
            &run_id,
            "fills",
            execution_env_wire,
            &fills_executed,
            &fill_commit_map,
            None,
        )
        .await;
        if !report.synced_ids.is_empty() {
            broker.mark_fills_synced(&report.synced_ids).await;
            runtime_state.mark_synced(&report.synced_ids);
        }
        telemetry_errors.extend(report.errors);
    }
    for f in &fills_executed {
        fill_ids_this_cycle.insert(f.client_fill_id.clone());
    }

    // 11a. Poll broker for delayed / historical fills BEFORE building the snapshot so newly
    //      settled realized P&L & loss streaks are immediately reflected in snapshot telemetry,
    //      while deferring the HTTP `fills-sync` POST until AFTER `push_snapshot` and `push_run`
    //      so a large backlog can NEVER rate-limit starve `push_run`!
    //      Refresh any out-of-band `pending_orders` persisted concurrently (e.g. via Stage B
    //      manual approval while this cycle's AI turn was running) so their rationale hydrates.
    if !opts.dry_run && state_writable {
        if let Ok(disk_state) = state_store.load() {
            runtime_state.merge_external_pending_orders(&disk_state, &completed_pending_refs);
        }
    }
    let mut fresh_delayed_fills: Vec<BrokerFill> = Vec::new();
    if !opts.dry_run && (telemetry_enabled || runtime_state.has_active_pending_orders()) {
        let fill_prefix = if config.sync_all_account_fills {
            None
        } else {
            Some(agent_prefix.as_str())
        };
        match broker.list_recent_fills(fill_prefix).await {
            Ok(recent_fills) => {
                for mut f in recent_fills {
                    if fill_ids_this_cycle.contains(&f.client_fill_id)
                        || runtime_state.is_fill_known(&f.client_fill_id)
                        || (!telemetry_enabled
                            && runtime_state.is_fill_locally_recorded(&f.client_fill_id))
                    {
                        continue;
                    }
                    if is_generic_or_empty_fill_rationale(&f.rationale) {
                        if let Some(saved_rationale) = runtime_state.rationale_for_fill(&f) {
                            f.rationale = saved_rationale;
                        }
                    }
                    if f.realized_pnl.is_zero() {
                        if let Some(avg_cost) = runtime_state.close_avg_cost_for_fill(&f) {
                            f.realized_pnl = compute_close_realized_pnl(&f, avg_cost);
                        }
                    }
                    if !runtime_state.is_fill_locally_recorded(&f.client_fill_id) {
                        runtime_state.apply_delayed_fill_streak(&f);
                        runtime_state.add_realized_pnl(f.realized_pnl);
                    }
                    fresh_delayed_fills.push(f);
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to poll recent broker fills for delayed telemetry sync; continuing cycle"
                );
            }
        }
    }
    if post_trade_snapshot.realized_pnl.is_zero()
        && !runtime_state.cumulative_realized_pnl().is_zero()
    {
        post_trade_snapshot.realized_pnl = runtime_state.cumulative_realized_pnl();
    }

    // Capture UI-friendly summary metadata before `decision` fields are moved into telemetry.
    let ui_cap_dep = crate::adapters::build_capital_deployment(&post_trade_snapshot, &[]);
    let ui_posture = decision
        .run_analysis
        .capital_deployment
        .as_ref()
        .map(|c| c.posture.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| ui_cap_dep.posture.clone());
    let ui_reviewed_symbols: Vec<UiReviewedSymbol> = decision
        .run_analysis
        .reviewed_investments
        .iter()
        .map(|inv| UiReviewedSymbol {
            symbol: canonicalize_symbol(&inv.symbol),
            verdict: inv.verdict.clone(),
            outcome: inv.outcome.clone(),
            conviction: inv.conviction,
            spot_price: inv.spot_price,
            decision_reason: inv.decision_reason.clone(),
        })
        .collect();

    // Ensure valid ground_truth_snapshot_id & verified baseline cited_metrics on pure stand-pat
    // cycles so deterministic / stand-pat runs never land with empty snapshot_id and 0.0 grounding.
    if decision.ground_truth_snapshot_id.trim().is_empty() && !packs_vec.is_empty() {
        decision.ground_truth_snapshot_id = temp_ctx.primary_ground_truth_snapshot_id();
    }
    let mut telemetry_cited_metrics = if packs_vec.is_empty() {
        decision.cited_metrics.clone()
    } else {
        filter_cited_metrics(&decision.cited_metrics, &packs_vec)
    };
    telemetry_cited_metrics.retain(|_, v| v.is_finite());
    if telemetry_cited_metrics.is_empty() && orders_proposed == 0 && !packs_vec.is_empty() {
        telemetry_cited_metrics = build_stand_pat_baseline_cited_metrics(&packs_vec);
        if !telemetry_cited_metrics.is_empty() {
            dexter_report = verify_grounding(&telemetry_cited_metrics, &packs_vec);
        }
    }

    if telemetry_enabled {
        match build_snapshot_request(
            &config.agent_id,
            &format!("snap-{run_id}"),
            execution_env_wire,
            &post_trade_snapshot,
        ) {
            Ok(snap_req) => {
                if let Err(err) = client.push_snapshot(&config.agent_id, &snap_req).await {
                    let msg = redact_secrets(&err.to_string(), &[]);
                    tracing::warn!(error = %msg, "snapshot telemetry push failed; continuing");
                    telemetry_errors.push(format!("snapshot push failed: {msg}"));
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "snapshot telemetry encoding failed; continuing");
                telemetry_errors.push(format!("snapshot encoding failed: {err}"));
            }
        }

        sanitize_run_analysis_floats(&mut decision.run_analysis);

        let run_req = TelemetryRunRequest {
            agent_id: config.agent_id.clone(),
            idempotency_key: format!("run-{run_id}"),
            run_id: run_id.clone(),
            execution_env: execution_env_wire,
            run_analysis: decision.run_analysis,
            template_id: template.slug.clone(),
            template_version: template.version.clone(),
            template_sha256: template.content_sha256.clone(),
            ground_truth_snapshot_id: decision.ground_truth_snapshot_id,
            cited_metrics: telemetry_cited_metrics,
            started_at_utc,
            completed_at_utc,
        };
        if let Err(err) = client.push_run(&config.agent_id, &run_req).await {
            let msg = redact_secrets(&err.to_string(), &[]);
            tracing::warn!(error = %msg, "run telemetry push failed; continuing");
            telemetry_errors.push(format!("run push failed: {msg}"));
        }

        // Sync active non-secret local configuration snapshot to Cloud UI on every cycle.
        let strict_swarm_only = env_is_truthy("QUANTVIBE_STRICT_SWARM_ONLY");
        let cfg_req = build_config_sync_request(
            config,
            false,
            is_kill_switch_active(config),
            strict_swarm_only,
            None,
            "cycle",
        );
        if let Err(err) = client.push_config(&config.agent_id, &cfg_req).await {
            match err {
                QuantVibeClientError::HttpStatus { status: 404 | 405, .. } => {
                    tracing::debug!("platform server does not yet expose /telemetry/config; skipping");
                }
                other => {
                    let msg = redact_secrets(&other.to_string(), &[]);
                    tracing::warn!(error = %msg, "config sync push failed; continuing");
                    telemetry_errors.push(format!("config sync failed: {msg}"));
                }
            }
        }
    }

    // 11b. Delayed (resting-order / historical) fill HTTP sync AFTER `push_snapshot` & `push_run`
    //      so catch-up batches can never rate-limit starve core run telemetry.
    let mut delayed_fills_synced: usize = 0;
    let mut synced_delayed_fills_for_ui: Vec<BrokerFill> = Vec::new();
    if !opts.dry_run && !fresh_delayed_fills.is_empty() {
        if telemetry_enabled {
            let mut delayed_commit_map: BTreeMap<String, (String, String)> = BTreeMap::new();
            // Each pre-committed intent can only be revealed to a single fill; when an order
            // settles via multiple partial fills in one batch, only the first fill claims the
            // commit pair so subsequent partial fills are not rejected with 422 intent_reveal_mismatch.
            let mut claimed_commits: HashSet<String> = HashSet::new();
            for f in &fresh_delayed_fills {
                if let Some(pair) = runtime_state.commit_for_fill(f) {
                    if claimed_commits.insert(pair.0.clone()) {
                        delayed_commit_map.insert(f.client_fill_id.clone(), pair);
                    }
                }
            }
            let report = push_fills_batched(
                config,
                client,
                &run_id,
                "fills-sync",
                execution_env_wire,
                &fresh_delayed_fills,
                &delayed_commit_map,
                Some(DelayedSyncBudget::default()),
            )
            .await;
            delayed_fills_synced = report.synced_ids.len();
            if !report.synced_ids.is_empty() {
                broker.mark_fills_synced(&report.synced_ids).await;
                runtime_state.mark_synced(&report.synced_ids);
                runtime_state.mark_locally_recorded(&report.synced_ids);
            }
            if !report.unverifiable_ids.is_empty() {
                runtime_state.mark_unverifiable(&report.unverifiable_ids);
            }
            let synced_set: BTreeSet<&String> = report.synced_ids.iter().collect();
            let done: BTreeSet<&String> = report
                .synced_ids
                .iter()
                .chain(report.unverifiable_ids.iter())
                .collect();
            for f in &fresh_delayed_fills {
                if synced_set.contains(&f.client_fill_id) {
                    synced_delayed_fills_for_ui.push(f.clone());
                }
                if done.contains(&f.client_fill_id) {
                    runtime_state.complete_pending_order(&f.broker_order_ref);
                    completed_pending_refs.insert(f.broker_order_ref.trim().to_string());
                }
            }
            telemetry_errors.extend(report.errors);
        } else {
            let local_ids: Vec<String> = fresh_delayed_fills
                .iter()
                .map(|f| f.client_fill_id.clone())
                .collect();
            runtime_state.mark_locally_recorded(&local_ids);
            for f in &fresh_delayed_fills {
                synced_delayed_fills_for_ui.push(f.clone());
                runtime_state.complete_pending_order(&f.broker_order_ref);
                completed_pending_refs.insert(f.broker_order_ref.trim().to_string());
            }
        }
    }

    persist_runtime_state(
        &state_store,
        &runtime_state,
        &completed_pending_refs,
        state_writable,
    );

    for rej in &rejected_orders {
        tracing::warn!(
            run_id = %run_id,
            symbol = %rej.order.symbol,
            side = %rej.order.side.as_wire_str(),
            code = %rej.code,
            reason = %rej.reason,
            "order rejected during cycle validation/execution"
        );
    }

    let summary = CycleSummary {
        run_id,
        agent_id: config.agent_id.clone(),
        template_slug: template.slug,
        template_version: template.version,
        template_sha256: template.content_sha256,
        adapter: adapter.name().to_string(),
        broker: broker.name().to_string(),
        dry_run: opts.dry_run,
        telemetry_pushed: telemetry_enabled,
        intent_commit_id,
        intent_commit_ids,
        orders_proposed,
        orders_approved: if opts.dry_run {
            approved_orders.len()
        } else {
            submit_attempts
        },
        orders_cancelled,
        orders_skipped_duplicate,
        orders_adjusted,
        orders_pending,
        unprotected_holdings,
        orders_pending_approval,
        orders_rejected: rejected_orders,
        permission_feedback,
        permission_verdicts,
        permission_adaptation_attempts,
        fills_executed,
        delayed_fills_synced,
        telemetry_errors,
        subscription_warnings,
        dexter_report,
        post_trade_snapshot,
    };

    if !opts.dry_run {
        UiHistoryStore::from_config(config).record_cycle(
            &summary,
            &synced_delayed_fills_for_ui,
            ui_cap_dep.invested_pct,
            ui_cap_dep.cash_pct,
            &ui_posture,
            ui_reviewed_symbols,
        );
    }

    if !opts.dry_run {
        crate::notify::notify_cycle_summary(config, &summary).await;
    }

    Ok(summary)
}

fn is_generic_or_empty_fill_rationale(rationale: &str) -> bool {
    let trimmed = rationale.trim();
    trimmed.is_empty()
        || trimmed.starts_with("Synced Alpaca ")
        || trimmed.starts_with("Synced trade_gateway ")
}

fn truncate_concise_rationale(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let take = max_chars.saturating_sub(3);
    let prefix: String = trimmed.chars().take(take).collect();
    format!("{}...", prefix.trim_end())
}

/// Resolves the best human-readable AI rationale to attach to a submitted order / delayed fill:
/// prefers the explicit `order.rationale`, falling back to a concise run thesis for the symbol
/// (`reviewed_investments.decision_reason` / `opinion_summary`), then `capital_deployment.rationale`,
/// then the final `thinking_process` conclusion/reasoning.
fn resolve_order_rationale(
    order: &OrderIntent,
    run_analysis: &crate::wire::AutoTradeRunAnalysisProto,
) -> String {
    let explicit = order.rationale.trim();
    if !explicit.is_empty() {
        return explicit.to_string();
    }
    if let Some(inv) = run_analysis
        .reviewed_investments
        .iter()
        .find(|inv| symbols_equal(&inv.symbol, &order.symbol))
    {
        if !inv.decision_reason.trim().is_empty() {
            return truncate_concise_rationale(&inv.decision_reason, 280);
        }
        if !inv.opinion_summary.trim().is_empty() {
            return truncate_concise_rationale(&inv.opinion_summary, 280);
        }
    }
    if let Some(ref cd) = run_analysis.capital_deployment {
        if !cd.rationale.trim().is_empty() {
            return truncate_concise_rationale(&cd.rationale, 280);
        }
    }
    for step in run_analysis.thinking_process.iter().rev() {
        if !step.conclusion.trim().is_empty() {
            return truncate_concise_rationale(&step.conclusion, 280);
        }
        if !step.reasoning.trim().is_empty() {
            return truncate_concise_rationale(&step.reasoning, 280);
        }
    }
    String::new()
}

fn persist_runtime_state(
    store: &RuntimeStateStore,
    state: &AgentRuntimeState,
    completed_pending_refs: &BTreeSet<String>,
    writable: bool,
) {
    if !writable {
        return;
    }
    let res = store.update(|disk| {
        let mut merged = state.clone();
        merged.merge_external_pending_orders(disk, completed_pending_refs);
        *disk = merged;
    });
    if let Err(err) = res {
        tracing::warn!(
            path = %store.path().display(),
            error = %err,
            "failed to persist runtime state (fill-sync cursor / commits / streaks)"
        );
    }
}

/// Anti-conviction-gaming clamp on the retry turn: `min(original, revised)` for symbols seen on
/// Turn 0, and conviction `0` for any symbol first introduced on the retry.
pub fn clamp_retry_convictions(
    retry_decision: &mut AdapterDecision,
    orig_convictions: &BTreeMap<String, i32>,
) {
    for inv in &mut retry_decision.run_analysis.reviewed_investments {
        let s = canonicalize_symbol(&inv.symbol);
        inv.conviction = match orig_convictions.get(&s) {
            Some(&orig_c) => clamp_retry_conviction(orig_c, inv.conviction),
            None => 0,
        };
    }
}

/// Effective conviction for Stage B: on the retry turn (`upper_bounds` present) a symbol that had
/// no Turn-0 conviction is bounded to `0`.
fn bounded_conviction(
    raw: Option<i32>,
    symbol: &str,
    upper_bounds: Option<&BTreeMap<String, i32>>,
) -> Option<i32> {
    let Some(bounds) = upper_bounds else {
        return raw;
    };
    match bounds.get(&canonicalize_symbol(symbol)) {
        Some(&orig_c) => Some(clamp_retry_conviction(orig_c, raw.unwrap_or(orig_c))),
        None => Some(0),
    }
}

struct PendingReviewItem {
    order: OrderIntent,
    observed_spot: FixedDecimal,
    exposure_notional: FixedDecimal,
    verdict: PermissionVerdict,
    sector: Option<String>,
    industry: Option<String>,
}

struct PipelineEvaluation {
    now_utc: chrono::DateTime<Utc>,
    open_orders: Vec<OpenOrder>,
    pre_snapshot: AccountSnapshot,
    spot_prices: BTreeMap<String, FixedDecimal>,
    live_quotes: BTreeMap<String, LiveQuote>,
    asset_specs: BTreeMap<String, AssetSpec>,
    daily_stats: Option<DailyOrderStats>,
    packs_vec: Vec<GroundTruthPackProto>,
    dexter_report: DexterReport,
    /// True when Dexter actually gated Stage A-approved orders this turn.
    dexter_gated: bool,
    approved_orders: Vec<OrderIntent>,
    rejected_orders: Vec<RejectedOrder>,
    pending_review_items: Vec<PendingReviewItem>,
    permission_feedback: Vec<PermissionFeedback>,
    permission_verdicts: Vec<PermissionVerdict>,
    /// Batch-aware pro-forma risk effect per `client_order_id` (reused for the ledger entry).
    risk_effect_by_coid: BTreeMap<String, PermissionRiskEffect>,
    /// Orders whose Stage B grant came from Turbo Mode (re-checked against revocation pre-submit).
    turbo_granted_coids: BTreeSet<String>,
}

/// Evaluates Stage A hard risk/preflight + Dexter <= 1.0% grounding + Stage B TradePermissionPolicy v2
/// from scratch for an adapter decision turn (used identically on Turn 0 AND bounded 1-retry adaptation!).
#[allow(clippy::too_many_arguments)]
async fn evaluate_decision_pipeline(
    config: &AgentConfig,
    client: &QuantVibeClient,
    broker: &dyn Broker,
    risk_policy: &RiskPolicy,
    market_clock: &MarketClock,
    approval_queue: &ApprovalQueue,
    velocity_ledger: &VelocityLedger,
    agent_prefix: &str,
    run_id: &str,
    attempt_idx: usize,
    temp_ctx: &mut CycleContext,
    decision: &mut AdapterDecision,
    mut open_orders: Vec<OpenOrder>,
    mut pre_snapshot: AccountSnapshot,
    managed_set: Option<&BTreeSet<String>>,
    rt: &PipelineRuntime,
    prefetched_asset_specs: &BTreeMap<String, AssetSpec>,
    conviction_upper_bounds: Option<&BTreeMap<String, i32>>,
) -> Result<PipelineEvaluation, EngineError> {
    let kill_switch_active = rt.kill_switch_active;
    let turbo_revoked = rt.turbo_revoked;
    // P0-1: Unconditionally overwrite every proposed order's `client_order_id` with our
    // deterministic agent-scoped ID (`qv-{sha256(agent_id)[..8]}-{det_hash20}`).
    let cycle_tag = if attempt_idx == 0 {
        run_id.to_string()
    } else {
        format!("{run_id}-adapt{attempt_idx}")
    };
    for (idx, ord) in decision.orders.iter_mut().enumerate() {
        ord.symbol = canonicalize_symbol(&ord.symbol);
        ord.client_order_id = compute_agent_client_order_id(&config.agent_id, &cycle_tag, idx, ord);
    }

    // Fetch verified GroundTruthPacks and desk cards (sector/industry metadata) for any
    // traded, reviewed, or cited symbols not yet fetched (skipped cleanly in standalone or
    // platform-offline mode, then hydrated directly from live broker quotes).
    let decision_syms = collect_decision_symbols(decision);
    let hydrated_occ_syms: BTreeSet<String> = temp_ctx
        .ground_truth
        .values()
        .flat_map(|p| p.hydrated_options.iter())
        .map(|o| canonicalize_symbol(&o.occ_symbol))
        .filter(|s| !s.is_empty())
        .collect();
    let mut missing_quote_syms: Vec<String> = Vec::new();
    let mut gt_sub_blocked = rt.gt_sub_blocked;
    let mut dc_sub_blocked = rt.dc_sub_blocked;
    let mut platform_unreachable = rt.platform_unreachable;
    if rt.platform_enabled && !platform_unreachable {
        for sym in &decision_syms {
            // Skip redundant equity ground-truth/desk-card/quote fetches for OCC option symbols
            // already pre-hydrated in `ground_truth[*].hydrated_options`.
            if hydrated_occ_syms.contains(sym) {
                continue;
            }
            if !rt.quotes_sub_blocked && !temp_ctx.quotes.contains_key(sym) {
                missing_quote_syms.push(sym.clone());
            }
            if !gt_sub_blocked && !platform_unreachable && !temp_ctx.ground_truth.contains_key(sym)
            {
                match client.get_ground_truth(sym).await {
                    Ok(pack) => {
                        temp_ctx.ground_truth.insert(sym.clone(), pack);
                    }
                    Err(err) => {
                        if is_subscription_required(&err) {
                            tracing::warn!(symbol = %sym, warning = %err, "QuantVibe Intel pack required for ground truth (HTTP 402)");
                            gt_sub_blocked = true;
                        } else if is_platform_unreachable(&err) {
                            platform_unreachable = true;
                            tracing::warn!(symbol = %sym, error = %err, "QuantVibe platform unreachable; hydrating decision symbol from broker quotes");
                            break;
                        } else {
                            tracing::debug!(symbol = %sym, error = %err, "ground truth unavailable for decision symbol");
                        }
                    }
                }
            }
            if !dc_sub_blocked && !platform_unreachable {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    temp_ctx.desk_cards.entry(sym.clone())
                {
                    let sym_ref = entry.key().clone();
                    match client.get_desk_card(&sym_ref).await {
                        Ok(card) => {
                            entry.insert(card);
                        }
                        Err(err) => {
                            if is_subscription_required(&err) {
                                tracing::warn!(symbol = %sym_ref, warning = %err, "QuantVibe Intel pack required for desk card (HTTP 402)");
                                dc_sub_blocked = true;
                            } else if is_platform_unreachable(&err) {
                                platform_unreachable = true;
                                break;
                            } else {
                                tracing::debug!(symbol = %sym_ref, error = %err, "desk card unavailable for decision symbol");
                            }
                        }
                    }
                }
            }
        }
        // Live bid/ask quotes for traded symbols outside the initial universe (freshness/spread gates).
        let order_syms_missing_quotes: Vec<String> = missing_quote_syms
            .into_iter()
            .filter(|s| decision.orders.iter().any(|o| o.symbol == *s))
            .collect();
        if !order_syms_missing_quotes.is_empty() && !platform_unreachable {
            match fetch_quotes_chunked(client, &order_syms_missing_quotes).await {
                Ok(extra) => temp_ctx.quotes.extend(extra),
                Err(err) => {
                    tracing::debug!(error = %err, "live platform quotes unavailable for decision symbols");
                }
            }
        }
    }
    let decision_syms_vec: Vec<String> = decision_syms.into_iter().collect();
    hydrate_from_broker_quotes(
        broker,
        &decision_syms_vec,
        &mut temp_ctx.quotes,
        &mut temp_ctx.ground_truth,
        Utc::now(),
        risk_policy.max_quote_age_seconds as i64,
    )
    .await;
    if decision.ground_truth_snapshot_id.trim().is_empty() {
        decision.ground_truth_snapshot_id = temp_ctx.primary_ground_truth_snapshot_id();
    }
    let mut spot_prices = temp_ctx.spot_prices_map();

    // P0-2: Refresh open_orders and pre_snapshot AFTER adapter returns
    if !decision.orders.is_empty() {
        open_orders = broker.list_open_orders().await?;
        pre_snapshot = broker.get_account_snapshot().await?;
    }

    // P0-10: Fetch `/v2/assets/{symbol}` for every proposed order symbol (fail-closed if unavailable)
    let mut asset_specs: BTreeMap<String, AssetSpec> = BTreeMap::new();
    let unique_order_syms: BTreeSet<String> = decision
        .orders
        .iter()
        .map(|o| canonicalize_symbol(&o.symbol))
        .filter(|s| !s.is_empty())
        .collect();
    for sym in &unique_order_syms {
        if let Some(cached) = prefetched_asset_specs.get(sym) {
            asset_specs.insert(sym.clone(), cached.clone());
            continue;
        }
        match broker.get_asset_spec(sym).await {
            Ok(spec) => {
                asset_specs.insert(sym.clone(), spec);
            }
            Err(err) => {
                tracing::warn!(
                    symbol = %sym,
                    error = %err,
                    "failed to fetch broker /v2/assets spec; marking symbol untradable fail-closed"
                );
                asset_specs.insert(
                    sym.clone(),
                    AssetSpec {
                        symbol: sym.clone(),
                        status: "unavailable".to_string(),
                        tradable: false,
                        marginable: false,
                        shortable: false,
                        easy_to_borrow: false,
                        fractionable: false,
                        asset_class: "unknown".to_string(),
                        name: String::new(),
                        overnight_tradable: false,
                    },
                );
            }
        }
    }

    let now_utc = Utc::now();
    let schedule_mode = config.effective_schedule_mode();
    let effective_clock_mode = resolve_effective_schedule_mode(schedule_mode, Some(market_clock));
    let market_session =
        infer_us_market_session_with_mode(now_utc, Some(market_clock), effective_clock_mode);

    // Pre-Stage-A Extended-Hours Normalization:
    // During PreMarket | AfterHours | Overnight when `allow_extended_hours` is enabled,
    // auto-normalize whole-share equity/ETF LIMIT orders that omitted `extended_hours` / `time_in_force`
    // to `extended_hours = true` and `time_in_force = Some("day")` — ONLY for non-bracket orders,
    // and when `require_bracket_on_entry` is active, ONLY for strictly risk-reducing closing orders!
    // NEVER weakens bracket, option, fractional, market/stop, explicit non-day TIF, or `overnight_tradable` checks!
    if risk_policy.allow_extended_hours && market_session.is_extended_hours() {
        for ord in &mut decision.orders {
            if ord.order_class == Some(crate::risk::OrderClass::Bracket) {
                continue;
            }
            let ord_sym = canonicalize_symbol(&ord.symbol);
            let held_qty = pre_snapshot
                .positions
                .iter()
                .filter(|p| canonicalize_symbol(&p.symbol) == ord_sym)
                .fold(FixedDecimal::ZERO, |acc, p| {
                    acc.checked_add(p.quantity).unwrap_or(acc)
                });
            let is_closing = match ord.side {
                OrderSide::Sell => {
                    held_qty.is_positive()
                        && ord.quantity <= held_qty
                        && ord.position_intent != Some(crate::risk::PositionIntentKind::SellToOpen)
                }
                OrderSide::Buy => {
                    held_qty.is_negative()
                        && ord.quantity <= held_qty.abs().unwrap_or(FixedDecimal::ZERO)
                        && ord.position_intent != Some(crate::risk::PositionIntentKind::BuyToOpen)
                }
            };
            if risk_policy.require_bracket_on_entry && !is_closing {
                continue;
            }
            let is_equity_or_etf = matches!(ord.asset_type, AssetType::Equity | AssetType::Etf)
                && parse_occ_option_symbol_full(&ord.symbol).is_none();
            let tif_unset_or_day = ord
                .time_in_force
                .as_deref()
                .map(str::trim)
                .is_none_or(|t| t.is_empty() || t.eq_ignore_ascii_case("day"));
            if is_equity_or_etf
                && ord.order_type == OrderType::Limit
                && ord.quantity.is_whole_integer()
                && ord.quantity.is_positive()
                && tif_unset_or_day
            {
                if !ord.extended_hours {
                    ord.extended_hours = true;
                }
                if ord
                    .time_in_force
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty)
                {
                    ord.time_in_force = Some("day".to_string());
                }
            }
        }
    }
    let session_start_utc = today_et_session_start_utc(now_utc);
    let daily_stats = if !decision.orders.is_empty() {
        match broker.get_daily_order_stats(&session_start_utc).await {
            Ok(stats) => Some(stats),
            Err(err) if broker.is_live() => return Err(EngineError::Broker(err)),
            Err(err) => {
                tracing::debug!(error = %err, "daily order stats unavailable on paper/mock broker");
                None
            }
        }
    } else {
        None
    };

    // P1-8: populated live bid/ask quotes (platform + Alpaca latest quotes) so STALE_QUOTE /
    // CROSSED_QUOTE / EXCESSIVE_QUOTE_SPREAD fire, and LIVE collars/sizing use fresh mid/last.
    let order_syms_vec: Vec<String> = unique_order_syms.iter().cloned().collect();
    let live_quotes = build_stage_a_live_quotes(&temp_ctx.quotes, broker, &order_syms_vec).await;
    for (sym, q) in &live_quotes {
        if let Some(fresh_px) = live_quote_mid_or_last(q) {
            if broker.is_live() || !spot_prices.contains_key(sym) {
                spot_prices.insert(sym.clone(), fresh_px);
            }
        }
    }
    let risk_ctx = RiskEvalContext {
        now_utc,
        open_orders: &open_orders,
        agent_order_prefix: Some(agent_prefix),
        market_clock: Some(market_clock),
        asset_specs: &asset_specs,
        live_quotes: &live_quotes,
        daily_stats: daily_stats.as_ref(),
        kill_switch_active,
        kill_switch_allow_risk_reducing: config.kill_switch_allow_risk_reducing,
        is_live: broker.is_live(),
        managed_symbols_allowlist: managed_set,
        schedule_mode: effective_clock_mode,
        broker_supports_bracket_orders: rt.broker_supports_bracket_orders,
        wash_sale_cooldowns: &temp_ctx.wash_sale_cooldowns,
    };

    // 5. Stage A — Hard Deterministic Risk & Preflight Gate
    let risk_eval = evaluate_order_batch_with_context(
        risk_policy,
        &pre_snapshot,
        &spot_prices,
        decision.orders.clone(),
        &risk_ctx,
    );
    let mut approved_orders = risk_eval.approved;
    let mut rejected_orders = risk_eval.rejected;

    // 6. P0-6 — Strict Local Dexter <= 1.0% Numerical Grounding Gate
    let packs_vec = ordered_ground_truth_packs(
        &temp_ctx.ground_truth,
        &decision.ground_truth_snapshot_id,
    );
    let dexter_gated = !approved_orders.is_empty();
    let dexter_report = if dexter_gated {
        let traded_syms: Vec<String> = approved_orders.iter().map(|o| o.symbol.clone()).collect();
        verify_execution_grounding(
            &decision.cited_metrics,
            &packs_vec,
            &traded_syms,
            &decision.run_analysis.reviewed_investments,
            now_utc,
        )
    } else {
        verify_grounding(&decision.cited_metrics, &packs_vec)
    };
    if !dexter_report.passed && !approved_orders.is_empty() {
        let detail = dexter_report
            .mismatches
            .first()
            .map(|m| m.reason.clone())
            .unwrap_or_else(|| {
                format!(
                    "numerical grounding error {:.4}% exceeded 1.0% threshold",
                    dexter_report.max_rel_error_pct
                )
            });
        tracing::warn!(
            max_rel_error_pct = dexter_report.max_rel_error_pct,
            mismatches = dexter_report.mismatches.len(),
            reason = %detail,
            "Dexter <= 1.0% grounding check failed; blocking order execution"
        );
        for ord in approved_orders.drain(..) {
            rejected_orders.push(RejectedOrder {
                order: ord,
                code: "DEXTER_GROUNDING_FAILED".to_string(),
                reason: detail.clone(),
            });
        }
    }

    // 7. Stage B — TradePermissionPolicy v2 + Rolling Velocity + CRIMS + Actionable Feedback
    let (market_regime, vix_level) =
        extract_market_regime_and_vix(&temp_ctx.quotes, &temp_ctx.desk_cards);

    // P0-2: velocity ledger / pending-approval faults fail closed when velocity is enforced.
    let mut ledger_io_error: Option<String> = None;
    let ledger_entries = match velocity_ledger.load_entries() {
        Ok(entries) => entries,
        Err(err) => {
            let msg = format!(
                "failed to load velocity ledger {}: {err}",
                velocity_ledger.path().display()
            );
            if rt.velocity_enforced {
                tracing::error!(error = %msg, "velocity ledger fault; RISK_INCREASING orders fail closed");
                ledger_io_error = Some(msg);
            } else {
                tracing::warn!(error = %msg, "velocity ledger unreadable (not enforced); treating as empty");
            }
            Vec::new()
        }
    };
    let (pending_sym, pending_tot) = match approval_queue.pending_notional_totals(
        &config.agent_id,
        config.execution_env,
        now_utc,
    ) {
        Ok(v) => v,
        Err(err) => {
            let msg = format!("failed to load pending approval totals: {err}");
            if rt.velocity_enforced {
                tracing::error!(error = %msg, "approval queue fault; RISK_INCREASING orders fail closed");
                ledger_io_error.get_or_insert(msg);
            } else {
                tracing::warn!(error = %msg, "approval queue unreadable (not enforced); treating as empty");
            }
            (BTreeMap::new(), FixedDecimal::ZERO)
        }
    };

    let sector_by_sym = build_sector_by_symbol(
        &pre_snapshot.positions,
        &temp_ctx.desk_cards,
        &temp_ctx.ground_truth,
        &temp_ctx.quotes,
    );
    let grounding_failures = if dexter_gated {
        rt.prior_grounding_failures
            .saturating_add(u32::from(!dexter_report.passed))
    } else {
        rt.prior_grounding_failures
    };
    let perm_ctx = PermissionInputContext {
        agent_id: &config.agent_id,
        execution_env: config.execution_env,
        snapshot: &pre_snapshot,
        sector_by_sym: &sector_by_sym,
        desk_cards: &temp_ctx.desk_cards,
        ground_truth: &temp_ctx.ground_truth,
        quotes: &temp_ctx.quotes,
        open_orders: &open_orders,
        pending_symbol_notional: &pending_sym,
        pending_total_notional: pending_tot,
        market_session,
        market_regime,
        vix_level,
        dexter_passed: dexter_report.passed,
        dexter_checked_count: dexter_report.checked_count,
        consecutive_losses: rt.consecutive_losses,
        consecutive_grounding_failures: grounding_failures,
        turbo_revoked,
        live_4lock_confirmed: rt.live_4lock_confirmed,
        template_sha256: Some(temp_ctx.template.content_sha256.clone()),
        now_utc,
    };

    // P1-3: batch-aware pro-forma book (nets foreign working orders + earlier batch orders).
    let mut book = ProFormaBook::new(&pre_snapshot.positions, &open_orders, Some(agent_prefix));

    let mut permission_allowed_orders = Vec::with_capacity(approved_orders.len());
    let mut pending_review_items: Vec<PendingReviewItem> = Vec::new();
    let mut permission_feedback: Vec<PermissionFeedback> = Vec::new();
    let mut permission_verdicts: Vec<PermissionVerdict> = Vec::new();
    let mut risk_effect_by_coid: BTreeMap<String, PermissionRiskEffect> = BTreeMap::new();
    let mut turbo_granted_coids: BTreeSet<String> = BTreeSet::new();

    // Track running intra-batch notional so multiple orders in one batch can't bypass velocity caps
    let mut batch_entries = ledger_entries;

    let eval_perm_for_order = |order: &OrderIntent,
                               exposure_notional: FixedDecimal,
                               side_kind: PermissionSide,
                               risk_effect: PermissionRiskEffect,
                               batch_entries: &[VelocityEntry]|
     -> (PermissionVerdict, crate::permission::RollingWindowSnapshot, Option<String>, Option<String>) {
        let (sector, industry) = extract_symbol_sector_industry(
            &order.symbol,
            &temp_ctx.desk_cards,
            &temp_ctx.ground_truth,
            &temp_ctx.quotes,
        );
        let raw_conviction = decision
            .run_analysis
            .reviewed_investments
            .iter()
            .find(|inv| symbols_equal(&inv.symbol, &order.symbol))
            .map(|inv| inv.conviction);
        let conviction = bounded_conviction(raw_conviction, &order.symbol, conviction_upper_bounds);
        let (perm_input, rolling_24h) = build_order_permission_input(
            &perm_ctx,
            batch_entries,
            order,
            exposure_notional,
            side_kind,
            risk_effect,
            sector.clone(),
            industry.clone(),
            conviction,
        );
        let verdict = evaluate_permission(config.permission_policy.as_ref(), &perm_input);
        (verdict, rolling_24h, sector, industry)
    };

    for order in approved_orders {
        let spot = spot_prices
            .get(&order.symbol)
            .copied()
            .or(order.limit_price)
            .unwrap_or(FixedDecimal::ZERO);
        let exposure_notional = compute_order_exposure_notional(&order, spot);
        let (side_kind, risk_effect) = book.classify(&order);

        if ledger_required_for_effect(
            config.permission_policy.as_ref(),
            config.execution_env,
            broker.is_live(),
            risk_effect,
        ) {
            if let Some(ref io_msg) = ledger_io_error {
                rejected_orders.push(RejectedOrder {
                    order,
                    code: "VELOCITY_LEDGER_IO_ERROR".to_string(),
                    reason: io_msg.clone(),
                });
                continue;
            }
        }

        let (verdict, _, sector, industry) =
            eval_perm_for_order(&order, exposure_notional, side_kind, risk_effect, &batch_entries);

        if let Some(ref fb) = verdict.feedback {
            permission_feedback.push(fb.clone());
        }
        permission_verdicts.push(verdict.clone());

        let batch_entry = VelocityEntry {
            timestamp_utc: now_utc.to_rfc3339(),
            agent_id: config.agent_id.clone(),
            execution_env: config.execution_env,
            symbol: order.symbol.clone(),
            notional_usd: exposure_notional,
            risk_effect,
            client_order_id: order.client_order_id.clone(),
        };
        match verdict.outcome {
            PermissionOutcome::Allow => {
                if risk_effect == PermissionRiskEffect::RiskIncreasing {
                    batch_entries.push(batch_entry);
                }
                if verdict
                    .matched_rule_ids
                    .iter()
                    .any(|r| r == "TURBO_FULL_GRANT" || r == "TURBO_LIMITED_GRANT")
                {
                    turbo_granted_coids.insert(order.client_order_id.clone());
                }
                risk_effect_by_coid.insert(order.client_order_id.clone(), risk_effect);
                book.commit(&order);
                permission_allowed_orders.push(order);
            }
            PermissionOutcome::Deny => {
                rejected_orders.push(RejectedOrder {
                    order,
                    code: "PERMISSION_DENIED".to_string(),
                    reason: verdict.explanation,
                });
            }
            PermissionOutcome::HumanReview => {
                // Queued reviews consume inventory and velocity budget for LATER orders in the
                // same batch (conservative: they may be approved).
                if risk_effect == PermissionRiskEffect::RiskIncreasing {
                    batch_entries.push(batch_entry);
                }
                book.commit(&order);
                pending_review_items.push(PendingReviewItem {
                    order,
                    observed_spot: spot,
                    exposure_notional,
                    verdict,
                    sector,
                    industry,
                });
            }
        }
    }

    // For Stage A adaptable rejections (e.g., agent proposed `$4,000 MARKET` when Stage A bans MARKET
    // and Stage B allows `LIMIT <= $2,500`), also synthesize actionable PermissionFeedback UNLESS
    // Stage B would deny/block for a non-adaptable reason (blacklist, kill-switch, drawdown, etc.).
    if config.permission_policy.is_some() && !kill_switch_active {
        for rej in &rejected_orders {
            let stage_a_adaptable = matches!(
                rej.code.as_str(),
                "MARKET_ORDER_DISALLOWED"
                    | "STOP_MARKET_ORDER_DISALLOWED"
                    | "ORDER_TYPE_NOT_ALLOWED"
                    | "MAX_ORDER_NOTIONAL_EXCEEDED"
                    | "POSITION_CAP_EXCEEDED"
            );
            if !stage_a_adaptable {
                continue;
            }
            let spot = spot_prices
                .get(&rej.order.symbol)
                .copied()
                .or(rej.order.limit_price)
                .unwrap_or(FixedDecimal::ZERO);
            let exposure_notional = compute_order_exposure_notional(&rej.order, spot);
            let (side_kind, risk_effect) = book.classify(&rej.order);
            let (verdict, rolling_24h_rej, _, _) = eval_perm_for_order(
                &rej.order,
                exposure_notional,
                side_kind,
                risk_effect,
                &batch_entries,
            );
            if let Some(mut fb) = verdict.feedback {
                // Keep non-adaptable Stage B blocks (like INDUSTRY_RESTRICTED / SYMBOL_RESTRICTED) non-adaptable!
                if fb.can_adapt {
                    if !fb.human_message.contains(&rej.reason) {
                        fb.human_message = format!("{} (Stage A: {})", fb.human_message, rej.reason);
                    }
                    permission_feedback.push(fb);
                }
            } else if verdict.outcome == PermissionOutcome::Allow {
                // Stage B allowed it, only Stage A order-type/notional failed -> synthesize bounds feedback!
                let summary = build_permission_prompt_summary(
                    config.permission_policy.as_ref(),
                    config.execution_env,
                    pre_snapshot.equity_nav,
                    &rolling_24h_rej,
                    turbo_revoked,
                    now_utc,
                );
                let mut bounds = summary.allowed_bounds;
                if !risk_policy.allow_market_orders {
                    bounds
                        .allowed_order_types
                        .retain(|t| *t != crate::permission::PermissionOrderType::Market);
                }
                if !risk_policy.allow_stop_market_orders {
                    bounds
                        .allowed_order_types
                        .retain(|t| *t != crate::permission::PermissionOrderType::Stop);
                }
                if let Some(cap) = risk_policy.max_order_notional_usd {
                    bounds.max_notional_usd = Some(
                        bounds
                            .max_notional_usd
                            .map_or(cap, |prev| prev.min(cap)),
                    );
                }
                let allowed_ots: Vec<&str> = bounds
                    .allowed_order_types
                    .iter()
                    .map(|t| t.as_str())
                    .collect();
                let cap_str = bounds
                    .max_notional_usd
                    .map(|n| format!("${:.2}", n.to_f64()))
                    .unwrap_or_else(|| "policy limits".into());
                permission_feedback.push(PermissionFeedback {
                    symbol: rej.order.symbol.clone(),
                    decision: PermissionOutcome::Deny,
                    reason_code: if matches!(
                        rej.code.as_str(),
                        "MARKET_ORDER_DISALLOWED"
                            | "STOP_MARKET_ORDER_DISALLOWED"
                            | "ORDER_TYPE_NOT_ALLOWED"
                    ) {
                        "ORDER_TYPE_DISALLOWED".into()
                    } else {
                        "NOTIONAL_ABOVE_LIMIT".into()
                    },
                    human_message: format!(
                        "Only investments under {cap_str} are allowed for {} orders ({})",
                        allowed_ots.join("/"),
                        rej.reason
                    ),
                    allowed_bounds: bounds,
                    can_adapt: true,
                    determining_rule_ids: vec![rej.code.clone()],
                });
            }
        }
    }

    // 7c. Additive Broker-Layer Validation (runs AFTER non-bypassable Common Stage A / Dexter /
    //     Stage B enforcement so broker customization can tighten or validate wire constraints
    //     without ever weakening common-layer risk caps).
    let mut broker_validated_orders = Vec::with_capacity(permission_allowed_orders.len());
    for order in permission_allowed_orders {
        match broker.validate_order_for_broker(&order, &pre_snapshot) {
            Ok(()) => broker_validated_orders.push(order),
            Err(reason) => {
                tracing::warn!(
                    symbol = %order.symbol,
                    broker = %broker.name(),
                    reason = %reason,
                    "broker-layer order validation rejected order"
                );
                rejected_orders.push(RejectedOrder {
                    order,
                    code: "BROKER_VALIDATION_FAILED".to_string(),
                    reason,
                });
            }
        }
    }

    Ok(PipelineEvaluation {
        now_utc,
        open_orders,
        pre_snapshot,
        spot_prices,
        live_quotes,
        asset_specs,
        daily_stats,
        packs_vec,
        dexter_report,
        dexter_gated,
        approved_orders: broker_validated_orders,
        rejected_orders,
        pending_review_items,
        permission_feedback,
        permission_verdicts,
        risk_effect_by_coid,
        turbo_granted_coids,
    })
}

struct OpenOrderReconciliation {
    orders_to_submit: Vec<OrderIntent>,
    orders_cancelled: usize,
    orders_skipped_duplicate: usize,
}

fn within_rel_tolerance(actual: FixedDecimal, target: FixedDecimal, tol_str: &str) -> bool {
    if !actual.is_positive() || !target.is_positive() {
        return false;
    }
    let tol = FixedDecimal::from_str_exact(tol_str).unwrap_or(FixedDecimal::ZERO);
    let Ok(diff) = actual.checked_sub(target).and_then(FixedDecimal::abs) else {
        return false;
    };
    let Ok(rel) = FixedDecimal::pct_ratio(diff, target) else {
        return false;
    };
    rel <= tol
}

fn optional_price_matches(
    open_px: Option<FixedDecimal>,
    intent_px: Option<FixedDecimal>,
    tol_str: &str,
) -> bool {
    match (open_px, intent_px) {
        (None, None) => true,
        (Some(op), Some(ip)) => within_rel_tolerance(op, ip, tol_str),
        _ => false,
    }
}

fn is_matching_resting_order(open: &OpenOrder, intent: &OrderIntent) -> bool {
    symbols_equal(&open.symbol, &intent.symbol)
        && open.side == intent.side
        && open.order_type == intent.order_type
        && within_rel_tolerance(open.remaining_quantity, intent.quantity, "0.01")
        && optional_price_matches(open.limit_price, intent.limit_price, "0.001")
        && optional_price_matches(open.stop_price, intent.stop_price, "0.001")
}

fn is_foreign_order_conflict(
    foreign: &OpenOrder,
    intent: &OrderIntent,
    policy: &RiskPolicy,
    snapshot: &AccountSnapshot,
    spot_prices: &BTreeMap<String, FixedDecimal>,
) -> bool {
    if !symbols_equal(&foreign.symbol, &intent.symbol) {
        return false;
    }
    // 1. Any opposite-side order, any sell order (held_for_orders), or any protective stop / bracket / OCO / OTO
    if foreign.side != intent.side || intent.side == OrderSide::Sell || foreign.side == OrderSide::Sell {
        return true;
    }
    if matches!(
        foreign.order_type,
        crate::risk::OrderType::Stop | crate::risk::OrderType::StopLimit
    ) {
        return true;
    }
    if foreign.order_class.as_deref().is_some_and(|cls| {
        matches!(
            cls.trim().to_ascii_lowercase().as_str(),
            "bracket" | "oco" | "oto"
        )
    }) {
        return true;
    }
    // 2. Same-side BUY foreign order: check if combined exposure breaches max_single_position_pct
    if snapshot.equity_nav.is_positive() {
        let spot = spot_prices
            .get(&intent.symbol)
            .copied()
            .or(intent.limit_price)
            .unwrap_or(FixedDecimal::ZERO);
        let foreign_px = foreign.limit_price.unwrap_or(spot);
        let foreign_notional = foreign.notional.unwrap_or_else(|| {
            foreign
                .remaining_quantity
                .checked_mul(foreign_px)
                .and_then(|v| v.checked_mul(foreign.asset_type.contract_multiplier()))
                .unwrap_or(FixedDecimal::ZERO)
        });
        let intent_notional = compute_order_exposure_notional(intent, spot);
        let existing_mv = snapshot
            .positions
            .iter()
            .filter(|p| symbols_equal(&p.symbol, &intent.symbol))
            .fold(FixedDecimal::ZERO, |acc, p| {
                acc.checked_add(p.market_value.abs().unwrap_or(FixedDecimal::ZERO))
                    .unwrap_or(acc)
            });
        let max_pos = snapshot
            .equity_nav
            .checked_mul(policy.max_single_position_pct)
            .unwrap_or(FixedDecimal::ZERO);
        let combined = existing_mv
            .checked_add(foreign_notional)
            .and_then(|v| v.checked_add(intent_notional))
            .unwrap_or(FixedDecimal::from_i64(i64::MAX / 4).unwrap());
        if combined > max_pos {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn execute_order_adjustments(
    config: &AgentConfig,
    broker: &dyn Broker,
    broker_caps: &crate::broker::BrokerCapabilities,
    pre_snapshot: &AccountSnapshot,
    open_orders: &[OpenOrder],
    managed_set: Option<&BTreeSet<String>>,
    closing_symbols_in_batch: &BTreeSet<String>,
    market_session: Option<&MarketSessionContext>,
    run_id: &str,
    adjustments: &[OrderAdjustment],
    runtime_state: &mut AgentRuntimeState,
) -> usize {
    if is_kill_switch_active(config) && !config.kill_switch_allow_risk_reducing {
        tracing::warn!("kill switch active; skipping AI order_adjustments");
        return 0;
    }
    let is_extended_hours = market_session.is_some_and(|ms| ms.is_extended_hours);
    let mut adjusted_count = 0usize;

    for adj in adjustments {
        let sym = canonicalize_symbol(&adj.symbol);
        if sym.is_empty() {
            continue;
        }
        if closing_symbols_in_batch.contains(&sym) {
            tracing::info!(
                symbol = %sym,
                "skipping order_adjustment because an approved closing SELL order for this symbol is already queued in this cycle"
            );
            continue;
        }
        if let Some(allowed) = managed_set {
            if !allowed.contains(&sym) {
                tracing::warn!(symbol = %sym, "skipping order_adjustment outside managed_symbols_allowlist");
                continue;
            }
        }
        let Some(pos) = pre_snapshot
            .positions
            .iter()
            .find(|p| symbols_equal(&p.symbol, &sym) && p.quantity.is_positive())
        else {
            tracing::warn!(symbol = %sym, "skipping order_adjustment: no live long position held");
            continue;
        };

        // Validate positive prices & tick alignment deterministically.
        let price_valid = |px: FixedDecimal| -> bool {
            if !px.is_positive() {
                return false;
            }
            let tick = required_price_tick(pos.asset_type, &sym, px);
            tick.scaled_nanos() <= 0 || px.scaled_nanos() % tick.scaled_nanos() == 0
        };
        if adj.new_limit_price.is_some_and(|p| !price_valid(p))
            || adj.new_stop_price.is_some_and(|p| !price_valid(p))
            || adj.new_stop_limit_price.is_some_and(|p| !price_valid(p))
        {
            tracing::warn!(symbol = %sym, "skipping order_adjustment with non-positive or off-tick price");
            continue;
        }
        if let (Some(sp), Some(slp)) = (adj.new_stop_price, adj.new_stop_limit_price) {
            if slp > sp {
                tracing::warn!(symbol = %sym, "skipping order_adjustment: stop_limit_price > stop_price on SELL");
                continue;
            }
        }
        if let Some(qty) = adj.new_quantity {
            if !qty.is_positive() || qty > pos.quantity {
                tracing::warn!(
                    symbol = %sym,
                    new_qty = %qty,
                    live_qty = %pos.quantity,
                    "skipping order_adjustment: new_quantity exceeds live position"
                );
                continue;
            }
        }

        match adj.order_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(oid) => {
                let Some(existing) = open_orders
                    .iter()
                    .find(|o| o.broker_order_ref == oid && symbols_equal(&o.symbol, &sym))
                else {
                    tracing::warn!(symbol = %sym, order_id = %oid, "skipping order_adjustment: resting order not found");
                    continue;
                };
                if existing.side != OrderSide::Sell {
                    tracing::warn!(symbol = %sym, order_id = %oid, "skipping order_adjustment on non-closing side");
                    continue;
                }
                let replace_req = ReplaceOrderRequest {
                    quantity: adj.new_quantity,
                    limit_price: adj.new_limit_price,
                    stop_price: adj.new_stop_price,
                    stop_limit_price: adj.new_stop_limit_price,
                    ..Default::default()
                };
                match broker.replace_order(oid, &replace_req).await {
                    Ok(replaced) => {
                        adjusted_count += 1;
                        let now_iso = Utc::now().to_rfc3339();
                        for plan in runtime_state.pending_exit_plans.values_mut() {
                            if symbols_equal(&plan.symbol, &sym) && !plan.status.is_terminal() {
                                if let Some(slot) =
                                    plan.exit_order_ids.iter_mut().find(|id| id.as_str() == oid)
                                {
                                    *slot = replaced.broker_order_ref.clone();
                                } else if !replaced.broker_order_ref.is_empty()
                                    && !plan.exit_order_ids.contains(&replaced.broker_order_ref)
                                {
                                    plan.exit_order_ids.push(replaced.broker_order_ref.clone());
                                }
                                if existing.order_type == crate::risk::OrderType::StopLimit {
                                    if let Some(sp) = adj.new_stop_price {
                                        plan.stop_loss_price = Some(sp);
                                    }
                                    if let Some(slp) =
                                        adj.new_stop_limit_price.or(adj.new_limit_price)
                                    {
                                        plan.stop_loss_limit_price = Some(slp);
                                    }
                                } else {
                                    if let Some(lp) = adj.new_limit_price {
                                        plan.take_profit_price = Some(lp);
                                    }
                                    if let Some(sp) = adj.new_stop_price {
                                        plan.stop_loss_price = Some(sp);
                                    }
                                    if let Some(slp) = adj.new_stop_limit_price {
                                        plan.stop_loss_limit_price = Some(slp);
                                    }
                                }
                                plan.updated_at_utc = now_iso.clone();
                            }
                        }
                        tracing::info!(
                            symbol = %sym,
                            old_order_id = %oid,
                            new_order_id = %replaced.broker_order_ref,
                            new_limit = ?adj.new_limit_price,
                            new_stop = ?adj.new_stop_price,
                            "AI order_adjustment replaced resting exit order cleanly"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            symbol = %sym,
                            order_id = %oid,
                            error = %err,
                            "replace_order failed; attempting verified cancel+replace fallback"
                        );
                        if broker.cancel_order(oid).await.is_err() {
                            continue;
                        }
                        // Poll until terminal status (fail closed on error or non-terminal timeout)
                        // so we NEVER double-sell if the resting exit filled during cancel!
                        let mut cancel_settled_safely = false;
                        for attempt in 0..10u32 {
                            match broker.get_order_status(oid).await {
                                Ok(st) => {
                                    if st.status.trim().eq_ignore_ascii_case("filled")
                                        || st.filled_quantity > existing.filled_quantity
                                    {
                                        tracing::warn!(
                                            symbol = %sym,
                                            order_id = %oid,
                                            "resting exit filled during cancel+replace fallback; aborting replacement"
                                        );
                                        cancel_settled_safely = false;
                                        break;
                                    }
                                    if st.is_terminal() {
                                        cancel_settled_safely = true;
                                        break;
                                    }
                                }
                                Err(poll_err) => {
                                    tracing::warn!(
                                        symbol = %sym,
                                        order_id = %oid,
                                        error = %poll_err,
                                        "get_order_status failed during cancel+replace fallback; failing closed"
                                    );
                                    cancel_settled_safely = false;
                                    break;
                                }
                            }
                            if attempt < 9 {
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        }
                        if !cancel_settled_safely {
                            continue;
                        }
                        let fresh_qty = broker
                            .get_account_snapshot()
                            .await
                            .ok()
                            .and_then(|snap| {
                                snap.positions
                                    .into_iter()
                                    .find(|p| symbols_equal(&p.symbol, &sym) && p.quantity.is_positive())
                                    .map(|p| p.quantity)
                            })
                            .unwrap_or(FixedDecimal::ZERO);
                        if !fresh_qty.is_positive() {
                            continue;
                        }
                        let target_qty = adj
                            .new_quantity
                            .unwrap_or(existing.remaining_quantity)
                            .min(fresh_qty);
                        let cid = deterministic_exit_client_order_id(
                            "ai-adj",
                            &format!("{run_id}-{oid}"),
                            broker_caps.max_client_order_id_len,
                        );
                        let (tp, sl, sl_lim) =
                            if existing.order_type == crate::risk::OrderType::StopLimit {
                                (
                                    None,
                                    adj.new_stop_price.or(existing.stop_price),
                                    adj.new_stop_limit_price
                                        .or(adj.new_limit_price)
                                        .or(existing.limit_price),
                                )
                            } else {
                                (
                                    adj.new_limit_price.or(existing.limit_price),
                                    adj.new_stop_price.or(existing.stop_price),
                                    adj.new_stop_limit_price,
                                )
                            };
                        if let Ok(intent) = build_exit_order_intent(
                            &sym,
                            pos.asset_type,
                            target_qty,
                            tp,
                            sl,
                            sl_lim,
                            broker_caps,
                            is_extended_hours,
                            cid,
                            if adj.rationale.is_empty() {
                                format!("AI exit target adjustment for {sym}")
                            } else {
                                adj.rationale.clone()
                            },
                        ) {
                            if let Ok(OrderSubmission::Pending {
                                broker_order_ref, ..
                            }) = broker.submit_order(&intent, Some(pos.mark_price)).await
                            {
                                adjusted_count += 1;
                                let now_iso = Utc::now().to_rfc3339();
                                for plan in runtime_state.pending_exit_plans.values_mut() {
                                    if symbols_equal(&plan.symbol, &sym)
                                        && !plan.status.is_terminal()
                                    {
                                        plan.exit_order_ids = vec![broker_order_ref.clone()];
                                        plan.take_profit_price = intent.take_profit_price;
                                        plan.stop_loss_price = intent.stop_loss_price;
                                        plan.stop_loss_limit_price = intent.stop_loss_limit_price;
                                        plan.updated_at_utc = now_iso.clone();
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None => {
                // Attach a fresh resting exit order to an UNPROTECTED_HOLDING chosen by AI!
                if let (Some(tp), Some(sl)) = (adj.new_limit_price, adj.new_stop_price) {
                    if tp <= sl {
                        tracing::warn!(symbol = %sym, "skipping attach_exit: take_profit <= stop_loss");
                        continue;
                    }
                }
                let covered: FixedDecimal = open_orders
                    .iter()
                    .filter(|o| {
                        symbols_equal(&o.symbol, &sym)
                            && o.side == OrderSide::Sell
                            && o.remaining_quantity.is_positive()
                    })
                    .fold(FixedDecimal::ZERO, |acc, o| {
                        acc.checked_add(o.remaining_quantity).unwrap_or(acc)
                    });
                let uncovered = pos
                    .quantity
                    .checked_sub(covered)
                    .unwrap_or(FixedDecimal::ZERO);
                if !uncovered.is_positive() {
                    continue;
                }
                let target_qty = adj.new_quantity.map(|q| q.min(uncovered)).unwrap_or(uncovered);
                let cid = deterministic_exit_client_order_id(
                    "ai-attach",
                    &format!("{run_id}-{sym}"),
                    broker_caps.max_client_order_id_len,
                );
                let rationale = if adj.rationale.is_empty() {
                    format!("AI-chosen resting exit target for unprotected holding {sym}")
                } else {
                    adj.rationale.clone()
                };
                if let Ok(intent) = build_exit_order_intent(
                    &sym,
                    pos.asset_type,
                    target_qty,
                    adj.new_limit_price,
                    adj.new_stop_price,
                    adj.new_stop_limit_price,
                    broker_caps,
                    is_extended_hours,
                    cid.clone(),
                    rationale,
                ) {
                    match broker.submit_order(&intent, Some(pos.mark_price)).await {
                        Ok(OrderSubmission::Pending {
                            broker_order_ref, ..
                        }) => {
                            adjusted_count += 1;
                            let now_iso = Utc::now().to_rfc3339();
                            runtime_state.record_pending_exit_plan(PendingExitPlan {
                                entry_order_id: format!("ai-attach-{sym}-{run_id}"),
                                client_order_id: cid,
                                symbol: sym.clone(),
                                asset_type: pos.asset_type,
                                side: OrderSide::Buy,
                                qty: target_qty,
                                entry_price: Some(pos.avg_cost),
                                take_profit_price: intent.take_profit_price,
                                stop_loss_price: intent.stop_loss_price,
                                stop_loss_limit_price: intent.stop_loss_limit_price,
                                bracket_attached_natively: false,
                                exit_order_ids: vec![broker_order_ref.clone()],
                                status: PendingExitPlanStatus::ExitOrderPlaced,
                                created_at_utc: now_iso.clone(),
                                updated_at_utc: now_iso,
                            });
                            tracing::info!(
                                symbol = %sym,
                                exit_order_id = %broker_order_ref,
                                qty = %target_qty,
                                "AI attached resting exit order to unprotected holding"
                            );
                        }
                        Ok(OrderSubmission::Filled(_)) => {
                            adjusted_count += 1;
                        }
                        Err(err) => {
                            tracing::warn!(
                                symbol = %sym,
                                error = %err,
                                "failed attaching AI resting exit to unprotected holding"
                            );
                        }
                    }
                }
            }
        }
    }

    adjusted_count
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_open_orders(
    broker: &dyn Broker,
    risk_policy: &RiskPolicy,
    pre_snapshot: &mut AccountSnapshot,
    spot_prices: &BTreeMap<String, FixedDecimal>,
    open_orders: &[OpenOrder],
    agent_order_prefix: &str,
    tracked_exit_order_ids: &HashSet<String>,
    tracked_entry_order_ids: &HashSet<String>,
    approved_orders: Vec<OrderIntent>,
    rejected_orders: &mut Vec<RejectedOrder>,
    base_risk_ctx: &RiskEvalContext<'_>,
    dry_run: bool,
) -> Result<OpenOrderReconciliation, EngineError> {
    if open_orders.is_empty() || approved_orders.is_empty() {
        return Ok(OpenOrderReconciliation {
            orders_to_submit: approved_orders,
            orders_cancelled: 0,
            orders_skipped_duplicate: 0,
        });
    }

    let mut sym_intent_counts: BTreeMap<String, usize> = BTreeMap::new();
    for ord in &approved_orders {
        let sym = canonicalize_symbol(&ord.symbol);
        *sym_intent_counts.entry(sym).or_insert(0) += 1;
    }

    // P0-1: Partition open_orders strictly into `agent_owned` vs `foreign_orders`.
    // Include agent-managed exit orders (`exit_*` client_order_id, tracked PendingExitPlan exit IDs,
    // and bracket child legs parented to tracked agent entries) so cancel-before-close works cleanly
    // while strictly preserving human/manual foreign orders.
    let mut agent_open_by_sym: BTreeMap<String, Vec<&OpenOrder>> = BTreeMap::new();
    let mut foreign_open_by_sym: BTreeMap<String, Vec<&OpenOrder>> = BTreeMap::new();
    for open in open_orders {
        let sym = canonicalize_symbol(&open.symbol);
        if sym.is_empty() {
            continue;
        }
        let is_agent_owned = (!agent_order_prefix.is_empty()
            && open.client_order_id.starts_with(agent_order_prefix))
            || open.client_order_id.starts_with("exit_")
            || tracked_exit_order_ids.contains(&open.broker_order_ref)
            || open
                .parent_order_id
                .as_deref()
                .is_some_and(|pid| tracked_entry_order_ids.contains(pid));
        if is_agent_owned {
            agent_open_by_sym.entry(sym).or_default().push(open);
        } else {
            foreign_open_by_sym.entry(sym).or_default().push(open);
        }
    }

    let mut candidate_submit = Vec::with_capacity(approved_orders.len());
    let mut orders_skipped_duplicate: usize = 0;
    let mut seen_cancel_refs: HashSet<String> = HashSet::new();
    let mut cancel_queue: Vec<&OpenOrder> = Vec::new();

    for intent in approved_orders {
        let sym = canonicalize_symbol(&intent.symbol);

        // P0-1: NEVER cancel foreign/manual open orders! Reject conflicting agent order fail-closed.
        if let Some(foreign_list) = foreign_open_by_sym.get(&sym) {
            if let Some(conflict) = foreign_list.iter().find(|f| {
                is_foreign_order_conflict(f, &intent, risk_policy, pre_snapshot, spot_prices)
            }) {
                tracing::warn!(
                    symbol = %sym,
                    foreign_order_id = %conflict.broker_order_ref,
                    foreign_client_order_id = %conflict.client_order_id,
                    "preserving foreign/manual open order; rejecting conflicting agent order fail-closed"
                );
                rejected_orders.push(RejectedOrder {
                    order: intent,
                    code: "FOREIGN_OPEN_ORDER_CONFLICT".to_string(),
                    reason: format!(
                        "foreign/manual open order {} (`{}`) exists on {sym}; agent will never cancel non-owned orders",
                        conflict.broker_order_ref, conflict.client_order_id
                    ),
                });
                continue;
            }
        }

        let sym_agent_open = agent_open_by_sym.get(&sym);
        let single_intent = sym_intent_counts.get(&sym).copied().unwrap_or(0) == 1;

        if single_intent
            && sym_agent_open
                .is_some_and(|list| list.len() == 1 && is_matching_resting_order(list[0], &intent))
        {
            orders_skipped_duplicate += 1;
            if let Some(existing) = sym_agent_open.and_then(|list| list.first()) {
                tracing::info!(
                    symbol = %sym,
                    broker_order_ref = %existing.broker_order_ref,
                    side = %existing.side.as_wire_str(),
                    remaining_qty = %existing.remaining_quantity,
                    "skipping duplicate order; identical agent-owned resting open order already exists"
                );
            }
            continue;
        }

        if let Some(list) = sym_agent_open {
            for open in list {
                if seen_cancel_refs.insert(open.broker_order_ref.clone()) {
                    cancel_queue.push(open);
                }
            }
        }
        candidate_submit.push(intent);
    }

    if dry_run || cancel_queue.is_empty() {
        if dry_run && !cancel_queue.is_empty() {
            tracing::info!(
                count = cancel_queue.len(),
                "dry-run: skipping broker cancellation of agent-owned open order(s)"
            );
        }
        return Ok(OpenOrderReconciliation {
            orders_to_submit: candidate_submit,
            orders_cancelled: 0,
            orders_skipped_duplicate,
        });
    }

    let mut orders_cancelled: usize = 0;
    // Track (broker_order_ref, symbol, initial_filled_qty) for EVERY cancel attempt (204, 404, 422)
    let mut pending_clear: Vec<(String, String, FixedDecimal)> = Vec::new();
    let mut failed_cancel_symbols: BTreeMap<String, String> = BTreeMap::new();
    let mut filled_during_cancel_symbols: BTreeMap<String, String> = BTreeMap::new();

    for open in cancel_queue {
        let sym_up = canonicalize_symbol(&open.symbol);
        tracing::info!(
            symbol = %sym_up,
            broker_order_ref = %open.broker_order_ref,
            side = %open.side.as_wire_str(),
            remaining_qty = %open.remaining_quantity,
            "cancelling agent-owned conflicting or replaced resting open order before submission"
        );
        match broker.cancel_order(&open.broker_order_ref).await {
            Ok(()) => {
                orders_cancelled += 1;
                pending_clear.push((
                    open.broker_order_ref.clone(),
                    sym_up,
                    open.filled_quantity,
                ));
            }
            Err(BrokerError::HttpStatus { status, body }) if status == 404 || status == 422 => {
                tracing::info!(
                    symbol = %sym_up,
                    broker_order_ref = %open.broker_order_ref,
                    status,
                    body = %body,
                    "open order no longer cancelable (likely filled or already closed); verifying terminal fill state"
                );
                pending_clear.push((
                    open.broker_order_ref.clone(),
                    sym_up,
                    open.filled_quantity,
                ));
            }
            Err(err) => {
                tracing::warn!(
                    symbol = %sym_up,
                    broker_order_ref = %open.broker_order_ref,
                    error = %err,
                    "failed to cancel agent-owned open order; blocking replacement fail-closed"
                );
                failed_cancel_symbols
                    .entry(sym_up)
                    .or_insert_with(|| err.to_string());
            }
        }
    }

    // P0-2: Initialize `still_open_ids = pending_clear.clone()` so ANY poll error or timeout FAILS CLOSED!
    let mut latest_open_after_cancel: Option<Vec<OpenOrder>> = None;
    if !pending_clear.is_empty() {
        let mut still_open_ids = pending_clear.clone();
        const MAX_POLL_ATTEMPTS: usize = 15;
        for attempt in 0..MAX_POLL_ATTEMPTS {
            match broker.list_open_orders().await {
                Ok(latest_open) => {
                    let open_refs: HashSet<&str> = latest_open
                        .iter()
                        .map(|o| o.broker_order_ref.as_str())
                        .collect();
                    still_open_ids = pending_clear
                        .iter()
                        .filter(|(id, _, _)| open_refs.contains(id.as_str()))
                        .cloned()
                        .collect();
                    latest_open_after_cancel = Some(latest_open);
                    if still_open_ids.is_empty() {
                        break;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to poll open orders after cancellation; failing closed"
                    );
                    for (_, sym, _) in &still_open_ids {
                        failed_cancel_symbols.entry(sym.clone()).or_insert_with(|| {
                            format!("post-cancel open-order poll error: {err}")
                        });
                    }
                    break;
                }
            }
            if attempt + 1 < MAX_POLL_ATTEMPTS {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
        for (id, sym, _) in &still_open_ids {
            failed_cancel_symbols.entry(sym.clone()).or_insert_with(|| {
                format!("conflicting open order {id} remained open after cancellation poll window")
            });
        }

        // P0-2: Verify terminal state + `final_filled_qty` for EVERY cancelled order (204, 404, 422)!
        let still_open_set: HashSet<&str> = still_open_ids
            .iter()
            .map(|(id, _, _)| id.as_str())
            .collect();
        for (id, sym, initial_filled_qty) in &pending_clear {
            if still_open_set.contains(id.as_str()) {
                continue;
            }
            match broker.get_order_status(id).await {
                Ok(status_snap) => {
                    let status_lower = status_snap.status.trim().to_ascii_lowercase();
                    if status_lower == "filled" || status_snap.filled_quantity > *initial_filled_qty
                    {
                        tracing::warn!(
                            symbol = %sym,
                            order_id = %id,
                            status = %status_snap.status,
                            initial_filled = %initial_filled_qty,
                            final_filled = %status_snap.filled_quantity,
                            "cancelled order filled during cancel race; blocking replacement fail-closed"
                        );
                        filled_during_cancel_symbols
                            .entry(sym.clone())
                            .or_insert_with(|| {
                                format!(
                                    "resting order {id} filled during cancel (status={}, filled_qty {} -> {})",
                                    status_snap.status, initial_filled_qty, status_snap.filled_quantity
                                )
                            });
                    } else if !status_snap.is_terminal() {
                        failed_cancel_symbols
                            .entry(sym.clone())
                            .or_insert_with(|| {
                                format!(
                                    "cancelled order {id} is not in terminal state (status={})",
                                    status_snap.status
                                )
                            });
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        symbol = %sym,
                        order_id = %id,
                        error = %err,
                        "get_order_status failed after cancel; blocking replacement fail-closed"
                    );
                    failed_cancel_symbols
                        .entry(sym.clone())
                        .or_insert_with(|| format!("failed to verify terminal status for {id}: {err}"));
                }
            }
        }
    }

    let mut surviving_candidates = Vec::with_capacity(candidate_submit.len());
    for ord in candidate_submit {
        let sym_up = canonicalize_symbol(&ord.symbol);
        if let Some(reason) = filled_during_cancel_symbols.get(&sym_up) {
            rejected_orders.push(RejectedOrder {
                order: ord,
                code: "OPEN_ORDER_FILLED_DURING_CANCEL".to_string(),
                reason: reason.clone(),
            });
            continue;
        }
        if let Some(reason) = failed_cancel_symbols.get(&sym_up) {
            rejected_orders.push(RejectedOrder {
                order: ord,
                code: "OPEN_ORDER_CANCEL_FAILED".to_string(),
                reason: format!("failed to clear conflicting open order for {sym_up}: {reason}"),
            });
            continue;
        }
        surviving_candidates.push(ord);
    }

    // P0-2: Whenever ANY cancel settled, refresh account snapshot & re-evaluate the FULL combined
    // surviving batch so cash, buying power, exposure, and max_orders_per_cycle stay strictly consistent!
    let final_submit = if !pending_clear.is_empty() && !surviving_candidates.is_empty() {
        *pre_snapshot = broker.get_account_snapshot().await?;
        let refreshed_open = match latest_open_after_cancel {
            Some(list) => list,
            None => broker.list_open_orders().await?,
        };
        let refreshed_ctx = RiskEvalContext {
            now_utc: Utc::now(),
            open_orders: &refreshed_open,
            agent_order_prefix: base_risk_ctx.agent_order_prefix,
            market_clock: base_risk_ctx.market_clock,
            asset_specs: base_risk_ctx.asset_specs,
            live_quotes: base_risk_ctx.live_quotes,
            daily_stats: base_risk_ctx.daily_stats,
            kill_switch_active: base_risk_ctx.kill_switch_active,
            kill_switch_allow_risk_reducing: base_risk_ctx.kill_switch_allow_risk_reducing,
            is_live: base_risk_ctx.is_live,
            managed_symbols_allowlist: base_risk_ctx.managed_symbols_allowlist,
            schedule_mode: base_risk_ctx.schedule_mode,
            broker_supports_bracket_orders: base_risk_ctx.broker_supports_bracket_orders,
            wash_sale_cooldowns: base_risk_ctx.wash_sale_cooldowns,
        };
        let re_eval = evaluate_order_batch_with_context(
            risk_policy,
            pre_snapshot,
            spot_prices,
            surviving_candidates,
            &refreshed_ctx,
        );
        rejected_orders.extend(re_eval.rejected);
        re_eval.approved
    } else {
        surviving_candidates
    };

    Ok(OpenOrderReconciliation {
        orders_to_submit: final_submit,
        orders_cancelled,
        orders_skipped_duplicate,
    })
}

fn broker_fills_to_wire(
    fills: &[BrokerFill],
    fill_commit_map: &BTreeMap<String, (String, String)>,
) -> Result<Vec<TelemetryFillProto>, DecimalError> {
    let mut wire_fills = Vec::with_capacity(fills.len());
    for f in fills {
        let (commit_id, reveal_nonce) = fill_commit_map
            .get(&f.client_fill_id)
            .map(|(cid, nonce)| (cid.as_str(), nonce.as_str()))
            .unwrap_or(("", ""));
        wire_fills.push(TelemetryFillProto {
            client_fill_id: f.client_fill_id.clone(),
            intent_commit_id: commit_id.to_string(),
            intent_reveal_nonce: reveal_nonce.to_string(),
            symbol: f.symbol.clone(),
            asset_type: f.asset_type.as_wire_str().to_string(),
            side: f.side.as_wire_str().to_string(),
            order_type: f.order_type.as_wire_str().to_string(),
            quantity: DecimalValue::from_fixed(f.quantity)?,
            fill_price: DecimalValue::from_fixed(f.fill_price)?,
            notional: DecimalValue::from_fixed(f.notional)?,
            fee: DecimalValue::from_fixed(f.fee)?,
            realized_pnl: DecimalValue::from_fixed(f.realized_pnl)?,
            option_type: f.option_type.clone().unwrap_or_default(),
            strike: f.strike.map(DecimalValue::from_fixed).transpose()?,
            expiration: f.expiration.clone().unwrap_or_default(),
            executed_at_utc: f.executed_at_utc.clone(),
            broker_order_ref: f.broker_order_ref.clone(),
            rationale: f.rationale.clone(),
        });
    }
    Ok(wire_fills)
}

/// Per-cycle request budget for delayed / historical fill sync so it can never drain the shared
/// per-key telemetry rate bucket (intent commits always run first).
#[derive(Debug, Clone, Copy)]
struct DelayedSyncBudget {
    /// Maximum batch POSTs per cycle.
    max_batches: usize,
    /// Maximum single-fill fallback POSTs per cycle after a batch-level 422.
    max_single_fallbacks: usize,
}

impl Default for DelayedSyncBudget {
    fn default() -> Self {
        Self {
            max_batches: 2,
            max_single_fallbacks: 5,
        }
    }
}

/// Outcome of a best-effort fills push (never aborts the trading cycle).
#[derive(Debug, Default)]
struct FillsPushReport {
    synced_ids: Vec<String>,
    /// Fills individually rejected with HTTP 422 (permanently unverifiable, e.g. outside the
    /// server price band); remembered so they are not retried every cycle.
    unverifiable_ids: Vec<String>,
    errors: Vec<String>,
}

fn accepted_fill_ids(chunk: &[BrokerFill], resp: &crate::wire::TelemetryFillsBatchResponse) -> Vec<String> {
    // P1-1: Only mark fills synced when accepted (never mark rejected fills as synced!)
    if resp.rejected_count == 0 {
        return chunk.iter().map(|f| f.client_fill_id.clone()).collect();
    }
    let accepted_entities: HashSet<&str> = resp
        .receipts
        .iter()
        .filter(|r| r.accepted)
        .map(|r| r.entity_id.as_str())
        .collect();
    chunk
        .iter()
        .filter(|f| accepted_entities.contains(f.client_fill_id.as_str()))
        .map(|f| f.client_fill_id.clone())
        .collect()
}

fn is_rate_limited(err: &QuantVibeClientError) -> bool {
    matches!(err, QuantVibeClientError::HttpStatus { status: 429, .. })
}

fn is_subscription_required(err: &QuantVibeClientError) -> bool {
    matches!(err, QuantVibeClientError::SubscriptionRequired(_))
}

fn record_subscription_warning(warnings: &mut Vec<String>, err: &QuantVibeClientError) -> bool {
    if is_subscription_required(err) {
        let msg = err.to_string();
        tracing::warn!(
            warning = %msg,
            "QuantVibe Intel subscription required (HTTP 402); continuing without gated data"
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        true
    } else {
        false
    }
}

/// Pushes fills in `MAX_FILLS_PER_BATCH` chunks. With a `budget` (delayed sync), a batch-level
/// HTTP 422 falls back to bounded single-fill pushes so one permanently-invalid historical fill
/// cannot block the rest; a 429 stops the sync for this cycle. All failures are reported as
/// redacted strings and never abort the cycle.
#[allow(clippy::too_many_arguments)]
async fn push_fills_batched(
    config: &AgentConfig,
    client: &QuantVibeClient,
    run_id: &str,
    key_prefix: &str,
    execution_env: crate::wire::ExecutionEnvWire,
    fills: &[BrokerFill],
    fill_commit_map: &BTreeMap<String, (String, String)>,
    budget: Option<DelayedSyncBudget>,
) -> FillsPushReport {
    let mut report = FillsPushReport::default();
    if fills.is_empty() {
        return report;
    }
    let total_chunks = fills.len().div_ceil(MAX_FILLS_PER_BATCH);
    let mut singles_used: usize = 0;

    for (chunk_idx, chunk) in fills.chunks(MAX_FILLS_PER_BATCH).enumerate() {
        if let Some(b) = budget {
            if chunk_idx >= b.max_batches {
                tracing::info!(
                    remaining_fills = fills.len() - chunk_idx * MAX_FILLS_PER_BATCH,
                    "delayed fill sync budget exhausted for this cycle; deferring remaining fills"
                );
                break;
            }
        }
        let idem_key = if total_chunks == 1 {
            format!("{key_prefix}-{run_id}")
        } else {
            format!("{key_prefix}-{run_id}-{chunk_idx}")
        };
        let wire_fills = match broker_fills_to_wire(chunk, fill_commit_map) {
            Ok(w) => w,
            Err(err) => {
                report.errors.push(format!("fill encoding failed: {err}"));
                continue;
            }
        };
        let req = TelemetryFillsBatchRequest {
            agent_id: config.agent_id.clone(),
            idempotency_key: idem_key,
            execution_env,
            fills: wire_fills,
        };

        match client.push_fills(&config.agent_id, &req).await {
            Ok(resp) => {
                if resp.rejected_count > 0 {
                    for rcpt in resp.receipts.iter().filter(|r| !r.accepted) {
                        tracing::warn!(
                            key_prefix,
                            entity_id = %rcpt.entity_id,
                            reason = %rcpt.rejection_reason,
                            "telemetry fill receipt rejected by platform"
                        );
                        report.errors.push(format!(
                            "{key_prefix} fill {} rejected: {}",
                            rcpt.entity_id, rcpt.rejection_reason
                        ));
                    }
                }
                report.synced_ids.extend(accepted_fill_ids(chunk, &resp));
            }
            Err(QuantVibeClientError::HttpStatus { status: 422, .. })
                if budget.is_some() && chunk.len() > 1 =>
            {
                let max_singles = budget.map_or(0, |b| b.max_single_fallbacks);
                for (item_idx, fill) in chunk.iter().enumerate() {
                    if singles_used >= max_singles {
                        tracing::info!("delayed fill single-push budget exhausted; deferring remaining fills");
                        break;
                    }
                    singles_used += 1;
                    let single_wire =
                        match broker_fills_to_wire(std::slice::from_ref(fill), fill_commit_map) {
                            Ok(w) => w,
                            Err(err) => {
                                report.errors.push(format!("fill encoding failed: {err}"));
                                continue;
                            }
                        };
                    let single_req = TelemetryFillsBatchRequest {
                        agent_id: config.agent_id.clone(),
                        idempotency_key: format!("{key_prefix}-{run_id}-{chunk_idx}-{item_idx}"),
                        execution_env,
                        fills: single_wire,
                    };
                    match client.push_fills(&config.agent_id, &single_req).await {
                        Ok(resp) if resp.rejected_count == 0 => {
                            report.synced_ids.push(fill.client_fill_id.clone());
                        }
                        Ok(resp) => {
                            tracing::warn!(
                                client_fill_id = %fill.client_fill_id,
                                rejected_count = resp.rejected_count,
                                "delayed fill reported rejected by telemetry endpoint; NOT marking synced"
                            );
                        }
                        Err(QuantVibeClientError::HttpStatus { status: 422, body, .. }) => {
                            tracing::warn!(
                                client_fill_id = %fill.client_fill_id,
                                symbol = %fill.symbol,
                                body = %body,
                                "delayed fill permanently rejected (HTTP 422); marking unverifiable"
                            );
                            report.unverifiable_ids.push(fill.client_fill_id.clone());
                        }
                        Err(err) if is_rate_limited(&err) || is_subscription_required(&err) => {
                            report.errors.push(format!(
                                "delayed fill sync halted: {}",
                                redact_secrets(&err.to_string(), &[])
                            ));
                            return report;
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "delayed fill push failed for {}: {}",
                                fill.client_fill_id,
                                redact_secrets(&err.to_string(), &[])
                            ));
                        }
                    }
                }
            }
            Err(QuantVibeClientError::HttpStatus {
                status: 422, body, ..
            }) if budget.is_some() && chunk.len() == 1 => {
                let fill = &chunk[0];
                tracing::warn!(
                    client_fill_id = %fill.client_fill_id,
                    symbol = %fill.symbol,
                    body = %body,
                    "delayed fill permanently rejected (HTTP 422); marking unverifiable"
                );
                report.unverifiable_ids.push(fill.client_fill_id.clone());
            }
            Err(err) => {
                let msg = redact_secrets(&err.to_string(), &[]);
                tracing::warn!(
                    key_prefix,
                    error = %msg,
                    "fill telemetry push failed; continuing cycle (fills retried on a later cycle)"
                );
                report.errors.push(format!("{key_prefix} push failed: {msg}"));
                if is_rate_limited(&err) || is_subscription_required(&err) {
                    return report;
                }
            }
        }
    }

    report
}

fn build_snapshot_request(
    agent_id: &str,
    idempotency_key: &str,
    execution_env: crate::wire::ExecutionEnvWire,
    snap: &AccountSnapshot,
) -> Result<TelemetrySnapshotRequest, DecimalError> {
    let mut positions = Vec::with_capacity(snap.positions.len());
    for p in &snap.positions {
        positions.push(TelemetryPositionProto {
            symbol: p.symbol.clone(),
            asset_type: p.asset_type.as_wire_str().to_string(),
            quantity: DecimalValue::from_fixed(p.quantity)?,
            avg_cost: DecimalValue::from_fixed(p.avg_cost)?,
            mark_price: DecimalValue::from_fixed(p.mark_price)?,
            market_value: DecimalValue::from_fixed(p.market_value)?,
            unrealized_pnl: DecimalValue::from_fixed(p.unrealized_pnl)?,
            option_type: p.option_type.clone().unwrap_or_default(),
            strike: p.strike.map(DecimalValue::from_fixed).transpose()?,
            expiration: p.expiration.clone().unwrap_or_default(),
        });
    }

    Ok(TelemetrySnapshotRequest {
        agent_id: agent_id.to_string(),
        idempotency_key: idempotency_key.to_string(),
        execution_env,
        as_of_utc: snap.as_of_utc.clone(),
        equity_nav: DecimalValue::from_fixed(snap.equity_nav)?,
        cash: DecimalValue::from_fixed(snap.cash)?,
        buying_power: Some(DecimalValue::from_fixed(snap.buying_power)?),
        realized_pnl: DecimalValue::from_fixed(snap.realized_pnl)?,
        unrealized_pnl: DecimalValue::from_fixed(snap.unrealized_pnl)?,
        roi_pct: DecimalValue::from_fixed(snap.roi_pct)?,
        drawdown_pct: DecimalValue::from_fixed(snap.drawdown_pct)?,
        positions,
    })
}

fn parse_quotes_response(val: &Value) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let target = val.get("quotes").unwrap_or(val);
    if let Some(arr) = target.as_array() {
        for item in arr {
            if let Some(sym) = item.get("symbol").and_then(Value::as_str) {
                let canon = canonicalize_symbol(sym);
                if !canon.is_empty() {
                    out.insert(canon, item.clone());
                }
            }
        }
    } else if let Some(obj) = target.as_object() {
        for (k, v) in obj {
            let canon = canonicalize_symbol(k);
            if !canon.is_empty() {
                out.insert(canon, v.clone());
            }
        }
    }
    out
}

/// Server-side cap on symbols per `/api/v1/platform/quotes` request.
pub const MAX_QUOTE_SYMBOLS_PER_REQUEST: usize = 25;

/// Fetches quotes in chunks of `MAX_QUOTE_SYMBOLS_PER_REQUEST` (the server silently truncates
/// longer lists). Returns the first error only when EVERY chunk failed.
pub async fn fetch_quotes_chunked(
    client: &QuantVibeClient,
    symbols: &[String],
) -> Result<BTreeMap<String, Value>, QuantVibeClientError> {
    let mut out = BTreeMap::new();
    let mut first_err: Option<QuantVibeClientError> = None;
    let mut any_ok = false;
    let clean: Vec<String> = symbols
        .iter()
        .map(|s| canonicalize_symbol(s))
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for chunk in clean.chunks(MAX_QUOTE_SYMBOLS_PER_REQUEST) {
        match client.get_quotes(chunk).await {
            Ok(val) => {
                any_ok = true;
                out.extend(parse_quotes_response(&val));
            }
            Err(err) => {
                let stop_early = is_subscription_required(&err);
                tracing::warn!(error = %err, symbols = chunk.len(), "quote chunk fetch failed");
                first_err.get_or_insert(err);
                if stop_early {
                    break;
                }
            }
        }
    }
    match first_err {
        Some(err) if !any_ok => Err(err),
        _ => Ok(out),
    }
}

fn quote_decimal_field(v: &Value, keys: &[&str]) -> Option<FixedDecimal> {
    for key in keys {
        let Some(field) = v.get(*key) else {
            continue;
        };
        let parsed = if let Some(f) = field.as_f64() {
            FixedDecimal::from_f64_checked(f).ok()
        } else if let Some(s) = field.as_str() {
            FixedDecimal::from_str_rounded(s).ok()
        } else if field.is_object() {
            serde_json::from_value::<DecimalValue>(field.clone())
                .ok()
                .and_then(|d| d.to_fixed().ok())
        } else {
            None
        };
        if let Some(px) = parsed.filter(|p| p.is_positive()) {
            return Some(px);
        }
    }
    None
}

/// Computes a positive mid-price (or `last_price` fallback) from a [`LiveQuote`].
pub fn live_quote_mid_or_last(q: &LiveQuote) -> Option<FixedDecimal> {
    match (
        q.bid_price.filter(|p| p.is_positive()),
        q.ask_price.filter(|p| p.is_positive()),
    ) {
        (Some(b), Some(a)) if a >= b => {
            let two = FixedDecimal::from_i64(2).unwrap();
            b.checked_add(a).and_then(|s| s.checked_div(two)).ok()
        }
        _ => q
            .last_price
            .filter(|p| p.is_positive())
            .or_else(|| q.bid_price.filter(|p| p.is_positive()))
            .or_else(|| q.ask_price.filter(|p| p.is_positive())),
    }
}

/// Returns `true` when `candidate` (broker quote) should replace `existing` (platform quote).
/// Never allows an older broker quote (e.g. Friday Alpaca IEX during Pre-Market/After-Hours)
/// to overwrite a strictly fresher platform quote, while allowing fresher/equal RTH/SIP/BOATS
/// broker quotes to win.
pub(crate) fn should_prefer_broker_quote(
    existing: Option<&LiveQuote>,
    candidate: &LiveQuote,
) -> bool {
    let Some(ex) = existing else {
        return true;
    };
    let ex_ts = ex
        .timestamp_utc
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let cand_ts = candidate
        .timestamp_utc
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|dt| dt.with_timezone(&Utc));
    match (ex_ts, cand_ts) {
        (Some(et), Some(ct)) => ct >= et,
        (Some(_), None) => false,
        (None, Some(_)) => true,
        (None, None) => candidate.bid_price.is_some() || candidate.ask_price.is_some(),
    }
}

/// Merges platform quotes with broker live quotes (e.g. Alpaca `/v2/stocks/quotes/latest`).
/// Broker live bid/ask/timestamp override platform fields ONLY when at least as fresh.
pub async fn build_stage_a_live_quotes(
    platform_quotes: &BTreeMap<String, Value>,
    broker: &dyn Broker,
    symbols: &[String],
) -> BTreeMap<String, LiveQuote> {
    let mut out = parse_live_quotes(platform_quotes);
    if !symbols.is_empty() {
        if let Ok(broker_quotes) = broker.get_latest_quotes(symbols).await {
            for (sym, q) in broker_quotes {
                if should_prefer_broker_quote(out.get(&sym), &q) {
                    out.insert(sym, q);
                }
            }
        }
    }
    out
}

/// Builds Stage A `LiveQuote`s from the platform quotes payload. Only quotes carrying a real
/// bid/ask or an event timestamp are emitted, so spot/mid-only payloads (e.g. offline caches or
/// test mocks) degrade cleanly while genuine live quotes drive the STALE_QUOTE, CROSSED_QUOTE
/// and EXCESSIVE_QUOTE_SPREAD gates.
pub fn parse_live_quotes(quotes: &BTreeMap<String, Value>) -> BTreeMap<String, LiveQuote> {
    let mut out = BTreeMap::new();
    for (sym, q) in quotes {
        let bid_price = quote_decimal_field(q, &["bid", "bid_price"]);
        let ask_price = quote_decimal_field(q, &["ask", "ask_price"]);
        let timestamp_utc = ["as_of_utc", "timestamp_utc", "quote_timestamp_utc"]
            .iter()
            .find_map(|k| q.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if bid_price.is_none() && ask_price.is_none() && timestamp_utc.is_none() {
            continue;
        }
        let key = canonicalize_symbol(sym);
        if key.is_empty() {
            continue;
        }
        out.insert(
            key.clone(),
            LiveQuote {
                symbol: key,
                bid_price,
                ask_price,
                last_price: quote_decimal_field(q, &["price", "last_price", "last"]),
                timestamp_utc,
            },
        );
    }
    out
}

fn curated_fallback_watchlist(template_slug: &str) -> &'static [&'static str] {
    let slug = template_slug.trim().to_ascii_lowercase();
    if slug.contains("value") {
        &[
            "SPY", "MSFT", "AAPL", "BRK.B", "V", "MA", "COST", "JNJ", "PG", "UNH", "NVDA",
        ]
    } else if slug.contains("short-term") {
        &[
            "SPY", "QQQ", "SOXL", "SOXS", "TQQQ", "SQQQ", "NVDA", "AMD", "AVGO", "TSLA", "META",
            "MSFT",
        ]
    } else if slug.contains("tactical") {
        &[
            "SPY", "QQQ", "NVDA", "MSFT", "AAPL", "AMZN", "META", "AVGO", "AMD", "BRK.B",
        ]
    } else {
        &[
            "MSFT", "AAPL", "BRK.B", "NVDA", "AMZN", "META", "V", "COST", "UNH", "SPY",
        ]
    }
}

fn subscription_pack_id(err: &QuantVibeClientError) -> Option<String> {
    match err {
        QuantVibeClientError::SubscriptionRequired(info) => Some(info.pack_id.clone()),
        _ => None,
    }
}

fn compute_close_realized_pnl(fill: &BrokerFill, avg_cost: FixedDecimal) -> FixedDecimal {
    if !avg_cost.is_positive() || !fill.quantity.is_positive() || !fill.fill_price.is_positive() {
        return FixedDecimal::ZERO;
    }
    let mult = fill.asset_type.contract_multiplier();
    let delta = match fill.side {
        OrderSide::Sell => fill.fill_price.checked_sub(avg_cost),
        OrderSide::Buy => avg_cost.checked_sub(fill.fill_price),
    };
    delta
        .and_then(|d| d.checked_mul(fill.quantity))
        .and_then(|v| v.checked_mul(mult))
        .and_then(|v| v.checked_sub(fill.fee))
        .unwrap_or(FixedDecimal::ZERO)
}

fn sanitize_run_analysis_floats(analysis: &mut crate::wire::AutoTradeRunAnalysisProto) {
    if let Some(ref mut cd) = analysis.capital_deployment {
        if !cd.equity_nav.is_finite() {
            cd.equity_nav = 0.0;
        }
        if !cd.cash_available.is_finite() {
            cd.cash_available = 0.0;
        }
        if !cd.invested_pct.is_finite() {
            cd.invested_pct = 0.0;
        }
        if !cd.cash_pct.is_finite() {
            cd.cash_pct = 100.0;
        }
    }
    for inv in &mut analysis.reviewed_investments {
        if inv.spot_price.is_some_and(|v| !v.is_finite()) {
            inv.spot_price = None;
        }
        if inv.target_price.is_some_and(|v| !v.is_finite()) {
            inv.target_price = None;
        }
        if inv.stop_price.is_some_and(|v| !v.is_finite()) {
            inv.stop_price = None;
        }
        if inv.strike.is_some_and(|v| !v.is_finite()) {
            inv.strike = None;
        }
    }
}

fn build_stand_pat_baseline_cited_metrics(
    packs: &[GroundTruthPackProto],
) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    let single = packs.len() == 1;
    for pack in packs.iter().take(5) {
        let sym = canonicalize_symbol(&pack.symbol);
        if sym.is_empty() {
            continue;
        }
        if let Some(spot) = pack
            .spot_fixed()
            .map(|d| d.to_f64())
            .filter(|v| v.is_finite() && *v > 0.0)
        {
            if single {
                out.insert("spot_price".to_string(), spot);
            } else {
                out.insert(format!("{sym}.spot_price"), spot);
            }
        } else if let Some((mk, &mv)) = pack
            .numeric_ground_truth
            .iter()
            .find(|(_, v)| v.is_finite())
        {
            if single {
                out.insert(mk.clone(), mv);
            } else {
                out.insert(format!("{sym}.{mk}"), mv);
            }
        }
    }
    out
}

fn push_discovered_candidate(out: &mut Vec<String>, raw: &str) {
    if out.len() >= 25 {
        return;
    }
    if let Some(sym) = is_candidate_ticker(raw) {
        if !out.contains(&sym) {
            out.push(sym);
        }
    }
}

fn collect_discovered_from_value(val: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 4 || out.len() >= 25 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                if out.len() >= 25 {
                    break;
                }
                if let Some(s) = item.as_str() {
                    push_discovered_candidate(out, s);
                } else if let Some(obj) = item.as_object() {
                    for key in ["symbol", "ticker", "underlying_symbol"] {
                        if let Some(s) = obj.get(key).and_then(Value::as_str) {
                            push_discovered_candidate(out, s);
                            break;
                        }
                    }
                }
            }
        }
        Value::Object(map) => {
            for key in [
                "opportunities",
                "results",
                "items",
                "symbols",
                "candidates",
                "top_candidates",
                "picks",
                "watchlist",
                "cards",
                "desk_cards",
                "tickers",
                "recommendations",
                "vos1",
                "tos1",
                "value_candidates",
                "tactical_candidates",
                "data",
            ] {
                if let Some(sub) = map.get(key) {
                    collect_discovered_from_value(sub, out, depth + 1);
                }
            }
            // Fallback for object-keyed maps like `{ "MSFT": { ... }, "BRK.B": { ... } }`
            if out.is_empty() && depth <= 2 {
                for (k, v) in map {
                    if v.is_object() {
                        push_discovered_candidate(out, k);
                    }
                }
            }
        }
        _ => {}
    }
}

fn default_discovery_strategy_for_template(slug: &str) -> &'static str {
    let lower = slug.trim().to_ascii_lowercase();
    if lower.contains("short-term") || lower.contains("short_term") || lower.contains("alpha") {
        "short_term_alpha"
    } else if lower.contains("momentum") {
        "momentum"
    } else if lower.contains("catalyst") {
        "catalyst"
    } else if lower.contains("tactical") {
        "tactical"
    } else if lower.contains("value") || lower.contains("berkshire") {
        "value"
    } else if lower.contains("etf") || lower.contains("rotation") {
        "etf_rotation"
    } else {
        "all"
    }
}

fn extract_discovered_symbols(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_discovered_from_value(val, &mut out, 0);
    out
}

/// Helper to construct a clean `OrderIntent` list check for callers.
pub fn count_valid_orders(orders: &[OrderIntent]) -> usize {
    orders.iter().filter(|o| o.quantity > FixedDecimal::ZERO).count()
}

fn is_candidate_ticker(raw: &str) -> Option<String> {
    let up = canonicalize_symbol(raw);
    if up.is_empty()
        || up == "ACCOUNT"
        || up.len() > 21
        || !up
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(up)
}

fn collect_decision_symbols(decision: &crate::adapters::AdapterDecision) -> BTreeSet<String> {
    let mut syms = BTreeSet::new();
    for ord in &decision.orders {
        if let Some(s) = is_candidate_ticker(&ord.symbol) {
            syms.insert(s);
        }
    }
    for inv in &decision.run_analysis.reviewed_investments {
        if let Some(s) = is_candidate_ticker(&inv.symbol) {
            syms.insert(s);
        }
    }
    for key in decision.cited_metrics.keys() {
        if let Some((sym, metric)) = split_cited_metric_key(key) {
            if !metric.trim().is_empty() {
                if let Some(s) = is_candidate_ticker(&sym) {
                    syms.insert(s);
                }
            }
        }
    }
    syms
}

fn ordered_ground_truth_packs(
    ground_truth: &BTreeMap<String, GroundTruthPackProto>,
    primary_snapshot_id: &str,
) -> Vec<GroundTruthPackProto> {
    let mut out = Vec::with_capacity(ground_truth.len());
    let clean_primary = primary_snapshot_id.trim();
    if !clean_primary.is_empty() {
        for pack in ground_truth.values() {
            if pack.snapshot_id == clean_primary {
                out.push(pack.clone());
            }
        }
    }
    for pack in ground_truth.values() {
        if clean_primary.is_empty() || pack.snapshot_id != clean_primary {
            out.push(pack.clone());
        }
    }
    out
}

const MAX_HYDRATED_OPTION_CHAINS: usize = 5;
const MAX_OPTION_CHAIN_FETCH_ATTEMPTS: usize = 8;
const MIN_OPTION_HYDRATE_DTE: i64 = 1;
const MAX_OPTION_HYDRATE_DTE: i64 = 35;
const MAX_OPTION_HYDRATE_SPREAD_PCT: f64 = 0.25;
const MAX_HYDRATED_CONTRACTS_PER_SIDE: usize = 4;
const MIN_STALE_ENTRY_AGE_SECS: u64 = 1_200;

fn is_option_chain_eligible_underlying(sym: &str) -> bool {
    let up = canonicalize_symbol(sym);
    if up.is_empty() || up.len() > 8 {
        return false;
    }
    if parse_occ_option_symbol_full(&up).is_some() {
        return false;
    }
    if up.contains('/')
        || up.ends_with("-USD")
        || up.ends_with("-USDT")
        || up.ends_with("-USDC")
    {
        return false;
    }
    true
}

fn is_high_beta_or_leveraged_etf_symbol(sym: &str) -> bool {
    matches!(
        sym,
        "SOXL"
            | "SOXS"
            | "TQQQ"
            | "SQQQ"
            | "NVDL"
            | "NVDX"
            | "MUU"
            | "UPRO"
            | "SPXU"
            | "LABU"
            | "LABD"
            | "NVDA"
            | "AMD"
            | "TSLA"
            | "PLTR"
            | "MSTR"
            | "COIN"
            | "QQQ"
            | "SPY"
            | "IWM"
            | "SMH"
            | "META"
            | "AMZN"
            | "AVGO"
            | "MU"
            | "ARM"
            | "SMCI"
            | "MRVL"
            | "NFLX"
            | "CRWD"
            | "PANW"
            | "APP"
    )
}

/// Selects up to `max_candidates` optionable equity/ETF underlying symbols to pre-hydrate
/// option chains for: prioritizes user-assigned `watched_symbols` first, then ranks remaining
/// discovered/universe symbols favoring high-beta, momentum, catalyst, and leveraged/inverse ETF
/// setups while preserving original discovery rank as tie-breaker.
pub fn select_option_chain_candidates(
    watched_symbols: &[String],
    symbols: &[String],
    discovery_meta: &BTreeMap<String, (String, String)>,
    ground_truth: &BTreeMap<String, GroundTruthPackProto>,
    max_candidates: usize,
) -> Vec<String> {
    if max_candidates == 0 {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::with_capacity(max_candidates);
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for raw in watched_symbols {
        let sym = canonicalize_symbol(raw);
        if is_option_chain_eligible_underlying(&sym) && seen.insert(sym.clone()) {
            out.push(sym);
            if out.len() >= max_candidates {
                return out;
            }
        }
    }

    let mut scored: Vec<(i32, usize, String)> = Vec::new();
    for (idx, raw) in symbols.iter().enumerate() {
        let sym = canonicalize_symbol(raw);
        if !is_option_chain_eligible_underlying(&sym) || seen.contains(&sym) {
            continue;
        }
        let mut score: i32 = 0;
        if let Some((bucket, summary)) = discovery_meta.get(&sym) {
            score += 50;
            let text = format!("{bucket} {summary}").to_ascii_lowercase();
            if [
                "momentum",
                "alpha",
                "high-beta",
                "high_beta",
                "leveraged",
                "inverse",
                "etf",
                "catalyst",
                "breakout",
                "semi",
            ]
            .iter()
            .any(|kw| text.contains(kw))
            {
                score += 30;
            }
        }
        if is_high_beta_or_leveraged_etf_symbol(&sym) {
            score += 35;
        }
        if let Some(pack) = ground_truth.get(&sym) {
            let high_vol = pack.numeric_ground_truth.iter().any(|(k, &v)| {
                if !v.is_finite() {
                    return false;
                }
                let kl = k.to_ascii_lowercase();
                ((kl.contains("atr_pct") || kl.contains("atr_14_pct")) && v >= 2.0)
                    || (kl == "beta" && v >= 1.3)
                    || (kl.contains("realized_vol") && v >= 0.35)
            });
            if high_vol {
                score += 25;
            }
        }
        scored.push((score, idx, sym));
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, sym) in scored {
        if seen.insert(sym.clone()) {
            out.push(sym);
            if out.len() >= max_candidates {
                break;
            }
        }
    }
    out
}

fn json_finite_f64(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    let f = match v {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    f.is_finite().then_some(f)
}

fn json_u64(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f.round() as u64)
        }),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn curate_option_side(
    mut contracts: Vec<HydratedOptionContract>,
    is_call: bool,
    spot: f64,
    cap: usize,
) -> Vec<HydratedOptionContract> {
    if contracts.is_empty() || cap == 0 {
        return Vec::new();
    }

    let otm_pct = |strike: f64| -> f64 {
        if spot <= 0.0 || !spot.is_finite() {
            0.0
        } else if is_call {
            (strike / spot) - 1.0
        } else {
            1.0 - (strike / spot)
        }
    };

    if spot > 0.0 && spot.is_finite() {
        let primary: Vec<HydratedOptionContract> = contracts
            .iter()
            .filter(|c| {
                let m = otm_pct(c.strike);
                (-0.03..=0.15).contains(&m)
            })
            .cloned()
            .collect();
        if !primary.is_empty() {
            contracts = primary;
        } else {
            let wider: Vec<HydratedOptionContract> = contracts
                .iter()
                .filter(|c| {
                    let m = otm_pct(c.strike);
                    (-0.12..=0.25).contains(&m)
                })
                .cloned()
                .collect();
            if !wider.is_empty() {
                contracts = wider;
            }
        }
    }

    contracts.sort_by(|a, b| {
        let score = |c: &HydratedOptionContract| -> f64 {
            let m = otm_pct(c.strike);
            // Prefer ATM to slight OTM (+2.5% sweet spot), penalize ITM slightly
            let moneyness_pen = (m - 0.025).abs() * 100.0 + if m < -0.005 { 3.0 } else { 0.0 };
            // Prefer liquid 7..=21 DTE swing window
            let dte_pen = if (7..=21).contains(&c.dte) {
                0.0
            } else if c.dte < 7 {
                (7 - c.dte) as f64 * 0.25
            } else {
                (c.dte - 21) as f64 * 0.15
            };
            let spread_pen = match (c.bid, c.ask) {
                (Some(bid), Some(ask)) if bid > 0.0 && ask >= bid => {
                    ((ask - bid) / ((bid + ask) * 0.5)) * 20.0
                }
                _ => 0.0,
            };
            let liq_bonus =
                ((c.volume.unwrap_or(0) + c.open_interest.unwrap_or(0)) as f64).ln_1p() * 0.4;
            moneyness_pen + dte_pen + spread_pen - liq_bonus
        };
        score(a)
            .total_cmp(&score(b))
            .then_with(|| a.occ_symbol.cmp(&b.occ_symbol))
    });

    contracts.truncate(cap);
    contracts.sort_by(|a, b| {
        a.expiration
            .cmp(&b.expiration)
            .then_with(|| a.strike.total_cmp(&b.strike))
            .then_with(|| a.occ_symbol.cmp(&b.occ_symbol))
    });
    contracts
}

/// Filters raw `/api/v1/platform/options/{symbol}/chain` JSON into a compact, curated
/// [`HydratedOptionChain`] containing strictly liquid `>= 1 DTE` (`1..=35` DTE, zero 0-DTE)
/// contracts (up to 4 ATM/near-OTM CALLs + 4 ATM/near-OTM PUTs) with canonical OCC symbols.
pub fn filter_and_curate_option_chain(
    raw: &Value,
    underlying: &str,
    fallback_spot: Option<f64>,
    today_et: NaiveDate,
) -> Option<HydratedOptionChain> {
    let canon_underlying = canonicalize_symbol(underlying);
    if canon_underlying.is_empty() {
        return None;
    }
    if raw
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "unavailable" | "error"))
    {
        return None;
    }
    let raw_contracts = raw
        .get("contracts")
        .or_else(|| raw.get("options"))
        .or_else(|| raw.get("chain"))
        .and_then(Value::as_array)?;
    if raw_contracts.is_empty() {
        return None;
    }

    let spot_price = json_finite_f64(raw.get("spot_price").or_else(|| raw.get("underlying_price")))
        .filter(|&p| p > 0.0)
        .or_else(|| fallback_spot.filter(|&p| p.is_finite() && p > 0.0))
        .unwrap_or(0.0);
    let as_of_utc = raw
        .get("as_of_utc")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let pricing_source = raw
        .get("pricing_source")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    let mut calls: Vec<HydratedOptionContract> = Vec::new();
    let mut puts: Vec<HydratedOptionContract> = Vec::new();
    let mut seen_occ: BTreeSet<String> = BTreeSet::new();

    for item in raw_contracts {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.get("is_0dte").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(raw_opt_type) = obj.get("option_type").or_else(|| obj.get("type")).and_then(Value::as_str) else {
            continue;
        };
        let option_type = match raw_opt_type.trim().to_ascii_uppercase().as_str() {
            "C" | "CALL" => "CALL".to_string(),
            "P" | "PUT" => "PUT".to_string(),
            _ => continue,
        };
        let Some(exp_raw) = obj
            .get("expiration")
            .or_else(|| obj.get("expiration_date"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.len() >= 10)
        else {
            continue;
        };
        let expiration = exp_raw[..10].to_string();
        let Ok(exp_date) = NaiveDate::parse_from_str(&expiration, "%Y-%m-%d") else {
            continue;
        };
        let dte = (exp_date - today_et).num_days();
        if !(MIN_OPTION_HYDRATE_DTE..=MAX_OPTION_HYDRATE_DTE).contains(&dte) {
            continue;
        }
        if json_finite_f64(obj.get("dte")).is_some_and(|d| d < 0.5) {
            continue;
        }

        let Some(strike) = json_finite_f64(obj.get("strike")).filter(|&k| k > 0.0) else {
            continue;
        };

        let bid_raw = json_finite_f64(obj.get("bid"));
        let ask_raw = json_finite_f64(obj.get("ask"));
        let mark_raw = json_finite_f64(obj.get("mark_price").or_else(|| obj.get("mark")));
        let last_raw = json_finite_f64(obj.get("last_price").or_else(|| obj.get("last")));

        // Enforce bid/ask quote hygiene whenever live/CBOE bid-ask quotes are present.
        let (bid, ask) = match (bid_raw, ask_raw) {
            (Some(b), Some(a)) => {
                if b <= 0.0 || a <= 0.0 || a < b {
                    continue;
                }
                let mid = (b + a) * 0.5;
                let spread_pct = (a - b) / mid;
                if spread_pct > MAX_OPTION_HYDRATE_SPREAD_PCT {
                    continue;
                }
                (Some(b), Some(a))
            }
            (None, Some(a)) => {
                if a <= 0.0 {
                    continue;
                }
                (None, Some(a))
            }
            (Some(b), None) => {
                if b <= 0.0 {
                    continue;
                }
                (Some(b), None)
            }
            (None, None) => (None, None),
        };

        let mid_from_ba = match (bid, ask) {
            (Some(b), Some(a)) => Some((b + a) * 0.5),
            _ => None,
        };
        let mark = mark_raw
            .filter(|&m| m > 0.0)
            .or(mid_from_ba)
            .or(ask)
            .or_else(|| last_raw.filter(|&l| l > 0.0));
        let Some(mark) = mark.filter(|&m| m.is_finite() && m > 0.0) else {
            continue;
        };

        let volume = json_u64(obj.get("volume"));
        let open_interest = json_u64(obj.get("open_interest").or_else(|| obj.get("openInterest")));
        // Reject live/CBOE contracts explicitly reporting zero liquidity on both volume & OI.
        if volume == Some(0) && open_interest == Some(0) {
            continue;
        }

        // Preserve valid provider OCC symbol when consistent, else format canonical OCC symbol.
        let provided_occ = obj
            .get("occ_symbol")
            .or_else(|| obj.get("contract_symbol"))
            .or_else(|| obj.get("contractSymbol"))
            .or_else(|| obj.get("symbol"))
            .and_then(Value::as_str)
            .map(canonicalize_symbol)
            .filter(|cand| {
                parse_occ_option_symbol_full(cand).is_some_and(|(_, ot, st, exp)| {
                    ot == option_type && exp == expiration && (st.to_f64() - strike).abs() < 0.005
                })
            });
        let Some(occ_symbol) = provided_occ
            .or_else(|| format_occ_option_symbol(&canon_underlying, &expiration, &option_type, strike))
        else {
            continue;
        };
        if !seen_occ.insert(occ_symbol.clone()) {
            continue;
        }

        let delta = json_finite_f64(obj.get("delta"));
        let iv = json_finite_f64(
            obj.get("iv")
                .or_else(|| obj.get("implied_volatility"))
                .or_else(|| obj.get("impliedVolatility")),
        )
        .filter(|&v| v >= 0.0);

        let contract = HydratedOptionContract {
            occ_symbol,
            option_type: option_type.clone(),
            strike,
            expiration,
            dte,
            bid,
            ask,
            mark,
            delta,
            iv,
            volume,
            open_interest,
        };
        if option_type == "CALL" {
            calls.push(contract);
        } else {
            puts.push(contract);
        }
    }

    let curated_calls = curate_option_side(calls, true, spot_price, MAX_HYDRATED_CONTRACTS_PER_SIDE);
    let curated_puts = curate_option_side(puts, false, spot_price, MAX_HYDRATED_CONTRACTS_PER_SIDE);
    if curated_calls.is_empty() && curated_puts.is_empty() {
        return None;
    }

    Some(HydratedOptionChain {
        underlying: canon_underlying,
        spot_price,
        as_of_utc,
        pricing_source,
        calls: curated_calls,
        puts: curated_puts,
    })
}

#[allow(clippy::too_many_arguments)]
async fn hydrate_option_chains(
    client: &QuantVibeClient,
    watched_symbols: &[String],
    symbols: &[String],
    discovery_meta: &BTreeMap<String, (String, String)>,
    quotes: &BTreeMap<String, Value>,
    ground_truth: &mut BTreeMap<String, GroundTruthPackProto>,
    subscription_warnings: &mut Vec<String>,
    platform_unreachable: &mut bool,
    now_utc: DateTime<Utc>,
) -> BTreeMap<String, HydratedOptionChain> {
    let candidates = select_option_chain_candidates(
        watched_symbols,
        symbols,
        discovery_meta,
        ground_truth,
        MAX_OPTION_CHAIN_FETCH_ATTEMPTS,
    );
    let today_et = now_utc.with_timezone(&New_York).date_naive();
    let expires_at_utc = (now_utc + chrono::Duration::minutes(15)).to_rfc3339();
    let mut hydrated: BTreeMap<String, HydratedOptionChain> = BTreeMap::new();

    for sym in candidates {
        if *platform_unreachable || hydrated.len() >= MAX_HYDRATED_OPTION_CHAINS {
            break;
        }
        let fallback_spot = ground_truth
            .get(&sym)
            .and_then(GroundTruthPackProto::spot_fixed)
            .map(FixedDecimal::to_f64)
            .or_else(|| {
                quotes
                    .get(&sym)
                    .and_then(crate::adapters::extract_quote_price)
                    .map(FixedDecimal::to_f64)
            });

        match client.get_options_chain(&sym, None).await {
            Ok(raw) => {
                if let Some(chain) =
                    filter_and_curate_option_chain(&raw, &sym, fallback_spot, today_et)
                {
                    let all_contracts: Vec<HydratedOptionContract> =
                        chain.all_contracts().cloned().collect();
                    if let Some(pack) = ground_truth.get_mut(&sym) {
                        pack.hydrated_options = all_contracts;
                    } else if chain.spot_price.is_finite() && chain.spot_price > 0.0 {
                        if let Ok(spot_dec) = DecimalValue::from_f64_checked(chain.spot_price) {
                            let mut numeric = BTreeMap::new();
                            numeric.insert("spot_price".to_string(), chain.spot_price);
                            ground_truth.insert(
                                sym.clone(),
                                GroundTruthPackProto {
                                    snapshot_id: format!(
                                        "opt-chain-{sym}-{}",
                                        now_utc.timestamp()
                                    ),
                                    symbol: sym.clone(),
                                    as_of_utc: if chain.as_of_utc.is_empty() {
                                        now_utc.to_rfc3339()
                                    } else {
                                        chain.as_of_utc.clone()
                                    },
                                    snapshot_sha256: String::new(),
                                    spot_price: Some(spot_dec),
                                    numeric_ground_truth: numeric,
                                    decision_card_json: String::new(),
                                    expires_at_utc: expires_at_utc.clone(),
                                    hydrated_options: all_contracts,
                                },
                            );
                        }
                    }
                    hydrated.insert(sym, chain);
                } else {
                    tracing::debug!(
                        symbol = %sym,
                        "options chain returned no liquid >= 1 DTE contracts; skipping symbol"
                    );
                }
            }
            Err(err) => {
                if record_subscription_warning(subscription_warnings, &err) {
                    tracing::info!(
                        symbol = %sym,
                        "options chain endpoint requires QuantVibe Intel subscription (HTTP 402); skipping remaining option pre-hydration"
                    );
                    break;
                } else if is_platform_unreachable(&err) {
                    *platform_unreachable = true;
                    tracing::warn!(
                        symbol = %sym,
                        error = %err,
                        "QuantVibe platform unreachable during options pre-hydration; continuing standalone"
                    );
                    break;
                } else {
                    tracing::debug!(
                        symbol = %sym,
                        error = %err,
                        "options chain unavailable for symbol; skipping gracefully"
                    );
                }
            }
        }
    }

    if !hydrated.is_empty() {
        let total_contracts: usize = hydrated
            .values()
            .map(|c| c.calls.len() + c.puts.len())
            .sum();
        tracing::info!(
            symbols = ?hydrated.keys().collect::<Vec<_>>(),
            total_contracts,
            "pre-hydrated liquid >= 1 DTE option chains for cycle context and Dexter grounding"
        );
    }
    hydrated
}

/// Minimum unfilled resting age (seconds) before a plain opening entry LIMIT order is deemed stale
/// (`max(interval_seconds * 2, 1200)`).
pub fn stale_entry_threshold_seconds(interval_seconds: u64) -> i64 {
    interval_seconds
        .saturating_mul(2)
        .max(MIN_STALE_ENTRY_AGE_SECS)
        .min(i64::MAX as u64) as i64
}

/// Deterministically identifies stale, 100%-unfilled, agent-owned OPENING entry LIMIT orders
/// that should be cancelled to free tied-up buying power during an active market session.
///
/// Strict safety invariants (NEVER cancelled):
/// - Any protective exit order (`exit_*`, `tracked_exit_order_ids`, `order_class=oco|oto`,
///   `parent_order_id.is_some()`, `status=held`, `OrderType::Stop|StopLimit`, or `stop_price.is_some()`)
/// - Any closing / risk-reducing order (`SELL` when holding long `qty > 0`, or `BUY` when holding short `qty < 0`)
/// - Any foreign / human-manual order (not prefixed by `agent_order_prefix` and not in `tracked_entry_order_ids`)
/// - Any partially-filled order (`filled_quantity > 0`)
/// - Any order younger than `max(interval_seconds * 2, 1200)` seconds or missing `submitted_at_utc`
/// - Any order during `Closed`/`MaintenanceBreak`, or any GTC / option order outside `Regular` hours
#[allow(clippy::too_many_arguments)]
pub fn select_stale_opening_entry_orders<'a>(
    open_orders: &'a [OpenOrder],
    snapshot: &AccountSnapshot,
    risk_policy: &RiskPolicy,
    agent_order_prefix: &str,
    tracked_entry_order_ids: &HashSet<String>,
    tracked_exit_order_ids: &HashSet<String>,
    managed_set: Option<&BTreeSet<String>>,
    active_session: MarketSession,
    interval_seconds: u64,
    now_utc: DateTime<Utc>,
) -> Vec<(&'a OpenOrder, i64)> {
    if matches!(
        active_session,
        MarketSession::Closed | MarketSession::MaintenanceBreak
    ) {
        return Vec::new();
    }

    let threshold_secs = stale_entry_threshold_seconds(interval_seconds);
    let mut held_qty_by_sym: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    for pos in &snapshot.positions {
        let sym = canonicalize_symbol(&pos.symbol);
        if sym.is_empty() {
            continue;
        }
        let cur = held_qty_by_sym
            .get(&sym)
            .copied()
            .unwrap_or(FixedDecimal::ZERO);
        if let Ok(sum) = cur.checked_add(pos.quantity) {
            held_qty_by_sym.insert(sym, sum);
        }
    }

    let mut stale: Vec<(&'a OpenOrder, i64)> = Vec::new();
    for open in open_orders {
        let sym = canonicalize_symbol(&open.symbol);
        if sym.is_empty() {
            continue;
        }
        if managed_set.is_some_and(|allowed| !allowed.contains(&sym)) {
            continue;
        }

        // Only active, top-level, 100%-unfilled LIMIT orders (never `held` bracket child legs,
        // never partially filled entries, never stop / stop-limit / market orders).
        let status_lower = open.status.trim().to_ascii_lowercase();
        if !matches!(
            status_lower.as_str(),
            "new" | "accepted" | "open" | "pending_new" | "accepted_for_bidding"
        ) {
            continue;
        }
        if !open.filled_quantity.is_zero() || !open.remaining_quantity.is_positive() {
            continue;
        }
        if open.order_type != OrderType::Limit || open.stop_price.is_some() {
            continue;
        }
        if open
            .parent_order_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        {
            continue;
        }

        // Never touch exit orders, OCO/OTO protective structures, or foreign/manual orders (P0-1).
        if open
            .client_order_id
            .trim()
            .to_ascii_lowercase()
            .starts_with("exit_")
            || tracked_exit_order_ids.contains(&open.broker_order_ref)
        {
            continue;
        }
        let class_lower = open
            .order_class
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(class_lower.as_str(), "" | "simple" | "bracket") {
            continue;
        }
        let is_agent_entry = (!agent_order_prefix.is_empty()
            && open.client_order_id.starts_with(agent_order_prefix))
            || tracked_entry_order_ids.contains(&open.broker_order_ref);
        if !is_agent_entry {
            continue;
        }

        // Session eligibility: GTC orders and options only trade during Regular hours.
        let tif_lower = open
            .time_in_force
            .as_deref()
            .unwrap_or("day")
            .trim()
            .to_ascii_lowercase();
        if active_session != MarketSession::Regular
            && (!risk_policy.allow_extended_hours
                || open.asset_type == AssetType::Option
                || tif_lower != "day")
        {
            continue;
        }

        // Strictly OPENING entries only — NEVER closing/protective orders for existing positions!
        let held_qty = held_qty_by_sym
            .get(&sym)
            .copied()
            .unwrap_or(FixedDecimal::ZERO);
        match open.side {
            OrderSide::Buy => {
                if held_qty.is_negative() {
                    continue;
                }
            }
            OrderSide::Sell => {
                if held_qty.is_positive()
                    || open.asset_type == AssetType::Option
                    || !risk_policy.allow_short
                {
                    continue;
                }
            }
        }

        let Some(sub_raw) = open
            .submitted_at_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Ok(submitted_at) = DateTime::parse_from_rfc3339(sub_raw) else {
            continue;
        };
        let age_secs = now_utc
            .signed_duration_since(submitted_at.with_timezone(&Utc))
            .num_seconds();
        if age_secs >= threshold_secs {
            stale.push((open, age_secs));
        }
    }

    stale
}

#[allow(clippy::too_many_arguments)]
async fn cleanup_stale_opening_entry_orders(
    broker: &dyn Broker,
    risk_policy: &RiskPolicy,
    pre_snapshot: &mut AccountSnapshot,
    open_orders: &mut Vec<OpenOrder>,
    runtime_state: &mut AgentRuntimeState,
    agent_order_prefix: &str,
    managed_set: Option<&BTreeSet<String>>,
    active_session: MarketSession,
    interval_seconds: u64,
    now_utc: DateTime<Utc>,
    dry_run: bool,
) -> usize {
    if open_orders.is_empty() {
        return 0;
    }
    let mut tracked_exit_order_ids: HashSet<String> = HashSet::new();
    let mut tracked_entry_order_ids: HashSet<String> = HashSet::new();
    for plan in runtime_state.pending_exit_plans.values() {
        if !plan.entry_order_id.trim().is_empty() {
            tracked_entry_order_ids.insert(plan.entry_order_id.clone());
        }
        for eid in &plan.exit_order_ids {
            if !eid.trim().is_empty() {
                tracked_exit_order_ids.insert(eid.clone());
            }
        }
    }
    for (ord_id, rec) in &runtime_state.pending_orders {
        if !rec.completed
            && !ord_id.trim().is_empty()
            && !rec.client_order_id.trim().to_ascii_lowercase().starts_with("exit_")
            && !tracked_exit_order_ids.contains(ord_id)
        {
            tracked_entry_order_ids.insert(ord_id.clone());
        }
    }

    struct StaleEntryCandidate {
        broker_order_ref: String,
        symbol: String,
        side: OrderSide,
        qty: FixedDecimal,
        limit_price: Option<FixedDecimal>,
        time_in_force: Option<String>,
        age_secs: i64,
    }

    let threshold_secs = stale_entry_threshold_seconds(interval_seconds);
    let stale_candidates: Vec<StaleEntryCandidate> =
        select_stale_opening_entry_orders(
            open_orders,
            pre_snapshot,
            risk_policy,
            agent_order_prefix,
            &tracked_entry_order_ids,
            &tracked_exit_order_ids,
            managed_set,
            active_session,
            interval_seconds,
            now_utc,
        )
        .into_iter()
        .map(|(o, age)| StaleEntryCandidate {
            broker_order_ref: o.broker_order_ref.clone(),
            symbol: canonicalize_symbol(&o.symbol),
            side: o.side,
            qty: o.remaining_quantity,
            limit_price: o.limit_price,
            time_in_force: o.time_in_force.clone(),
            age_secs: age,
        })
        .collect();

    if stale_candidates.is_empty() {
        return 0;
    }

    if dry_run {
        for cand in &stale_candidates {
            tracing::info!(
                symbol = %cand.symbol,
                broker_order_ref = %cand.broker_order_ref,
                side = %cand.side.as_wire_str(),
                qty = %cand.qty,
                limit_price = ?cand.limit_price,
                time_in_force = ?cand.time_in_force,
                age_secs = cand.age_secs,
                threshold_secs,
                "dry-run: would cancel stale unfilled opening entry limit order to free buying power"
            );
        }
        return 0;
    }

    let mut cancelled_ids: Vec<String> = Vec::new();
    for cand in &stale_candidates {
        let oid = &cand.broker_order_ref;
        let sym = &cand.symbol;
        tracing::info!(
            symbol = %sym,
            broker_order_ref = %oid,
            side = %cand.side.as_wire_str(),
            qty = %cand.qty,
            limit_price = ?cand.limit_price,
            time_in_force = ?cand.time_in_force,
            age_secs = cand.age_secs,
            threshold_secs,
            "cancelling stale unfilled opening entry limit order to free buying power"
        );
        match broker.cancel_order(oid).await {
            Ok(()) => {
                cancelled_ids.push(oid.clone());
            }
            Err(BrokerError::HttpStatus { status, body }) if status == 404 || status == 422 => {
                tracing::info!(
                    symbol = %sym,
                    broker_order_ref = %oid,
                    status,
                    body = %body,
                    "stale opening entry limit order already closed/filled on broker"
                );
            }
            Err(err) => {
                tracing::warn!(
                    symbol = %sym,
                    broker_order_ref = %oid,
                    error = %err,
                    "failed to cancel stale unfilled opening entry limit order; continuing cycle"
                );
            }
        }
    }

    if cancelled_ids.is_empty() {
        return 0;
    }

    let cancelled_set: HashSet<&str> = cancelled_ids.iter().map(String::as_str).collect();
    for attempt in 0..5u32 {
        if let Ok(latest_open) = broker.list_open_orders().await {
            let still_open = latest_open
                .iter()
                .any(|o| cancelled_set.contains(o.broker_order_ref.as_str()));
            *open_orders = latest_open;
            if !still_open {
                break;
            }
        }
        if attempt < 4 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    if let Ok(refreshed_snap) = broker.get_account_snapshot().await {
        *pre_snapshot = refreshed_snap;
    }

    // Mark confirmed unfilled cancelled entry plans/orders cleanly so ExitOrderManager doesn't
    // keep polling a cancelled entry order.
    let now_iso = Utc::now().to_rfc3339();
    for oid in &cancelled_ids {
        let confirmed_unfilled_canceled = match broker.get_order_status(oid).await {
            Ok(st) => {
                let sl = st.status.trim().to_ascii_lowercase();
                matches!(sl.as_str(), "canceled" | "cancelled" | "expired")
                    && st.filled_quantity.is_zero()
            }
            Err(_) => !open_orders.iter().any(|o| o.broker_order_ref == *oid),
        };
        if confirmed_unfilled_canceled {
            runtime_state.complete_pending_order(oid);
            if let Some(plan) = runtime_state.pending_exit_plans.get_mut(oid) {
                if plan.status == PendingExitPlanStatus::AwaitingEntryFill {
                    plan.status = PendingExitPlanStatus::Canceled;
                    plan.updated_at_utc = now_iso.clone();
                }
            }
        }
    }

    cancelled_ids.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::{AssetType, OrderType};

    #[test]
    fn agent_client_order_id_is_deterministic_scoped_and_within_48_chars() {
        let ord = OrderIntent {
            client_order_id: String::new(),
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: FixedDecimal::from_str_exact("10").unwrap(),
            limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: None,
            order_class: None,
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "test".into(),
        };
        let id1 = compute_agent_client_order_id("agent-live-1", "run-1", 0, &ord);
        let id2 = compute_agent_client_order_id("agent-live-1", "run-1", 0, &ord);
        let id3 = compute_agent_client_order_id("agent-live-2", "run-1", 0, &ord);
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert!(id1.len() <= 48);
        assert!(id1.starts_with(&agent_order_id_prefix("agent-live-1")));
        assert!(!id3.starts_with(&agent_order_id_prefix("agent-live-1")));
    }

    #[test]
    fn remote_template_risk_profile_is_clamped_and_cannot_loosen_bundled_bounds() {
        let bundled = get_bundled_template("system-value-core-quant").unwrap();
        let loosened = TemplateRiskProfile {
            allow_options: true,
            allow_short: true,
            max_single_position_pct: 1.0,
            max_options_allocation_pct: 1.0,
            max_orders_per_cycle: 100,
            allow_market_orders: true,
            allow_stop_market_orders: true,
            max_limit_collar_pct: 0.5,
            allow_extended_hours: true,
            require_bracket_on_entry: false,
            auto_place_exit_orders: false,
            wash_sale_policy: crate::wash_sale::WashSalePolicy::Off,
        };
        let clamped = clamp_remote_risk_profile(&loosened, &bundled.risk_profile);
        assert!(clamped.require_bracket_on_entry);
        assert!(clamped.auto_place_exit_orders);
        assert_eq!(clamped.wash_sale_policy, crate::wash_sale::WashSalePolicy::Block);
        assert!(!clamped.allow_market_orders);
        assert!(!clamped.allow_stop_market_orders);
        assert!(!clamped.allow_options);
        assert!(!clamped.allow_short);
        assert!(clamped.max_single_position_pct <= bundled.risk_profile.max_single_position_pct);
        assert!(clamped.max_orders_per_cycle <= bundled.risk_profile.max_orders_per_cycle);
        assert!(clamped.max_limit_collar_pct <= bundled.risk_profile.max_limit_collar_pct);
    }

    #[test]
    fn resolve_order_rationale_prefers_order_then_symbol_thesis_then_run_thesis() {
        use crate::wire::{
            AutoTradeCapitalDeploymentProto, AutoTradeReviewedInvestmentProto,
            AutoTradeRunAnalysisProto, AutoTradeThinkingStepProto,
        };

        let mut ord = OrderIntent {
            client_order_id: "qv-test-1".into(),
            symbol: "BRK-B".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: FixedDecimal::from_str_exact("2").unwrap(),
            limit_price: Some(FixedDecimal::from_str_exact("480").unwrap()),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: None,
            order_class: None,
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "  Explicit AI entry reason.  ".into(),
        };
        let mut analysis = AutoTradeRunAnalysisProto {
            reviewed_investments: vec![AutoTradeReviewedInvestmentProto {
                symbol: "BRK.B".into(),
                decision_reason: "Berkshire insurance float + 24% margin of safety.".into(),
                opinion_summary: "Wide moat".into(),
                ..Default::default()
            }],
            capital_deployment: Some(AutoTradeCapitalDeploymentProto {
                rationale: "Deploying 15% of excess cash into Grade A compounders.".into(),
                ..Default::default()
            }),
            thinking_process: vec![AutoTradeThinkingStepProto {
                step: 1,
                conclusion: "Allocate selectively to highest conviction names.".into(),
                ..Default::default()
            }],
            ..Default::default()
        };

        // 1. Explicit order rationale wins.
        assert_eq!(
            resolve_order_rationale(&ord, &analysis),
            "Explicit AI entry reason."
        );

        // 2. Blank order rationale falls back to matching symbol decision_reason (with BRK-B/BRK.B parity).
        ord.rationale = "   ".into();
        assert_eq!(
            resolve_order_rationale(&ord, &analysis),
            "Berkshire insurance float + 24% margin of safety."
        );

        // 3. Falls back to capital_deployment.rationale if symbol review has no reason.
        analysis.reviewed_investments.clear();
        assert_eq!(
            resolve_order_rationale(&ord, &analysis),
            "Deploying 15% of excess cash into Grade A compounders."
        );

        // 4. Falls back to thinking_process conclusion if capital_deployment is absent.
        analysis.capital_deployment = None;
        assert_eq!(
            resolve_order_rationale(&ord, &analysis),
            "Allocate selectively to highest conviction names."
        );

        // 5. Generic broker-synthesized placeholders are recognized for delayed-fill hydration.
        assert!(is_generic_or_empty_fill_rationale(""));
        assert!(is_generic_or_empty_fill_rationale("   "));
        assert!(is_generic_or_empty_fill_rationale(
            "Synced Alpaca LIMIT fill (filled): BUY BRK.B @ 480"
        ));
        assert!(is_generic_or_empty_fill_rationale(
            "Synced Alpaca FILL activity: BUY BRK.B @ 480"
        ));
        assert!(is_generic_or_empty_fill_rationale(
            "Synced trade_gateway fill: BUY BRK.B @ 480"
        ));
        assert!(!is_generic_or_empty_fill_rationale(
            "Berkshire insurance float + 24% margin of safety."
        ));
    }

    #[test]
    fn broker_quote_merge_never_clobbers_fresher_premarket_platform_quote() {
        let fresh_platform = LiveQuote {
            symbol: "MSFT".into(),
            bid_price: None,
            ask_price: None,
            last_price: Some(FixedDecimal::from_str_exact("453.00").unwrap()),
            timestamp_utc: Some("2026-12-07T09:50:47Z".into()),
        };
        let stale_iex_friday = LiveQuote {
            symbol: "MSFT".into(),
            bid_price: Some(FixedDecimal::from_str_exact("467.00").unwrap()),
            ask_price: Some(FixedDecimal::from_str_exact("467.20").unwrap()),
            last_price: Some(FixedDecimal::from_str_exact("467.10").unwrap()),
            timestamp_utc: Some("2026-12-04T20:59:59Z".into()),
        };
        assert!(
            !should_prefer_broker_quote(Some(&fresh_platform), &stale_iex_friday),
            "stale Friday IEX broker quote must not clobber fresh Pre-Market platform quote"
        );

        let fresher_rth_broker = LiveQuote {
            symbol: "MSFT".into(),
            bid_price: Some(FixedDecimal::from_str_exact("454.10").unwrap()),
            ask_price: Some(FixedDecimal::from_str_exact("454.20").unwrap()),
            last_price: Some(FixedDecimal::from_str_exact("454.15").unwrap()),
            timestamp_utc: Some("2026-12-07T14:35:00Z".into()),
        };
        assert!(
            should_prefer_broker_quote(Some(&fresh_platform), &fresher_rth_broker),
            "fresher broker quote must override older platform quote"
        );
        assert!(
            should_prefer_broker_quote(None, &stale_iex_friday),
            "broker quote for symbol absent from platform quotes must be inserted"
        );
    }

    #[test]
    fn quote_needs_broker_refresh_detects_daily_parquet_and_stale_quotes() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-08T16:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let parquet_q = serde_json::json!({
            "symbol": "MU",
            "price": 100.0,
            "source": "daily_parquet",
            "as_of_utc": "2026-12-08T15:59:30Z"
        });
        assert!(quote_needs_broker_refresh(&parquet_q, now, 300));

        let stale_live_q = serde_json::json!({
            "symbol": "MU",
            "price": 100.0,
            "source": "live_snapshot",
            "as_of_utc": "2026-12-08T15:40:00Z"
        });
        assert!(quote_needs_broker_refresh(&stale_live_q, now, 300));

        let fresh_live_q = serde_json::json!({
            "symbol": "SOXL",
            "price": 32.0,
            "source": "live_snapshot",
            "as_of_utc": "2026-12-08T15:58:00Z"
        });
        assert!(!quote_needs_broker_refresh(&fresh_live_q, now, 300));
    }

    #[test]
    fn select_option_chain_candidates_prioritizes_watchlist_then_high_beta_and_skips_occ_crypto() {
        let watched = vec!["AMD".to_string(), "BTC-USD".to_string(), "NVDA260619C00150000".to_string()];
        let symbols = vec![
            "KO".to_string(),
            "JNJ".to_string(),
            "SOXL".to_string(),
            "PLTR".to_string(),
            "NVDA".to_string(),
            "TQQQ".to_string(),
        ];
        let mut discovery_meta = BTreeMap::new();
        discovery_meta.insert(
            "SOXL".to_string(),
            ("Leveraged ETF".to_string(), "3x semiconductor momentum leader".to_string()),
        );
        discovery_meta.insert(
            "PLTR".to_string(),
            ("Momentum".to_string(), "High-beta breakout catalyst".to_string()),
        );
        let picked = select_option_chain_candidates(
            &watched,
            &symbols,
            &discovery_meta,
            &BTreeMap::new(),
            4,
        );
        assert_eq!(picked.len(), 4);
        assert_eq!(picked[0], "AMD", "watched symbol must be first");
        assert!(picked.contains(&"SOXL".to_string()));
        assert!(picked.contains(&"PLTR".to_string()));
        assert!(!picked.contains(&"BTC-USD".to_string()));
        assert!(!picked.contains(&"NVDA260619C00150000".to_string()));
        assert!(!picked.contains(&"KO".to_string()));
    }

    #[test]
    fn filter_and_curate_option_chain_enforces_ge_1_dte_liquidity_and_curated_slice() {
        let today = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let raw = serde_json::json!({
            "status": "ok",
            "symbol": "NVDA",
            "spot_price": 150.0,
            "as_of_utc": "2026-06-01T15:00:00Z",
            "pricing_source": "live_option_chain",
            "contracts": [
                // 0-DTE must be rejected
                {"expiration": "2026-06-01", "option_type": "CALL", "strike": 150.0, "bid": 1.0, "ask": 1.1, "mark_price": 1.05, "dte": 0.1, "is_0dte": true, "volume": 5000, "open_interest": 10000},
                // > 35 DTE must be rejected
                {"expiration": "2026-08-21", "option_type": "CALL", "strike": 150.0, "bid": 12.0, "ask": 12.4, "mark_price": 12.2, "dte": 81.0, "volume": 500, "open_interest": 1000},
                // Wide spread (> 25%) must be rejected
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 152.5, "bid": 1.0, "ask": 2.0, "mark_price": 1.5, "dte": 18.0, "volume": 100, "open_interest": 200},
                // Zero-bid must be rejected
                {"expiration": "2026-06-19", "option_type": "PUT", "strike": 147.5, "bid": 0.0, "ask": 0.5, "mark_price": 0.25, "dte": 18.0, "volume": 100, "open_interest": 200},
                // Zero volume AND zero OI must be rejected
                {"expiration": "2026-06-19", "option_type": "PUT", "strike": 146.0, "bid": 3.0, "ask": 3.2, "mark_price": 3.1, "dte": 18.0, "volume": 0, "open_interest": 0},
                // 6 valid liquid >= 1 DTE CALLs -> curated down to 4 ATM/near-OTM
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 150.0, "bid": 5.10, "ask": 5.30, "mark_price": 5.20, "dte": 18.0, "delta": 0.51, "iv": 0.54, "volume": 1200, "open_interest": 4500},
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 152.5, "bid": 4.10, "ask": 4.30, "mark_price": 4.20, "dte": 18.0, "delta": 0.44, "iv": 0.53, "volume": 900, "open_interest": 3200},
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 155.0, "bid": 3.20, "ask": 3.40, "mark_price": 3.30, "dte": 18.0, "delta": 0.37, "iv": 0.52, "volume": 800, "open_interest": 2900},
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 157.5, "bid": 2.40, "ask": 2.60, "mark_price": 2.50, "dte": 18.0, "delta": 0.31, "iv": 0.52, "volume": 600, "open_interest": 2100},
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 165.0, "bid": 1.10, "ask": 1.20, "mark_price": 1.15, "dte": 18.0, "delta": 0.16, "iv": 0.55, "volume": 400, "open_interest": 1500},
                {"expiration": "2026-06-19", "option_type": "CALL", "strike": 175.0, "bid": 0.45, "ask": 0.50, "mark_price": 0.475, "dte": 18.0, "delta": 0.08, "iv": 0.58, "volume": 300, "open_interest": 1000},
                // 2 valid liquid >= 1 DTE PUTs
                {"expiration": "2026-06-19", "option_type": "PUT", "strike": 150.0, "bid": 4.80, "ask": 5.00, "mark_price": 4.90, "dte": 18.0, "delta": -0.49, "iv": 0.55, "volume": 1100, "open_interest": 4000},
                {"expiration": "2026-06-19", "option_type": "PUT", "strike": 145.0, "bid": 2.90, "ask": 3.10, "mark_price": 3.00, "dte": 18.0, "delta": -0.35, "iv": 0.56, "volume": 750, "open_interest": 2600}
            ]
        });

        let chain = filter_and_curate_option_chain(&raw, "NVDA", Some(150.0), today)
            .expect("valid chain must hydrate");
        assert_eq!(chain.underlying, "NVDA");
        assert_eq!(chain.calls.len(), 4, "must cap at 4 ATM/near-OTM calls");
        assert_eq!(chain.puts.len(), 2);
        assert!(chain.all_contracts().all(|c| c.dte >= 1 && c.dte <= 35));
        assert!(chain.calls.iter().any(|c| c.occ_symbol == "NVDA260619C00150000"));
        assert!(chain.puts.iter().any(|c| c.occ_symbol == "NVDA260619P00145000"));
        assert!(!chain.calls.iter().any(|c| c.strike == 175.0));

        // Unavailable / empty chain returns None gracefully
        let unavail = serde_json::json!({"status": "unavailable", "contracts": []});
        assert!(filter_and_curate_option_chain(&unavail, "NVDA", Some(150.0), today).is_none());
    }

    #[test]
    fn select_stale_opening_entry_orders_cancels_only_stale_unfilled_agent_entries_and_protects_exits() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-06-15T15:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let stale_ts = (now - chrono::Duration::seconds(1800)).to_rfc3339();
        let fresh_ts = (now - chrono::Duration::seconds(300)).to_rfc3339();
        let prefix = agent_order_id_prefix("ag_short-term-alpha");

        let mut policy = RiskPolicy {
            allow_short: true,
            ..RiskPolicy::default()
        };

        let snapshot = AccountSnapshot {
            positions: vec![
                crate::risk::PositionSnapshot {
                    symbol: "AAPL".into(),
                    asset_type: AssetType::Equity,
                    quantity: FixedDecimal::from_str_exact("10").unwrap(),
                    avg_cost: FixedDecimal::from_str_exact("200").unwrap(),
                    mark_price: FixedDecimal::from_str_exact("205").unwrap(),
                    market_value: FixedDecimal::from_str_exact("2050").unwrap(),
                    unrealized_pnl: FixedDecimal::from_str_exact("50").unwrap(),
                    option_type: None,
                    strike: None,
                    expiration: None,
                },
                crate::risk::PositionSnapshot {
                    symbol: "TSLA".into(),
                    asset_type: AssetType::Equity,
                    quantity: FixedDecimal::from_str_exact("-5").unwrap(),
                    avg_cost: FixedDecimal::from_str_exact("250").unwrap(),
                    mark_price: FixedDecimal::from_str_exact("240").unwrap(),
                    market_value: FixedDecimal::from_str_exact("-1200").unwrap(),
                    unrealized_pnl: FixedDecimal::from_str_exact("50").unwrap(),
                    option_type: None,
                    strike: None,
                    expiration: None,
                },
            ],
            ..Default::default()
        };

        let make_order = |id: &str,
                          cid: &str,
                          sym: &str,
                          side: OrderSide,
                          otype: OrderType,
                          class: Option<&str>,
                          tif: &str,
                          status: &str,
                          filled: &str,
                          stop: Option<&str>,
                          parent: Option<&str>,
                          ts: Option<String>| OpenOrder {
            broker_order_ref: id.into(),
            client_order_id: cid.into(),
            symbol: sym.into(),
            asset_type: AssetType::Equity,
            side,
            order_type: otype,
            quantity: FixedDecimal::from_str_exact("10").unwrap(),
            filled_quantity: FixedDecimal::from_str_exact(filled).unwrap(),
            remaining_quantity: FixedDecimal::from_str_exact("10")
                .unwrap()
                .checked_sub(FixedDecimal::from_str_exact(filled).unwrap())
                .unwrap(),
            notional: None,
            limit_price: Some(FixedDecimal::from_str_exact("100").unwrap()),
            stop_price: stop.map(|s| FixedDecimal::from_str_exact(s).unwrap()),
            status: status.into(),
            order_class: class.map(str::to_string),
            time_in_force: Some(tif.into()),
            submitted_at_utc: ts,
            parent_order_id: parent.map(str::to_string),
        };

        let open_orders = vec![
            // 1. SHOULD CANCEL: stale unfilled GTC opening BUY bracket parent (flat position)
            make_order("ord-stale-buy", &format!("{prefix}1"), "NVDA", OrderSide::Buy, OrderType::Limit, Some("bracket"), "gtc", "new", "0", None, None, Some(stale_ts.clone())),
            // 2. SHOULD CANCEL: stale unfilled opening SELL_SHORT limit (flat position, allow_short=true)
            make_order("ord-stale-short", &format!("{prefix}2"), "AMD", OrderSide::Sell, OrderType::Limit, Some("simple"), "day", "accepted", "0", None, None, Some(stale_ts.clone())),
            // 3. MUST PRESERVE: fresh opening BUY (< 1200s threshold)
            make_order("ord-fresh-buy", &format!("{prefix}3"), "META", OrderSide::Buy, OrderType::Limit, Some("bracket"), "gtc", "new", "0", None, None, Some(fresh_ts)),
            // 4. MUST PRESERVE: protective take-profit SELL limit on existing LONG AAPL
            make_order("ord-tp-aapl", &format!("{prefix}4"), "AAPL", OrderSide::Sell, OrderType::Limit, Some("simple"), "gtc", "new", "0", None, None, Some(stale_ts.clone())),
            // 5. MUST PRESERVE: protective stop-loss on existing LONG AAPL
            make_order("ord-sl-aapl", &format!("{prefix}5"), "AAPL", OrderSide::Sell, OrderType::StopLimit, Some("oco"), "gtc", "new", "0", Some("190"), None, Some(stale_ts.clone())),
            // 6. MUST PRESERVE: bracket child leg (`parent_order_id = Some`)
            make_order("ord-child-leg", &format!("{prefix}6"), "NVDA", OrderSide::Sell, OrderType::Limit, Some("bracket"), "gtc", "held", "0", None, Some("ord-stale-buy"), Some(stale_ts.clone())),
            // 7. MUST PRESERVE: closing BUY-to-cover on existing SHORT TSLA
            make_order("ord-cover-tsla", &format!("{prefix}7"), "TSLA", OrderSide::Buy, OrderType::Limit, Some("simple"), "gtc", "new", "0", None, None, Some(stale_ts.clone())),
            // 8. MUST PRESERVE: gateway exit_* order
            make_order("ord-exit-prefix", "exit_abc_123", "MSFT", OrderSide::Sell, OrderType::Limit, Some("simple"), "gtc", "new", "0", None, None, Some(stale_ts.clone())),
            // 9. MUST PRESERVE: foreign/manual human BUY order
            make_order("ord-foreign", "manual-human-buy-1", "NFLX", OrderSide::Buy, OrderType::Limit, Some("simple"), "gtc", "new", "0", None, None, Some(stale_ts.clone())),
            // 10. MUST PRESERVE: partially filled opening BUY order
            make_order("ord-partial", &format!("{prefix}10"), "AMZN", OrderSide::Buy, OrderType::Limit, Some("simple"), "day", "partially_filled", "3", None, None, Some(stale_ts.clone())),
            // 11. MUST PRESERVE: OCO order class
            make_order("ord-oco", &format!("{prefix}11"), "SPY", OrderSide::Buy, OrderType::Limit, Some("oco"), "gtc", "new", "0", None, None, Some(stale_ts)),
        ];

        let selected = select_stale_opening_entry_orders(
            &open_orders,
            &snapshot,
            &policy,
            &prefix,
            &HashSet::new(),
            &HashSet::new(),
            None,
            MarketSession::Regular,
            300, // threshold = max(600, 1200) = 1200s
            now,
        );
        let ids: Vec<&str> = selected.iter().map(|(o, _)| o.broker_order_ref.as_str()).collect();
        assert_eq!(ids, vec!["ord-stale-buy", "ord-stale-short"]);

        // Closed market must preserve ALL orders
        let closed_sel = select_stale_opening_entry_orders(
            &open_orders,
            &snapshot,
            &policy,
            &prefix,
            &HashSet::new(),
            &HashSet::new(),
            None,
            MarketSession::Closed,
            300,
            now,
        );
        assert!(closed_sel.is_empty());

        // AfterHours must NOT cancel GTC orders (only DAY extended-hours orders if allow_extended_hours)
        let ah_sel = select_stale_opening_entry_orders(
            &open_orders,
            &snapshot,
            &policy,
            &prefix,
            &HashSet::new(),
            &HashSet::new(),
            None,
            MarketSession::AfterHours,
            300,
            now,
        );
        let ah_ids: Vec<&str> = ah_sel.iter().map(|(o, _)| o.broker_order_ref.as_str()).collect();
        assert_eq!(ah_ids, vec!["ord-stale-short"]);

        // Long-only account (`allow_short=false`) must NEVER cancel SELL orders even when flat
        policy.allow_short = false;
        let long_only_sel = select_stale_opening_entry_orders(
            &open_orders,
            &snapshot,
            &policy,
            &prefix,
            &HashSet::new(),
            &HashSet::new(),
            None,
            MarketSession::Regular,
            300,
            now,
        );
        let lo_ids: Vec<&str> = long_only_sel.iter().map(|(o, _)| o.broker_order_ref.as_str()).collect();
        assert_eq!(lo_ids, vec!["ord-stale-buy"]);
    }

    #[tokio::test]
    async fn local_only_without_api_key_reads_local_platform_without_pushing_telemetry() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let paths_clone = Arc::clone(&recorded_paths);

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "done")))
                else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                let method = first_line.split_whitespace().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                paths_clone.lock().unwrap().push(format!("{method} {path}"));

                let (status, body) = if path.starts_with("/api/v1/platform/quotes") {
                    (
                        "200 OK",
                        r#"{"quotes":{"SPY":{"symbol":"SPY","price":580.25,"source":"live_snapshot","as_of_utc":"2026-12-08T15:58:00Z"}}}"#,
                    )
                } else if path.starts_with("/api/v1/platform/ground-truth/SPY") {
                    (
                        "200 OK",
                        r#"{"snapshot_id":"snap-spy-local","symbol":"SPY","as_of_utc":"2026-12-08T15:58:00Z","spot_price":580.25,"numeric_ground_truth":{"spot_price":580.25}}"#,
                    )
                } else {
                    ("404 Not Found", r#"{"detail":"not found"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let mut cfg = AgentConfig {
            agent_id: "ag_local_public_test".into(),
            api_base_url: format!("http://{addr}"),
            mcp_base_url: format!("http://{addr}"),
            symbols: vec!["SPY".into()],
            manage_only_configured_symbols: true,
            push_telemetry: true,
            ..Default::default()
        };
        let mut env = BTreeMap::new();
        env.insert("QUANTVIBE_LOCAL_ONLY".to_string(), "1".to_string());
        cfg.apply_env_map(&env).unwrap();

        let client = QuantVibeClient::from_config(&cfg, None)
            .unwrap()
            .with_retry_config(0, 10);
        let broker = crate::broker::paper_sim::PaperSimBroker::new(50_000.0, None).unwrap();
        let adapter = crate::adapters::deterministic::DeterministicAdapter::new();

        let summary = run_once_cycle(
            &cfg,
            &client,
            &broker,
            &adapter,
            CycleOptions {
                dry_run: true,
                no_telemetry: false,
                allow_live: false,
            },
        )
        .await
        .unwrap();
        assert!(!summary.telemetry_pushed);

        drop(server);
        let seen = recorded_paths.lock().unwrap().clone();
        assert!(
            seen.iter().any(|p| p.starts_with("GET /api/v1/platform/quotes")),
            "expected local_only without API key to fetch local platform quotes, got {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|p| p.starts_with("GET /api/v1/platform/ground-truth/SPY")),
            "expected local_only without API key to fetch local ground truth, got {seen:?}"
        );
        assert!(
            !seen.iter().any(|p| p.contains("/telemetry/")),
            "expected zero telemetry writes without API key, got {seen:?}"
        );
    }
}
