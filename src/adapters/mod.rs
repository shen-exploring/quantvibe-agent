pub mod agent_swarm;
pub mod codex;
pub mod deterministic;
pub mod mcp_external;
pub mod openai;

use crate::broker::OpenOrder;
use crate::decimal::FixedDecimal;
use crate::exit_manager::UnprotectedHolding;
use crate::permission::{MarketSession, PermissionFeedback, PermissionPromptSummary};
use crate::risk::{
    AccountSnapshot, AssetType, OrderClass, OrderIntent, OrderSide, OrderType, PositionIntentKind,
    RiskPolicy,
};
use crate::symbols::canonicalize_symbol;
use crate::templates::ParsedTemplate;
use crate::wash_sale::{WashSaleCooldown, WashSalePolicy};
use crate::wire::{
    deserialize_string_lossy, parse_lossy_f64, AutoTradeCapitalDeploymentProto,
    AutoTradeRunAnalysisProto, AutoTradeThinkingStepProto, GroundTruthPackProto,
    HydratedOptionChain,
};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("missing required adapter configuration: {0}")]
    Configuration(String),
    #[error("adapter HTTP error ({status}): {body}")]
    HttpStatus { status: u16, body: String },
    #[error("adapter transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("adapter process error: {0}")]
    Process(String),
    #[error("adapter response parse error: {0}")]
    Parse(String),
    #[error("security policy rejected non-loopback bind address `{0}`")]
    NonLoopbackBind(String),
    #[error("adapter timed out waiting for decision: {0}")]
    Timeout(String),
    #[error("adapter I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Live US market session & overnight-tradability context passed to all decision adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketSessionContext {
    pub session_phase: String,
    pub session: MarketSession,
    pub can_trade_equities: bool,
    pub can_trade_options: bool,
    pub is_extended_hours: bool,
    pub schedule_mode: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overnight_tradable_by_symbol: BTreeMap<String, bool>,
}

impl MarketSessionContext {
    /// Deterministic, concise prompt instructions describing active market session constraints.
    pub fn prompt_guidance(&self, allow_extended_hours: bool) -> String {
        self.prompt_guidance_with_bracket(allow_extended_hours, true)
    }

    /// Deterministic prompt instructions including mandatory broker-native bracket protection rules.
    pub fn prompt_guidance_with_bracket(
        &self,
        allow_extended_hours: bool,
        require_bracket_on_entry: bool,
    ) -> String {
        let mut lines = vec![format!(
            "ACTIVE US MARKET SESSION: phase=`{}` (session={}, schedule_mode=`{}`, can_trade_equities={}, can_trade_options={}, is_extended_hours={}, allow_extended_hours={}, require_bracket_on_entry={}).",
            self.session_phase,
            self.session,
            self.schedule_mode,
            self.can_trade_equities,
            self.can_trade_options,
            self.is_extended_hours,
            allow_extended_hours,
            require_bracket_on_entry,
        )];
        match self.session {
            MarketSession::Regular => {
                if require_bracket_on_entry {
                    lines.push(
                        "- Regular Trading Hours (09:30–16:00 ET): Every OPENING equity/ETF order MUST carry atomic broker-native bracket protection: `order_class: \"bracket\"`, `time_in_force: \"gtc\"`, `extended_hours: false`, whole-share integer `quantity >= 1`, AND both `take_profit_price` & `stop_loss_price` (`stop_loss_price < limit_price < take_profit_price` for BUY; `take_profit_price < limit_price < stop_loss_price` for SELL short; stop distance <= 50%, reward-to-risk >= 0.50). Defined-risk LONG options (when `allow_options=true`) use `order_class: \"simple\"`, `time_in_force: \"day\"`, AND MUST specify `take_profit_price` (target exit limit price > entry `limit_price`, plus optional `stop_loss_price`) in the SAME opening order instruction — once filled, the trade gateway & fill monitor automatically place the resting `SELL_TO_CLOSE` target limit order. You may adjust resting target/stop prices anytime via `order_adjustments`. Strictly risk-reducing CLOSING orders never require a bracket."
                            .to_string(),
                    );
                } else {
                    lines.push(
                        "- Regular Trading Hours (09:30–16:00 ET): Equities/ETFs (and Options if permitted by risk_policy.allow_options) are tradable. ALWAYS specify `take_profit_price` (and `stop_loss_price` for equities) in every opening order so automatic post-fill exit orders arm immediately upon fill; adjust resting exits anytime via `order_adjustments`."
                            .to_string(),
                    );
                }
            }
            MarketSession::PreMarket | MarketSession::AfterHours | MarketSession::Overnight => {
                if allow_extended_hours {
                    if require_bracket_on_entry {
                        lines.push(format!(
                            "- {} Extended-Hours + Mandatory Bracket Policy: NEW OPENING equity/ETF orders are BLOCKED in extended hours (brokers reject atomic native brackets in extended hours) and options are closed. ONLY strictly risk-reducing CLOSING equity/ETF exits are allowed (`order_type: \"LIMIT\"`, `order_class: \"simple\"`, `extended_hours: true`, `time_in_force: \"day\"`, whole-share integer `quantity >= 1`). Otherwise STAND PAT (`orders: []`) until Regular Trading Hours (09:30–16:00 ET).",
                            self.session
                        ));
                    } else {
                        lines.push(format!(
                            "- {} Extended-Hours Rules: EQUITIES/ETFs ONLY (NO OPTIONS — option orders are rejected with OPTIONS_MARKET_CLOSED). Every order MUST use `order_type: \"LIMIT\"`, `extended_hours: true`, `time_in_force: \"day\"`, and whole-share integer `quantity >= 1` (no MARKET or fractional orders).",
                            self.session
                        ));
                    }
                    if self.session == MarketSession::Overnight
                        && !self.overnight_tradable_by_symbol.is_empty()
                    {
                        let eligible: Vec<&str> = self
                            .overnight_tradable_by_symbol
                            .iter()
                            .filter_map(|(sym, &ok)| ok.then_some(sym.as_str()))
                            .collect();
                        let ineligible: Vec<&str> = self
                            .overnight_tradable_by_symbol
                            .iter()
                            .filter_map(|(sym, &ok)| (!ok).then_some(sym.as_str()))
                            .collect();
                        lines.push(format!(
                            "- 23/5 Overnight Tradability: overnight_tradable=true: [{}]; overnight_tradable=false (DO NOT TRADE OVERNIGHT): [{}].",
                            if eligible.is_empty() {
                                "none".to_string()
                            } else {
                                eligible.join(", ")
                            },
                            if ineligible.is_empty() {
                                "none".to_string()
                            } else {
                                ineligible.join(", ")
                            },
                        ));
                    }
                } else {
                    lines.push(format!(
                        "- {} Extended Hours active, but `allow_extended_hours=false` in RiskPolicy: STAND PAT (`orders: []`) until Regular Trading Hours (09:30–16:00 ET).",
                        self.session
                    ));
                }
            }
            MarketSession::MaintenanceBreak => {
                lines.push(
                    "- US 23/5 Daily Clearing & Maintenance Break (20:00–21:00 ET; 17:00–21:00 ET on half-days): All opening equity and option orders are paused. STAND PAT (`orders: []`)."
                        .to_string(),
                );
            }
            MarketSession::Closed => {
                lines.push(
                    "- US Market CLOSED (weekend or NYSE holiday): Opening equity and option orders are blocked. STAND PAT (`orders: []`)."
                        .to_string(),
                );
            }
        }
        lines.join("\n")
    }
}

/// Strictly read-only context passed to decision adapters.
/// Contains ZERO broker credentials or API secrets.
#[derive(Debug, Clone, Serialize)]
pub struct CycleContext {
    pub run_id: String,
    pub agent_id: String,
    pub template: ParsedTemplate,
    pub account: AccountSnapshot,
    pub open_orders: Vec<OpenOrder>,
    pub quotes: BTreeMap<String, Value>,
    pub ground_truth: BTreeMap<String, GroundTruthPackProto>,
    pub desk_cards: BTreeMap<String, Value>,
    pub symbols: Vec<String>,
    pub benchmark_symbol: String,
    pub risk_policy: RiskPolicy,
    /// Live US market session & per-symbol overnight tradability context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market_session: Option<MarketSessionContext>,
    /// Proactive deterministic summary of active Stage B trade permission bounds (`#333`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_summary: Option<PermissionPromptSummary>,
    /// Structured actionable feedback from a prior Stage B rejection/escalation on a bounded
    /// 1-retry adaptation pass (`#333`). Empty on the initial turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission_feedback: Vec<PermissionFeedback>,
    /// Live broker holdings currently lacking an active resting exit order AND a recovered local
    /// target plan (e.g. post-DB-quarantine recovery or external position). Never blindly dumped;
    /// surfaced explicitly so the AI trader decides to attach target/stop or close.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprotected_holdings: Vec<UnprotectedHolding>,
    /// Active IRS 30-day wash-sale cooldown windows reconstructed from broker fills + local loss
    /// ledger. Surfaced to the AI in both `block` and `warn` modes so it respects tax deferral.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wash_sale_cooldowns: Vec<WashSaleCooldown>,
    /// User-managed watchlist symbols assigned to this AI trader via QuantVibe Cloud.
    /// Always analyzed explicitly on top of ranked opportunities from market discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub watched_symbols: Vec<String>,
    /// Compact pre-hydrated liquid `>= 1 DTE` option chains for top candidate underlyings
    /// (up to 4 ATM/near-OTM calls + 4 ATM/near-OTM puts per symbol) when `allow_options=true`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub option_chains: BTreeMap<String, HydratedOptionChain>,
}

/// Deterministic Stage A available buy-funds breakdown surfaced to every LLM adapter so proposals
/// respect the exact binding cap (especially `non_marginable_buying_power` when `allow_margin=false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveBuyFundsSummary {
    pub allow_margin: bool,
    pub binding_cap: String,
    pub cash: FixedDecimal,
    pub buying_power: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_marginable_buying_power: Option<FixedDecimal>,
    pub base_buy_funds: FixedDecimal,
    pub committed_open_buys: FixedDecimal,
    pub effective_available_buy_funds: FixedDecimal,
    pub max_single_position_usd: FixedDecimal,
}

impl CycleContext {
    pub fn spot_prices_map(&self) -> BTreeMap<String, FixedDecimal> {
        let mut spots = BTreeMap::new();
        for (sym, pack) in &self.ground_truth {
            if let Some(px) = pack.spot_fixed() {
                spots.insert(canonicalize_symbol(sym), px);
            }
        }
        for (sym, q) in &self.quotes {
            let key = canonicalize_symbol(sym);
            if spots.contains_key(&key) {
                continue;
            }
            if let Some(px) = extract_quote_price(q) {
                if px.is_positive() {
                    spots.insert(key, px);
                }
            }
        }
        for pos in &self.account.positions {
            let key = canonicalize_symbol(&pos.symbol);
            if !spots.contains_key(&key) && pos.mark_price.is_positive() {
                spots.insert(key, pos.mark_price);
            }
        }
        // Hydrate verified option marks for pre-hydrated >= 1 DTE contracts so Stage A
        // collar and sizing gates have grounded option mark prices when broker option quotes
        // are not separately present.
        for chain in self.option_chains.values() {
            for opt in chain.all_contracts() {
                let occ = canonicalize_symbol(&opt.occ_symbol);
                if !occ.is_empty() && !spots.contains_key(&occ) {
                    if let Ok(px) = FixedDecimal::from_f64_checked(opt.mark) {
                        if px.is_positive() {
                            spots.insert(occ, px);
                        }
                    }
                }
            }
        }
        for pack in self.ground_truth.values() {
            for opt in &pack.hydrated_options {
                let occ = canonicalize_symbol(&opt.occ_symbol);
                if !occ.is_empty() && !spots.contains_key(&occ) {
                    if let Ok(px) = FixedDecimal::from_f64_checked(opt.mark) {
                        if px.is_positive() {
                            spots.insert(occ, px);
                        }
                    }
                }
            }
        }
        spots
    }

    /// Computes the exact Stage A opening buy-funds cap (`risk.rs` P0-4) so adapters can surface
    /// the binding constraint (`non_marginable_buying_power`, `cash`, or `buying_power`) directly
    /// to LLMs before they size new BUY orders.
    pub fn effective_buy_funds_summary(&self) -> EffectiveBuyFundsSummary {
        let cash = self.account.cash;
        let buying_power = self.account.buying_power;
        let nmbp = self.account.non_marginable_buying_power;

        let (base_buy_funds, binding_cap) = if self.risk_policy.allow_margin {
            (
                buying_power.max(FixedDecimal::ZERO),
                "buying_power".to_string(),
            )
        } else {
            let mut funds = cash;
            let mut cap = "cash";
            if buying_power < funds {
                funds = buying_power;
                cap = "buying_power";
            }
            if let Some(nm) = nmbp {
                if nm < funds || (nm == funds && (nm < cash || nm < buying_power)) {
                    funds = nm;
                    cap = "non_marginable_buying_power";
                }
            }
            (funds.max(FixedDecimal::ZERO), cap.to_string())
        };

        let spots = self.spot_prices_map();
        let mut committed_open_buys = FixedDecimal::ZERO;
        for open in &self.open_orders {
            if open.side != OrderSide::Buy {
                continue;
            }
            let open_sym = canonicalize_symbol(&open.symbol);
            let est_notional = open.notional.filter(|n| n.is_positive()).or_else(|| {
                let px = open.limit_price.or_else(|| spots.get(&open_sym).copied())?;
                open.remaining_quantity
                    .checked_mul(px)
                    .and_then(|v| v.checked_mul(open.asset_type.contract_multiplier()))
                    .ok()
            });
            if let Some(n) = est_notional.filter(|n| n.is_positive()) {
                committed_open_buys = committed_open_buys
                    .checked_add(n)
                    .unwrap_or(committed_open_buys);
            }
        }

        let effective_available_buy_funds = base_buy_funds
            .checked_sub(committed_open_buys)
            .unwrap_or(FixedDecimal::ZERO)
            .max(FixedDecimal::ZERO);
        let max_single_position_usd = self
            .account
            .equity_nav
            .checked_mul(self.risk_policy.max_single_position_pct)
            .unwrap_or(FixedDecimal::ZERO)
            .max(FixedDecimal::ZERO);

        EffectiveBuyFundsSummary {
            allow_margin: self.risk_policy.allow_margin,
            binding_cap,
            cash,
            buying_power,
            non_marginable_buying_power: nmbp,
            base_buy_funds,
            committed_open_buys,
            effective_available_buy_funds,
            max_single_position_usd,
        }
    }

    /// Selects the best primary `GroundTruthPack.snapshot_id`: prefers a pack with a
    /// non-empty `snapshot_id` AND verified numeric data (positive `spot_price` or
    /// non-empty `numeric_ground_truth`), falling back to any non-empty `snapshot_id`.
    pub fn primary_ground_truth_snapshot_id(&self) -> String {
        if let Some(pack) = self.ground_truth.values().find(|p| {
            !p.snapshot_id.trim().is_empty()
                && (p.spot_fixed().is_some() || !p.numeric_ground_truth.is_empty())
        }) {
            return pack.snapshot_id.clone();
        }
        self.ground_truth
            .values()
            .find(|p| !p.snapshot_id.trim().is_empty())
            .map(|p| p.snapshot_id.clone())
            .unwrap_or_default()
    }
}

pub fn extract_quote_price(v: &Value) -> Option<FixedDecimal> {
    for key in ["spot_price", "price", "last_price", "last", "close", "mark_price"] {
        if let Some(field) = v.get(key) {
            if let Some(f) = field.as_f64() {
                if let Ok(d) = FixedDecimal::from_f64_checked(f) {
                    if d.is_positive() {
                        return Some(d);
                    }
                }
            } else if let Some(s) = field.as_str() {
                if let Ok(d) = FixedDecimal::from_str_rounded(s) {
                    if d.is_positive() {
                        return Some(d);
                    }
                }
            } else if let Some(obj) = field.as_object() {
                if let (Some(u), Some(n)) = (obj.get("units"), obj.get("nanos")) {
                    if let (Some(units), Some(nanos)) = (u.as_i64(), n.as_i64()) {
                        if let Ok(dv) = crate::decimal::DecimalValue::new(units, nanos as i32) {
                            if let Ok(d) = dv.to_fixed() {
                                if d.is_positive() {
                                    return Some(d);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Structured AI instruction to adjust an existing resting exit order (`order_id = Some(...)`)
/// via `replace_order` OR attach a new resting exit order to an unprotected holding
/// (`order_id = None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAdjustment {
    /// Existing resting broker order ID to modify via `replace_order`.
    /// Omit / `null` when attaching a new resting exit order to an `UNPROTECTED_HOLDING`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_id: Option<String>,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_stop_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_stop_limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_quantity: Option<FixedDecimal>,
    #[serde(default)]
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterDecision {
    pub orders: Vec<OrderIntent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_adjustments: Vec<OrderAdjustment>,
    pub run_analysis: AutoTradeRunAnalysisProto,
    pub cited_metrics: BTreeMap<String, f64>,
    pub ground_truth_snapshot_id: String,
}

/// Concise deterministic prompt section highlighting live holdings without resting exit orders.
pub fn unprotected_holdings_prompt_banner(unprotected: &[UnprotectedHolding]) -> Option<String> {
    if unprotected.is_empty() {
        return None;
    }
    let mut lines = vec![
        "UNPROTECTED_HOLDINGS REQUIRING EXPLICIT AI DECISION (no active resting exit order and no recovered target plan — NEVER ignored; decide for each whether to attach target/stop via `order_adjustments` with `order_id: null`, or close via `orders`):".to_string(),
    ];
    for h in unprotected {
        lines.push(format!(
            "- UNPROTECTED_HOLDING {} ({:?}): qty={} (uncovered={}), avg_cost=${}, mark=${}, unrealized_pnl={} — {}",
            h.symbol,
            h.asset_type,
            h.quantity,
            h.uncovered_quantity,
            h.avg_cost,
            h.mark_price,
            h.unrealized_pnl_pct,
            h.reason
        ));
    }
    Some(lines.join("\n"))
}

/// Concise deterministic prompt section highlighting user-assigned AI trader watchlist symbols
/// that must be analyzed explicitly on top of ranked discovered opportunities.
pub fn watched_symbols_prompt_banner(watched: &[String]) -> Option<String> {
    if watched.is_empty() {
        return None;
    }
    Some(format!(
        "AI_TRADER_WATCHLIST (User-Assigned Tickers — MUST be analyzed explicitly in `reviewed_investments` ON TOP OF the top ranked stocks from market discovery): [{}]. Evaluate each watched symbol with the exact same risk, valuation/momentum, bracket, quote-freshness, and Dexter grounding discipline — never blindly buy; output BUY, WATCH, HOLD, AVOID, or SELL with clear reasoning.",
        watched.join(", ")
    ))
}

/// Concise deterministic prompt section exposing the exact Stage A opening buy-funds limit
/// (`effective_available_buy_funds`) and binding cap breakdown so LLMs never propose BUYs that
/// exceed `non_marginable_buying_power` / settled cash and fail with `INSUFFICIENT_CASH`.
pub fn effective_buy_funds_prompt_banner(summary: &EffectiveBuyFundsSummary) -> String {
    let nmbp_str = summary
        .non_marginable_buying_power
        .map(|v| format!("${v}"))
        .unwrap_or_else(|| "none".to_string());
    format!(
        "STAGE_A_BUY_FUNDS_CAP (HARD DETERMINISTIC EXECUTION LIMIT — EVERY opening BUY order notional AND TOTAL new BUY notional in this cycle MUST be <= ${eff}; same-cycle SELL proceeds CANNOT fund same-cycle BUYs until settled):\n\
         - effective_available_buy_funds: ${eff} (binding_cap=`{cap}`, allow_margin={margin})\n\
         - breakdown: cash=${cash}, buying_power=${bp}, non_marginable_buying_power={nmbp}, committed_open_buys=${committed}, max_single_position_usd=${max_pos}\n\
         - Sizing discipline: NEVER emit a BUY order whose `quantity * limit_price` (or `quantity * limit_price * 100` for OPTION contracts) exceeds ${eff} (nor total BUYs > ${eff}). If high-priced equities exceed ${eff}, either (a) SELL/rotate stalled holdings first to free settled cash, or (b) select lower-ticket liquid equities, ETFs, or defined-risk >= 1 DTE options whose contract cost fits cleanly within ${eff}.",
        eff = summary.effective_available_buy_funds,
        cap = summary.binding_cap,
        margin = summary.allow_margin,
        cash = summary.cash,
        bp = summary.buying_power,
        nmbp = nmbp_str,
        committed = summary.committed_open_buys,
        max_pos = summary.max_single_position_usd,
    )
}

/// Concise deterministic prompt section presenting pre-hydrated liquid `>= 1 DTE` option chains
/// (ATM / near-OTM calls and puts) along with exact OCC contract and Dexter grounding rules.
pub fn hydrated_options_prompt_banner(
    option_chains: &BTreeMap<String, HydratedOptionChain>,
    allow_options: bool,
) -> Option<String> {
    if !allow_options || option_chains.is_empty() {
        return None;
    }
    let mut lines = vec![
        "HYDRATED_OPTION_CHAINS (Pre-hydrated liquid >= 1 DTE ATM/near-OTM contracts — strictly NO 0-DTE, NO naked short options; defined-risk LONG BUY calls/puts ONLY with `asset_type: \"OPTION\"`, `side: \"BUY\"`, `order_class: \"simple\"`, `time_in_force: \"day\"`, exact OCC `symbol` + matching `option_type`/`strike`/`expiration`, whole-contract `quantity >= 1`, AND required `take_profit_price > limit_price`; for Dexter <= 1.0% grounding, cite exact numbers from these contracts in `cited_metrics` as `\"{OCC_SYMBOL}.mark\"`, `\"{OCC_SYMBOL}.strike\"`, `\"{OCC_SYMBOL}.ask\"`, etc.):".to_string(),
    ];
    for (sym, chain) in option_chains {
        if chain.is_empty() {
            continue;
        }
        let src = if chain.pricing_source.is_empty() {
            "chain"
        } else {
            chain.pricing_source.as_str()
        };
        lines.push(format!(
            "- {} (spot=${:.2}, source=`{}`):",
            sym, chain.spot_price, src
        ));
        for opt in chain.all_contracts() {
            let ba = match (opt.bid, opt.ask) {
                (Some(b), Some(a)) => format!("bid=${b:.2}/ask=${a:.2}"),
                (None, Some(a)) => format!("ask=${a:.2}"),
                (Some(b), None) => format!("bid=${b:.2}"),
                (None, None) => "ref".to_string(),
            };
            let delta_s = opt
                .delta
                .map(|d| format!("delta={d:.2}"))
                .unwrap_or_else(|| "delta=n/a".to_string());
            let iv_s = opt
                .iv
                .map(|v| format!("iv={v:.3}"))
                .unwrap_or_else(|| "iv=n/a".to_string());
            let liq_s = match (opt.volume, opt.open_interest) {
                (Some(v), Some(oi)) => format!("vol={v}/oi={oi}"),
                (Some(v), None) => format!("vol={v}"),
                (None, Some(oi)) => format!("oi={oi}"),
                (None, None) => String::new(),
            };
            if liq_s.is_empty() {
                lines.push(format!(
                    "  * {} | {} K={:.2} exp={} ({}d) | mark=${:.2} ({}) | {} | {}",
                    opt.occ_symbol,
                    opt.option_type,
                    opt.strike,
                    opt.expiration,
                    opt.dte,
                    opt.mark,
                    ba,
                    delta_s,
                    iv_s
                ));
            } else {
                lines.push(format!(
                    "  * {} | {} K={:.2} exp={} ({}d) | mark=${:.2} ({}) | {} | {} | {}",
                    opt.occ_symbol,
                    opt.option_type,
                    opt.strike,
                    opt.expiration,
                    opt.dte,
                    opt.mark,
                    ba,
                    delta_s,
                    iv_s,
                    liq_s
                ));
            }
        }
    }
    if lines.len() <= 1 {
        return None;
    }
    Some(lines.join("\n"))
}

/// Concise deterministic prompt section surfacing active IRS 30-day wash-sale cooldown windows
/// in both `block` and `warn` modes so the AI avoids proposing blocked re-entries or weighs tax
/// deferral explicitly.
pub fn wash_sale_cooldown_prompt_banner(
    policy: WashSalePolicy,
    cooldowns: &[WashSaleCooldown],
) -> Option<String> {
    if policy == WashSalePolicy::Off || cooldowns.is_empty() {
        return None;
    }
    let header = match policy {
        WashSalePolicy::Block => {
            "WASH_SALE_COOLDOWN (IRS 30-Day Policy = BLOCK — opening BUY / BUY_TO_OPEN orders on listed symbols and underlying equity/CALL equivalents are HARD-BLOCKED until safe_reentry_date; DO NOT waste order slots proposing them; closing risk-reducing SELL exits remain ALWAYS allowed):"
        }
        WashSalePolicy::Warn => {
            "WASH_SALE_COOLDOWN (IRS 30-Day Policy = WARN — buying any listed symbol or underlying equity/CALL equivalent before safe_reentry_date triggers an IRS wash-sale loss deferral; weigh tax cost explicitly before re-entering; closing SELL exits are unaffected):"
        }
        WashSalePolicy::Off => return None,
    };
    let mut lines = vec![header.to_string()];
    for c in cooldowns {
        lines.push(format!(
            "- WASH_SALE_COOLDOWN {} (underlying={}): last_loss_date={}, safe_reentry_date={}, realized_loss=${}",
            c.symbol,
            c.underlying,
            c.loss_date_et,
            c.safe_reentry_date,
            c.realized_loss,
        ));
    }
    Some(lines.join("\n"))
}

#[async_trait]
pub trait DecisionAdapter: Send + Sync {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError>;
    fn name(&self) -> &'static str;
}

/// Shared strict JSON output contract appended to LLM and Codex prompts.
/// Explicitly specifies array-of-objects schemas for `orders`, `reviewed_investments`,
/// `key_metrics`, and `thinking_process` matching `AutoTradeRunAnalysisProto`.
pub fn decision_output_contract_prompt(decision_mode: &str) -> String {
    format!(
        "OUTPUT CONTRACT (STRICT JSON ONLY):\n\
         Return a single valid JSON object (no surrounding prose) matching this exact schema:\n\
         ```json\n\
         {{\n\
           \"orders\": [\n\
             {{\n\
               \"symbol\": \"NVDA\",\n\
               \"asset_type\": \"EQUITY\",\n\
               \"side\": \"BUY\",\n\
               \"order_type\": \"LIMIT\",\n\
               \"order_class\": \"bracket\",\n\
               \"quantity\": 4,\n\
               \"limit_price\": 125.0,\n\
               \"stop_price\": null,\n\
               \"take_profit_price\": 150.0,\n\
               \"stop_loss_price\": 112.0,\n\
               \"stop_loss_limit_price\": null,\n\
               \"option_type\": null,\n\
               \"strike\": null,\n\
               \"expiration\": null,\n\
               \"extended_hours\": false,\n\
               \"time_in_force\": \"gtc\",\n\
               \"rationale\": \"Grounded value allocation with broker-native GTC bracket protection.\"\n\
             }}\n\
           ],\n\
           \"order_adjustments\": [\n\
             {{\n\
               \"order_id\": \"<existing_resting_exit_order_id_or_null_to_attach_exit_to_unprotected_holding>\",\n\
               \"symbol\": \"NVDA\",\n\
               \"new_limit_price\": 155.0,\n\
               \"new_stop_price\": null,\n\
               \"new_stop_limit_price\": null,\n\
               \"new_quantity\": null,\n\
               \"rationale\": \"Raise resting take-profit target after breakout momentum confirmed.\"\n\
             }}\n\
           ],\n\
           \"run_analysis\": {{\n\
             \"schema_version\": 1,\n\
             \"run_id\": \"<from input run_id>\",\n\
             \"portfolio_id\": \"<from input agent_id>\",\n\
             \"decision_mode\": \"{decision_mode}\",\n\
             \"capital_deployment\": {{\n\
               \"equity_nav\": 100000.0,\n\
               \"cash_available\": 100000.0,\n\
               \"invested_pct\": 0.0,\n\
               \"cash_pct\": 100.0,\n\
               \"posture\": \"deploying_now\",\n\
               \"rationale\": \"Explicit justification for deployment vs cash.\"\n\
             }},\n\
             \"reviewed_investments\": [\n\
               {{\n\
                 \"symbol\": \"NVDA\",\n\
                 \"asset_type\": \"equity\",\n\
                 \"instrument_label\": \"NVDA\",\n\
                 \"option_type\": \"\",\n\
                 \"strike\": null,\n\
                 \"expiration\": \"\",\n\
                 \"outcome\": \"ORDER_PROPOSED\",\n\
                 \"review_source\": \"watchlist\",\n\
                 \"why_picked_to_review\": \"Candidate from configured symbol universe\",\n\
                 \"verdict\": \"BUY\",\n\
                 \"sentiment\": \"bullish\",\n\
                 \"conviction\": 80,\n\
                 \"spot_price\": 125.0,\n\
                 \"target_price\": 160.0,\n\
                 \"stop_price\": 112.0,\n\
                 \"opinion_summary\": \"Concise thesis summary.\",\n\
                 \"bull_case\": \"Key upside drivers.\",\n\
                 \"bear_case\": \"Key downside risks.\",\n\
                 \"decision_reason\": \"Explicit rationale for acting, holding, or passing.\",\n\
                 \"key_metrics\": [\n\
                   {{ \"label\": \"spot_price\", \"value\": \"125.00\" }}\n\
                 ]\n\
               }}\n\
             ],\n\
             \"thinking_process\": [\n\
               {{\n\
                 \"step\": 1,\n\
                 \"phase\": \"market_regime\",\n\
                 \"title\": \"Assess market regime and portfolio posture\",\n\
                 \"reasoning\": \"Step-by-step quantitative reasoning grounded in GroundTruthPack.\",\n\
                 \"conclusion\": \"Concise step takeaway.\"\n\
               }}\n\
             ],\n\
             \"generated_at_utc\": \"2026-01-01T15:00:00Z\"\n\
           }},\n\
           \"cited_metrics\": {{\n\
             \"spot_price\": 125.0\n\
           }},\n\
           \"ground_truth_snapshot_id\": \"<snapshot_id from ground_truth>\"\n\
         }}\n\
         ```\n\
         Field rules:\n\
         - `orders`: JSON array of LIMIT or STOP_LIMIT order objects (or `[]` to stand pat). \
           `asset_type`: `EQUITY|ETF|OPTION`; `side`: `BUY|SELL`; `order_type`: `LIMIT|STOP_LIMIT`; \
           `quantity` and `limit_price` are positive numbers. When `risk_policy.require_bracket_on_entry=true` \
           (default), EVERY opening equity/ETF order MUST set `order_class: \"bracket\"`, `time_in_force: \"gtc\"`, \
           `extended_hours: false`, whole-share integer `quantity >= 1`, AND valid tick-aligned `take_profit_price` \
           and `stop_loss_price` (`stop_loss_price < limit_price < take_profit_price` for BUY; \
           `take_profit_price < limit_price < stop_loss_price` for SELL short; stop distance <= 50%, R:R >= 0.50) \
           so positions self-exit on the broker even if this agent disconnects. Defined-risk LONG options use \
           `order_class: \"simple\"`, `time_in_force: \"day\"`, AND MUST include `take_profit_price` (your target \
           exit limit price > entry `limit_price`, plus optional `stop_loss_price`) in the SAME opening order \
           instruction so the trade gateway & fill monitor automatically place the resting `SELL_TO_CLOSE` target \
           limit the instant the entry fills (short options blocked). On non-bracket brokers, also include \
           `take_profit_price` (and `stop_loss_price`) on opening `simple` equity orders so post-fill exits arm \
           automatically. Strictly risk-reducing closing orders (`SELL` closing long / `BUY` covering short) do NOT \
           require a bracket. During `pre_market`, `after_hours`, or `overnight` sessions (when \
           `allow_extended_hours=true`), emit ONLY whole-share equity/ETF `LIMIT` orders with `extended_hours: true` \
           and `time_in_force: \"day\"` (closing exits only when `require_bracket_on_entry=true`; only \
           `overnight_tradable: true` symbols during `overnight`); stand pat (`[]`) during `maintenance_break` or \
           `closed`. Note `open_orders` in the input lists ALL resting broker orders (including resting exit/bracket \
           legs); avoid re-emitting identical resting orders.\n\
         - `order_adjustments`: Optional JSON array (use `[]` if no adjustments needed) to modify resting exit \
           target/stop orders in-place (`order_id` from `open_orders`, plus `new_limit_price` / `new_stop_price` / \
           `new_stop_limit_price` / `new_quantity`) OR to attach a resting exit order to any holding listed in \
           `unprotected_holdings` (`order_id: null`, specifying `symbol`, `new_limit_price` as take-profit target \
           and/or `new_stop_price` as stop-loss).\n\
         - `run_analysis.reviewed_investments`: MUST be a JSON array of objects (never strings); \
           each `key_metrics` MUST be a JSON array of `{{\"label\": \"...\", \"value\": \"...\"}}` objects, \
           and `conviction` must be an integer `0..100`.\n\
         - `run_analysis.thinking_process`: MUST be a JSON array of step objects \
           `{{\"step\": 1, \"phase\": \"...\", \"title\": \"...\", \"reasoning\": \"...\", \"conclusion\": \"...\"}}` \
           (NEVER a prose string).\n\
         - `cited_metrics`: JSON object containing ONLY numeric market metrics from the fetched \
           `ground_truth` GroundTruthPacks and pre-hydrated `option_chains` (format `\"{{SYMBOL}}.{{metric}}\"`, \
           e.g. `\"NVDA.spot_price\"`, `\"NVDA.roic_5y_median\"`, or for hydrated options \
           `\"NVDA260619C00150000.mark\"`, `\"NVDA260619C00150000.strike\"`, `\"NVDA260619C00150000.ask\"`, \
           within <= 1.0% of `ground_truth`/`option_chains`). NEVER include portfolio accounting \
           fields such as `account.*` (e.g. `account.cash`, `account.equity_nav`) or `*.average_cost`.\n\
         - `ground_truth_snapshot_id`: string `snapshot_id` from `ground_truth`.\n\
         - NEVER emit secrets, credentials, emails, or internal IPs."
    )
}

// --- Shared Resilient JSON Decision Parser for LLM / CLI / External Adapters ---

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NumberOrString {
    Num(f64),
    Str(String),
}

impl NumberOrString {
    fn clean_numeric_str(raw: &str) -> String {
        raw.trim()
            .strip_prefix('$')
            .unwrap_or(raw.trim())
            .trim()
            .replace(',', "")
    }

    fn to_fixed(&self) -> Result<FixedDecimal, AdapterError> {
        match self {
            Self::Num(f) => FixedDecimal::from_f64_checked(*f)
                .map_err(|e| AdapterError::Parse(format!("invalid numeric value {f}: {e}"))),
            Self::Str(s) => {
                let cleaned = Self::clean_numeric_str(s);
                FixedDecimal::from_str_rounded(&cleaned)
                    .map_err(|e| AdapterError::Parse(format!("invalid decimal string `{s}`: {e}")))
            }
        }
    }
}

fn deserialize_opt_string_lossy<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(_) => None,
    })
}

fn deserialize_opt_number_or_string<'de, D>(
    deserializer: D,
) -> Result<Option<NumberOrString>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let f = n
                .as_f64()
                .ok_or_else(|| serde::de::Error::custom("non-f64 JSON number"))?;
            Ok(Some(NumberOrString::Num(f)))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "null" | "none" | "n/a" | "na" | "-"
                )
            {
                Ok(None)
            } else {
                Ok(Some(NumberOrString::Str(trimmed.to_string())))
            }
        }
        other => Err(serde::de::Error::custom(format!(
            "expected number, numeric string, or null, got {other}"
        ))),
    }
}

fn deserialize_orders_lossy<'de, D>(deserializer: D) -> Result<Vec<RawOrderIntent>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(_) => serde_json::from_value(val).map_err(serde::de::Error::custom),
        Value::Object(_) => serde_json::from_value::<RawOrderIntent>(val)
            .map(|o| vec![o])
            .map_err(serde::de::Error::custom),
        other => Err(serde::de::Error::custom(format!(
            "expected orders array or null, got {other}"
        ))),
    }
}

fn deserialize_run_analysis_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<AutoTradeRunAnalysisProto>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::Object(_) => serde_json::from_value(val)
            .map(Some)
            .map_err(serde::de::Error::custom),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(AutoTradeRunAnalysisProto {
                    thinking_process: vec![AutoTradeThinkingStepProto {
                        step: 1,
                        phase: "analysis".to_string(),
                        title: "LLM Reasoning".to_string(),
                        reasoning: trimmed.to_string(),
                        conclusion: String::new(),
                    }],
                    ..Default::default()
                }))
            }
        }
        _ => Ok(None),
    }
}

fn extract_metric_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().or(Some(f64::NAN)),
        Value::String(s) => {
            let trimmed = s.trim();
            // P0-6: Preserve explicit NaN / Inf strings as non-finite floats so Dexter rejects them
            // fail-closed instead of silently dropping them!
            match trimmed.to_ascii_lowercase().as_str() {
                "nan" | "+nan" | "-nan" => return Some(f64::NAN),
                "inf" | "+inf" | "infinity" | "+infinity" => return Some(f64::INFINITY),
                "-inf" | "-infinity" => return Some(f64::NEG_INFINITY),
                _ => {}
            }
            parse_lossy_f64(trimmed)
        }
        _ => None,
    }
}

fn deserialize_cited_metrics_lossy<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(f) = extract_metric_f64(&v) {
                    out.insert(k, f);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Value::Object(map) = item {
                    let key = map
                        .get("label")
                        .or_else(|| map.get("name"))
                        .or_else(|| map.get("metric"))
                        .or_else(|| map.get("key"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let (Some(k), Some(v)) = (key, map.get("value")) {
                        if let Some(f) = extract_metric_f64(v) {
                            out.insert(k.to_string(), f);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

fn deserialize_opt_leg_price<'de, D>(deserializer: D) -> Result<Option<NumberOrString>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let extract_scalar = |v: Value| -> Result<Option<NumberOrString>, D::Error> {
        match v {
            Value::Null => Ok(None),
            Value::Number(n) => {
                let f = n
                    .as_f64()
                    .ok_or_else(|| serde::de::Error::custom("non-f64 JSON number"))?;
                Ok(Some(NumberOrString::Num(f)))
            }
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || matches!(
                        trimmed.to_ascii_lowercase().as_str(),
                        "null" | "none" | "n/a" | "na" | "-"
                    )
                {
                    Ok(None)
                } else {
                    Ok(Some(NumberOrString::Str(trimmed.to_string())))
                }
            }
            other => Err(serde::de::Error::custom(format!(
                "expected number, numeric string, or null, got {other}"
            ))),
        }
    };
    match val {
        Value::Object(mut map) => {
            if let Some(v) = map
                .remove("limit_price")
                .or_else(|| map.remove("stop_price"))
                .or_else(|| map.remove("price"))
            {
                extract_scalar(v)
            } else {
                Ok(None)
            }
        }
        other => extract_scalar(other),
    }
}

#[derive(Debug, Deserialize)]
struct RawOrderIntent {
    #[allow(dead_code)]
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    client_order_id: Option<String>,
    #[serde(deserialize_with = "deserialize_string_lossy")]
    symbol: String,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    asset_type: Option<String>,
    #[serde(deserialize_with = "deserialize_string_lossy")]
    side: String,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    order_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    order_class: Option<String>,
    #[serde(alias = "qty", alias = "shares")]
    quantity: NumberOrString,
    #[serde(default, deserialize_with = "deserialize_opt_number_or_string")]
    limit_price: Option<NumberOrString>,
    #[serde(default, deserialize_with = "deserialize_opt_number_or_string")]
    stop_price: Option<NumberOrString>,
    #[serde(
        default,
        alias = "take_profit",
        deserialize_with = "deserialize_opt_leg_price"
    )]
    take_profit_price: Option<NumberOrString>,
    #[serde(
        default,
        alias = "stop_loss",
        deserialize_with = "deserialize_opt_leg_price"
    )]
    stop_loss_price: Option<NumberOrString>,
    #[serde(default, deserialize_with = "deserialize_opt_number_or_string")]
    stop_loss_limit_price: Option<NumberOrString>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    option_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_number_or_string")]
    strike: Option<NumberOrString>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    expiration: Option<String>,
    #[serde(default)]
    extended_hours: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    time_in_force: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    rationale: Option<String>,
}

fn deserialize_order_adjustments_lossy<'de, D>(
    deserializer: D,
) -> Result<Vec<RawOrderAdjustment>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(_) => serde_json::from_value(val).map_err(serde::de::Error::custom),
        Value::Object(_) => serde_json::from_value::<RawOrderAdjustment>(val)
            .map(|o| vec![o])
            .map_err(serde::de::Error::custom),
        other => Err(serde::de::Error::custom(format!(
            "expected order_adjustments array or null, got {other}"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct RawOrderAdjustment {
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    order_id: Option<String>,
    #[serde(deserialize_with = "deserialize_string_lossy")]
    symbol: String,
    #[serde(
        default,
        alias = "limit_price",
        alias = "take_profit_price",
        deserialize_with = "deserialize_opt_number_or_string"
    )]
    new_limit_price: Option<NumberOrString>,
    #[serde(
        default,
        alias = "stop_price",
        alias = "stop_loss_price",
        deserialize_with = "deserialize_opt_number_or_string"
    )]
    new_stop_price: Option<NumberOrString>,
    #[serde(
        default,
        alias = "stop_limit_price",
        alias = "stop_loss_limit_price",
        deserialize_with = "deserialize_opt_number_or_string"
    )]
    new_stop_limit_price: Option<NumberOrString>,
    #[serde(
        default,
        alias = "quantity",
        alias = "qty",
        deserialize_with = "deserialize_opt_number_or_string"
    )]
    new_quantity: Option<NumberOrString>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    rationale: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawAdapterDecision {
    #[serde(default, deserialize_with = "deserialize_orders_lossy")]
    orders: Vec<RawOrderIntent>,
    #[serde(default, deserialize_with = "deserialize_order_adjustments_lossy")]
    order_adjustments: Vec<RawOrderAdjustment>,
    #[serde(default, deserialize_with = "deserialize_run_analysis_lossy")]
    run_analysis: Option<AutoTradeRunAnalysisProto>,
    #[serde(default, deserialize_with = "deserialize_cited_metrics_lossy")]
    cited_metrics: BTreeMap<String, f64>,
    #[serde(default, deserialize_with = "deserialize_opt_string_lossy")]
    ground_truth_snapshot_id: Option<String>,
}

/// Strips optional Markdown code fences and parses a structured JSON decision from an
/// LLM, Codex CLI, or external MCP agent into a validated `AdapterDecision`.
pub fn parse_adapter_decision_json(
    raw: &str,
    ctx: &CycleContext,
    default_mode: &str,
) -> Result<AdapterDecision, AdapterError> {
    let extracted = extract_json_object(raw).ok_or_else(|| {
        AdapterError::Parse("no JSON object found in adapter response".to_string())
    })?;
    let parsed: RawAdapterDecision = serde_json::from_str(extracted)
        .map_err(|e| AdapterError::Parse(format!("invalid decision JSON: {e}")))?;

    let mut orders = Vec::with_capacity(parsed.orders.len());
    for raw_order in parsed.orders {
        let asset_type = match raw_order
            .asset_type
            .as_deref()
            .unwrap_or("EQUITY")
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "EQUITY" | "STOCK" | "STOCKS" | "US_EQUITY" => AssetType::Equity,
            "ETF" => AssetType::Etf,
            "OPTION" | "OPTIONS" => AssetType::Option,
            other => {
                return Err(AdapterError::Parse(format!(
                    "unsupported asset_type `{other}`"
                )))
            }
        };

        let (side, position_intent) = match raw_order.side.trim().to_ascii_uppercase().as_str() {
            "BUY" => (OrderSide::Buy, None),
            "BUY_TO_OPEN" => (OrderSide::Buy, Some(PositionIntentKind::BuyToOpen)),
            "BUY_TO_CLOSE" | "BUY_TO_COVER" => {
                (OrderSide::Buy, Some(PositionIntentKind::BuyToClose))
            }
            "SELL" => (OrderSide::Sell, None),
            "SELL_TO_OPEN" | "SELL_SHORT" => {
                (OrderSide::Sell, Some(PositionIntentKind::SellToOpen))
            }
            "SELL_TO_CLOSE" => (OrderSide::Sell, Some(PositionIntentKind::SellToClose)),
            other => return Err(AdapterError::Parse(format!("unsupported side `{other}`"))),
        };

        let order_type = match raw_order
            .order_type
            .as_deref()
            .unwrap_or("LIMIT")
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "LIMIT" => OrderType::Limit,
            "STOP_LIMIT" | "STOP-LIMIT" | "STOP LIMIT" | "STOPLIMIT" => OrderType::StopLimit,
            "MARKET" => OrderType::Market,
            "STOP" | "STOP_MARKET" => OrderType::Stop,
            other => {
                return Err(AdapterError::Parse(format!(
                    "unsupported order_type `{other}`"
                )))
            }
        };

        let quantity = raw_order.quantity.to_fixed()?;
        let limit_price = match raw_order.limit_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let stop_price = match raw_order.stop_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let strike = match raw_order.strike {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let take_profit_price = match raw_order.take_profit_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let stop_loss_price = match raw_order.stop_loss_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let stop_loss_limit_price = match raw_order.stop_loss_limit_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let explicit_order_class = match raw_order.order_class.as_deref() {
            Some(raw_cls) => Some(OrderClass::parse(raw_cls).ok_or_else(|| {
                AdapterError::Parse(format!("unsupported order_class `{raw_cls}`"))
            })?),
            None => None,
        };
        let order_class = match explicit_order_class {
            Some(cls) => Some(cls),
            None if asset_type != AssetType::Option
                && take_profit_price.is_some()
                && stop_loss_price.is_some() =>
            {
                Some(OrderClass::Bracket)
            }
            None => None,
        };
        let time_in_force = match raw_order.time_in_force {
            Some(t) => Some(t),
            None if order_class == Some(OrderClass::Bracket) => Some("gtc".to_string()),
            None => None,
        };

        orders.push(OrderIntent {
            // P0-1: ALWAYS ignore any LLM-supplied `client_order_id`; the runtime stamps a
            // deterministic agent-scoped `qv-{sha256(agent_id)[..8]}-{det_hash20}` ID.
            client_order_id: String::new(),
            symbol: canonicalize_symbol(&raw_order.symbol),
            asset_type,
            side,
            order_type,
            quantity,
            limit_price,
            stop_price,
            option_type: raw_order.option_type.map(|s| s.trim().to_uppercase()),
            strike,
            expiration: raw_order.expiration,
            position_intent,
            extended_hours: raw_order.extended_hours.unwrap_or(false),
            time_in_force,
            order_class,
            take_profit_price,
            stop_loss_price,
            stop_loss_limit_price,
            rationale: raw_order.rationale.unwrap_or_default(),
        });
    }

    let mut run_analysis = parsed.run_analysis.unwrap_or_default();
    if run_analysis.schema_version <= 0 {
        run_analysis.schema_version = 1;
    }
    if run_analysis.run_id.is_empty() {
        run_analysis.run_id = ctx.run_id.clone();
    }
    if run_analysis.portfolio_id.is_empty() {
        run_analysis.portfolio_id = ctx.agent_id.clone();
    }
    if run_analysis.decision_mode.is_empty() {
        run_analysis.decision_mode = default_mode.to_string();
    }
    if run_analysis.generated_at_utc.is_empty() {
        run_analysis.generated_at_utc = Utc::now().to_rfc3339();
    }
    if ctx.account.equity_nav.is_positive() {
        let fallback = build_capital_deployment(&ctx.account, &orders);
        match run_analysis.capital_deployment.as_mut() {
            None => {
                run_analysis.capital_deployment = Some(fallback);
            }
            Some(cd) if cd.equity_nav == 0.0 => {
                cd.equity_nav = fallback.equity_nav;
                cd.cash_available = fallback.cash_available;
                cd.invested_pct = fallback.invested_pct;
                cd.cash_pct = fallback.cash_pct;
                if cd.posture.trim().is_empty() {
                    cd.posture = fallback.posture;
                }
                if cd.rationale.trim().is_empty() {
                    cd.rationale = fallback.rationale;
                }
            }
            // Reconcile short-position accounts where LLM copied raw cash > equity as 100% cash / 0% invested.
            Some(cd) if cd.invested_pct <= 0.0 && fallback.invested_pct > 0.0 => {
                cd.invested_pct = fallback.invested_pct;
                cd.cash_pct = fallback.cash_pct;
            }
            Some(_) => {}
        }
    }

    let mut order_adjustments = Vec::with_capacity(parsed.order_adjustments.len());
    for raw_adj in parsed.order_adjustments {
        let sym = canonicalize_symbol(&raw_adj.symbol);
        if sym.is_empty() {
            continue;
        }
        let new_limit_price = match raw_adj.new_limit_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let new_stop_price = match raw_adj.new_stop_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let new_stop_limit_price = match raw_adj.new_stop_limit_price {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        let new_quantity = match raw_adj.new_quantity {
            Some(v) => Some(v.to_fixed()?),
            None => None,
        };
        if new_limit_price.is_none()
            && new_stop_price.is_none()
            && new_stop_limit_price.is_none()
            && new_quantity.is_none()
        {
            continue;
        }
        order_adjustments.push(OrderAdjustment {
            order_id: raw_adj.order_id.filter(|s| !s.trim().is_empty()),
            symbol: sym,
            new_limit_price,
            new_stop_price,
            new_stop_limit_price,
            new_quantity,
            rationale: raw_adj.rationale.unwrap_or_default(),
        });
    }

    let snapshot_id = parsed
        .ground_truth_snapshot_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| ctx.primary_ground_truth_snapshot_id());

    Ok(AdapterDecision {
        orders,
        order_adjustments,
        run_analysis,
        cited_metrics: parsed.cited_metrics,
        ground_truth_snapshot_id: snapshot_id,
    })
}

pub fn build_capital_deployment(
    account: &AccountSnapshot,
    orders: &[OrderIntent],
) -> AutoTradeCapitalDeploymentProto {
    let equity = account.equity_nav.to_f64();
    let cash = account.cash.to_f64();

    // Compute gross invested exposure accurately from actual position market values
    // (critical for short positions where short-sale proceeds push `cash > equity_nav`,
    // which previously misreported `cash_pct: 100.0, invested_pct: 0.0`!).
    let gross_invested_usd: f64 = account
        .positions
        .iter()
        .map(|p| {
            let mv = p.market_value.to_f64().abs();
            if mv > 0.0 {
                mv
            } else {
                p.quantity.to_f64().abs()
                    * p.mark_price.to_f64().abs()
                    * p.asset_type.contract_multiplier().to_f64()
            }
        })
        .sum();

    let (invested_pct, cash_pct) = if equity > 0.0 {
        if !account.positions.is_empty() {
            let inv = ((gross_invested_usd / equity) * 100.0).max(0.0);
            let unencumbered_cash_pct = (100.0 - inv).clamp(0.0, 100.0);
            (inv, unencumbered_cash_pct)
        } else {
            let c_pct = ((cash / equity) * 100.0).clamp(0.0, 100.0);
            ((100.0 - c_pct).clamp(0.0, 100.0), c_pct)
        }
    } else {
        (0.0, 100.0)
    };

    let posture = if orders.is_empty() {
        "STAND_PAT".to_string()
    } else if orders.iter().any(|o| o.side == OrderSide::Buy) {
        "DEPLOYING".to_string()
    } else {
        "REBALANCING".to_string()
    };
    let rationale = if orders.is_empty() {
        "Standing pat: existing portfolio posture and risk budgets are optimal.".to_string()
    } else {
        format!(
            "Proposed {} limit order(s) aligned with template policy and fixed-point risk caps.",
            orders.len()
        )
    };
    AutoTradeCapitalDeploymentProto {
        equity_nav: equity,
        cash_available: cash,
        invested_pct,
        cash_pct,
        posture,
        rationale,
    }
}

fn strip_nested_card_bloat(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "card_blob" | "evidence_coverage" | "checklist" | "research_refs"
                ) {
                    continue;
                }
                if !v.is_null() {
                    out.insert(k.clone(), strip_nested_card_bloat(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_nested_card_bloat).collect()),
        other => other.clone(),
    }
}

/// Compacts raw desk cards for inline LLM prompts by dropping duplicate/verbose audit blobs
/// (`card_blob`, `evidence_coverage`, `checklist`, `research_refs`, etc.) while keeping all
/// high-signal verdict, price, valuation, quality, regime, governor, position plan, and top
/// why/risks/signals entries.
pub(crate) fn compact_desk_cards_for_prompt(
    cards: &BTreeMap<String, Value>,
) -> BTreeMap<String, Value> {
    const KEEP_KEYS: &[&str] = &[
        "symbol",
        "company_name",
        "sector",
        "kind",
        "horizon",
        "as_of_utc",
        "verdict",
        "verdict_label",
        "action",
        "model",
        "headline",
        "rationale",
        "codes",
        "vetoes",
        "price",
        "valuation",
        "quality",
        "regime",
        "governor",
        "position_plan",
        "discovery_rank_bucket",
        "discovery_quick_summary",
    ];
    const CAPPED_ARRAYS: &[(&str, usize)] = &[("why", 4), ("risks", 3), ("signals", 5)];

    let mut compacted = BTreeMap::new();
    for (sym, val) in cards {
        let Some(obj) = val.as_object() else {
            compacted.insert(sym.clone(), val.clone());
            continue;
        };
        let mut out = serde_json::Map::new();
        for &key in KEEP_KEYS {
            if let Some(v) = obj.get(key) {
                if !v.is_null() {
                    out.insert(key.to_string(), strip_nested_card_bloat(v));
                }
            }
        }
        for &(key, cap) in CAPPED_ARRAYS {
            if let Some(v) = obj.get(key) {
                if let Some(arr) = v.as_array() {
                    if !arr.is_empty() {
                        let sliced: Vec<Value> = arr
                            .iter()
                            .take(cap)
                            .map(strip_nested_card_bloat)
                            .collect();
                        out.insert(key.to_string(), Value::Array(sliced));
                    }
                } else if !v.is_null() {
                    out.insert(key.to_string(), strip_nested_card_bloat(v));
                }
            }
        }
        compacted.insert(sym.clone(), Value::Object(out));
    }
    compacted
}

fn extract_json_object(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && serde_json::from_str::<Value>(trimmed)
            .ok()
            .is_some_and(|v| v.is_object())
    {
        return Some(trimmed);
    }

    // 1. Prefer valid JSON objects inside Markdown ```json ... ``` or ``` ... ``` fences
    // P2-4: Require `"orders"` key on fenced blocks so trailing prose example blocks never shadow the real decision!
    let mut best_fenced_with_orders: Option<&str> = None;
    let mut best_fenced_any: Option<&str> = None;
    let mut cursor = trimmed;
    while let Some(fence_start) = cursor.find("```") {
        let after_fence = &cursor[fence_start + 3..];
        let body_start = after_fence.find('\n').map_or(0, |i| i + 1);
        let body = &after_fence[body_start..];
        let Some(fence_end) = body.find("```") else {
            break;
        };
        let inner = body[..fence_end].trim();
        if inner.starts_with('{') && inner.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<Value>(inner) {
                if val.is_object() {
                    if val.get("orders").is_some() {
                        best_fenced_with_orders = Some(inner);
                    } else if best_fenced_any.is_none()
                        && (val.get("run_analysis").is_some() || val.get("cited_metrics").is_some())
                    {
                        best_fenced_any = Some(inner);
                    }
                }
            }
        }
        cursor = &body[fence_end + 3..];
    }
    if let Some(found) = best_fenced_with_orders.or(best_fenced_any) {
        return Some(found);
    }

    // 2. Scan balanced `{ ... }` candidates respecting JSON string literals & escapes
    let bytes = trimmed.as_bytes();
    let mut candidates: Vec<(&str, Value)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(end) = find_balanced_brace_end(trimmed, i) {
                let slice = &trimmed[i..=end];
                if let Ok(val) = serde_json::from_str::<Value>(slice) {
                    if val.is_object() {
                        candidates.push((slice, val));
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // Prefer the last valid JSON object containing expected decision keys
    if let Some((slice, _)) = candidates.iter().rev().find(|(_, v)| {
        v.get("orders").is_some()
            || v.get("run_analysis").is_some()
            || v.get("cited_metrics").is_some()
    }) {
        return Some(*slice);
    }
    candidates.last().map(|(slice, _)| *slice)
}

fn find_balanced_brace_end(s: &str, start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, ch) in s[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(start + offset);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::codex::build_codex_prompt;
    use crate::adapters::openai::build_openai_system_prompt;
    use crate::decimal::DecimalValue;
    use crate::risk::{AccountSnapshot, RiskPolicy};
    use crate::templates::get_bundled_template;

    fn sample_cycle_ctx() -> CycleContext {
        let template = get_bundled_template("system-value-core").unwrap();
        let risk_policy =
            RiskPolicy::from_template_and_overrides(&template.risk_profile, &Default::default())
                .unwrap();

        let mut gt_metrics = BTreeMap::new();
        gt_metrics.insert("roic_5y_median".to_string(), 28.4);
        gt_metrics.insert("margin_of_safety_pct".to_string(), 26.0);

        let mut ground_truth = BTreeMap::new();
        ground_truth.insert(
            "AAPL".to_string(),
            GroundTruthPackProto {
                snapshot_id: "gt-aapl-001".to_string(),
                symbol: "AAPL".to_string(),
                as_of_utc: "2026-01-01T15:00:00Z".to_string(),
                snapshot_sha256: "abc123".to_string(),
                spot_price: Some(DecimalValue::from_str_exact("195.50").unwrap()),
                numeric_ground_truth: gt_metrics,
                decision_card_json: String::new(),
                expires_at_utc: "2026-01-01T16:00:00Z".to_string(),
                hydrated_options: Vec::new(),
            },
        );

        CycleContext {
            run_id: "run-llm-test-1".to_string(),
            agent_id: "ag_value-core".to_string(),
            template,
            account: AccountSnapshot {
                as_of_utc: "2026-01-01T15:00:00Z".to_string(),
                equity_nav: FixedDecimal::from_str_exact("100000").unwrap(),
                cash: FixedDecimal::from_str_exact("100000").unwrap(),
                buying_power: FixedDecimal::from_str_exact("100000").unwrap(),
                last_equity: FixedDecimal::from_str_exact("100000").unwrap(),
                ..Default::default()
            },
            open_orders: Vec::new(),
            quotes: BTreeMap::new(),
            ground_truth,
            desk_cards: BTreeMap::new(),
            symbols: vec!["AAPL".to_string()],
            benchmark_symbol: "SPY".to_string(),
            risk_policy,
            market_session: None,
            permission_summary: None,
            permission_feedback: Vec::new(),
            unprotected_holdings: Vec::new(),
            wash_sale_cooldowns: Vec::new(),
            watched_symbols: Vec::new(),
            option_chains: BTreeMap::new(),
        }
    }

    #[test]
    fn extract_json_object_handles_prose_with_braces_and_fences() {
        let noisy = r#"Thought: inspecting {symbol: NVDA} and {mode: limit}.
Final decision:
{"orders": [], "cited_metrics": {"spot_price": 125.0}}
Note: {disclaimer}"#;
        let extracted = extract_json_object(noisy).unwrap();
        let parsed: Value = serde_json::from_str(extracted).unwrap();
        assert_eq!(parsed["cited_metrics"]["spot_price"], 125.0);

        let fenced = "Preamble {ignored}\n```json\n{\"orders\": [], \"cited_metrics\": {\"x\": 1}}\n```\nTrailing {ignored}";
        let extracted2 = extract_json_object(fenced).unwrap();
        let parsed2: Value = serde_json::from_str(extracted2).unwrap();
        assert_eq!(parsed2["cited_metrics"]["x"], 1);
    }

    #[test]
    fn prompts_include_explicit_array_of_object_schema_instructions() {
        let ctx = sample_cycle_ctx();
        let openai_prompt = build_openai_system_prompt(&ctx);
        let codex_prompt = build_codex_prompt(&ctx).unwrap();

        for prompt in [&openai_prompt, &codex_prompt] {
            assert!(prompt.contains("\"orders\": ["));
            assert!(prompt.contains("\"reviewed_investments\": ["));
            assert!(prompt.contains("\"key_metrics\": ["));
            assert!(prompt.contains("\"thinking_process\": ["));
            assert!(prompt.contains("\"cited_metrics\": {"));
            assert!(prompt.contains("MUST be a JSON array of step objects"));
            assert!(prompt.contains("NEVER a prose string"));
            assert!(prompt.contains("MUST be a JSON array of objects"));
            assert!(prompt.contains("account.*"));
            assert!(prompt.contains("*.average_cost"));
        }
    }

    #[test]
    fn parses_real_world_llm_quirks_prose_thinking_string_numbers_and_fences() {
        let ctx = sample_cycle_ctx();
        let raw_llm_output = r#"Here is the portfolio decision:
```json
{
  "orders": [
    {
      "symbol": "aapl",
      "asset_type": "equity",
      "side": "buy",
      "order_type": "limit",
      "qty": "5",
      "limit_price": "195.50",
      "stop_price": "",
      "strike": null,
      "rationale": "Strong ROIC and 26% margin of safety."
    }
  ],
  "run_analysis": {
    "schema_version": "1",
    "decision_mode": null,
    "capital_deployment": "Deploying $977.50 into AAPL while maintaining cash buffer.",
    "reviewed_investments": "AAPL, MSFT",
    "thinking_process": "1. Evaluated AAPL at $195.50 with 28.4% 5y median ROIC.\n2. Sized 5 shares via limit order.",
    "generated_at_utc": null
  },
  "cited_metrics": {
    "spot_price": "195.50",
    "roic_5y_median": "28.4%",
    "unavailable_note": "N/A",
    "empty_field": null
  },
  "ground_truth_snapshot_id": "gt-aapl-001"
}
```"#;

        let decision =
            parse_adapter_decision_json(raw_llm_output, &ctx, "openai_compatible").unwrap();

        // Order coercions: lowercase side/order_type/asset_type, "qty": "5", "limit_price": "195.50", empty stop_price
        assert_eq!(decision.orders.len(), 1);
        let order = &decision.orders[0];
        assert_eq!(order.symbol, "AAPL");
        assert_eq!(order.asset_type, AssetType::Equity);
        assert_eq!(order.side, OrderSide::Buy);
        assert_eq!(order.order_type, OrderType::Limit);
        assert_eq!(order.quantity, FixedDecimal::from_str_exact("5").unwrap());
        assert_eq!(
            order.limit_price,
            Some(FixedDecimal::from_str_exact("195.50").unwrap())
        );
        assert!(order.stop_price.is_none());

        // Prose string thinking_process coerced into 1 structured step
        assert_eq!(decision.run_analysis.thinking_process.len(), 1);
        assert_eq!(decision.run_analysis.thinking_process[0].step, 1);
        assert!(decision.run_analysis.thinking_process[0]
            .reasoning
            .contains("28.4% 5y median ROIC"));

        // String reviewed_investments coerced into structured symbol reviews
        assert_eq!(decision.run_analysis.reviewed_investments.len(), 2);
        assert_eq!(decision.run_analysis.reviewed_investments[0].symbol, "AAPL");
        assert_eq!(decision.run_analysis.reviewed_investments[1].symbol, "MSFT");

        // String capital_deployment preserved rationale + backfilled numeric NAV/cash
        let cd = decision.run_analysis.capital_deployment.as_ref().unwrap();
        assert_eq!(cd.equity_nav, 100_000.0);
        assert!(cd.rationale.contains("Deploying $977.50"));

        // Cited metrics parsed numeric strings & skipped non-numeric "N/A"/null
        assert_eq!(decision.cited_metrics.get("spot_price"), Some(&195.5));
        assert_eq!(decision.cited_metrics.get("roic_5y_median"), Some(&28.4));
        assert!(!decision.cited_metrics.contains_key("unavailable_note"));

        // Backfilled defaults + clean telemetry serialization + Dexter + DLP pass
        assert_eq!(decision.run_analysis.schema_version, 1);
        assert_eq!(decision.run_analysis.run_id, "run-llm-test-1");
        assert_eq!(decision.run_analysis.portfolio_id, "ag_value-core");
        assert_eq!(decision.run_analysis.decision_mode, "openai_compatible");
        assert!(!decision.run_analysis.generated_at_utc.is_empty());

        let serialized = serde_json::to_value(&decision.run_analysis).unwrap();
        assert!(serialized["thinking_process"].is_array());
        assert!(serialized["reviewed_investments"].is_array());
    }

    #[test]
    fn parses_thinking_vec_strings_key_metrics_map_float_conviction_and_nulls() {
        let ctx = sample_cycle_ctx();
        let raw = r#"{
          "orders": null,
          "run_analysis": {
            "reviewed_investments": [
              {
                "symbol": "AAPL",
                "conviction": 0.85,
                "spot_price": "$195.50",
                "target_price": "N/A",
                "verdict": null,
                "key_metrics": {
                  "spot_price": 195.5,
                  "roic_5y_median": "28.4%"
                }
              },
              "MSFT"
            ],
            "thinking_process": [
              "Checked macro regime and VIX.",
              "Evaluated AAPL margin of safety; standing pat."
            ]
          },
          "cited_metrics": [
            { "label": "spot_price", "value": "195.50" }
          ]
        }"#;

        let decision = parse_adapter_decision_json(raw, &ctx, "openai_compatible").unwrap();
        assert!(decision.orders.is_empty());
        assert_eq!(decision.run_analysis.thinking_process.len(), 2);
        assert_eq!(decision.run_analysis.thinking_process[0].step, 1);
        assert_eq!(decision.run_analysis.thinking_process[1].step, 2);
        assert_eq!(decision.run_analysis.reviewed_investments.len(), 2);
        let aapl = &decision.run_analysis.reviewed_investments[0];
        assert_eq!(aapl.conviction, 85);
        assert_eq!(aapl.spot_price, Some(195.5));
        assert_eq!(aapl.target_price, None);
        assert_eq!(aapl.key_metrics.len(), 2);
        assert_eq!(decision.run_analysis.reviewed_investments[1].symbol, "MSFT");
        assert_eq!(decision.cited_metrics.get("spot_price"), Some(&195.5));
        assert_eq!(decision.ground_truth_snapshot_id, "gt-aapl-001");
    }

    #[test]
    fn ignores_llm_client_order_id_preserves_nan_and_position_intent_and_fenced_orders_key() {
        let ctx = sample_cycle_ctx();
        let raw = r#"
```json
{
  "orders": [{
    "client_order_id": "spoofed-agent-id-attempt",
    "symbol": "AAPL",
    "side": "SELL_TO_CLOSE",
    "order_type": "LIMIT",
    "quantity": 5,
    "limit_price": 195.50
  }],
  "cited_metrics": {
    "spot_price": "NaN",
    "roic_5y_median": "Inf"
  }
}
```
Note an illustrative trailing example:
```json
{"example": "not a decision"}
```
"#;
        let decision = parse_adapter_decision_json(raw, &ctx, "openai_compatible").unwrap();
        assert_eq!(decision.orders.len(), 1);
        assert!(decision.orders[0].client_order_id.is_empty());
        assert_eq!(
            decision.orders[0].position_intent,
            Some(PositionIntentKind::SellToClose)
        );
        assert!(decision.cited_metrics.get("spot_price").is_some_and(|v| v.is_nan()));
        assert!(decision
            .cited_metrics
            .get("roic_5y_median")
            .is_some_and(|v| v.is_infinite()));
    }
}
