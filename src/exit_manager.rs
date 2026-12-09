//! Programmatic post-fill automatic exit order placement, HMAC-SHA256 fill callback receiver,
//! independent high-frequency post-order fill monitor (default 60s), and cycle-start failsafe
//! reconciliation for BOTH equities and options.

use crate::adapters::MarketSessionContext;
use crate::broker::{Broker, BrokerCapabilities, OpenOrder, OrderSubmission, ReplaceOrderRequest};
use crate::decimal::FixedDecimal;
use crate::permission::MarketSession;
use crate::risk::{
    required_price_tick, AccountSnapshot, AssetType, OrderClass, OrderIntent, OrderSide, OrderType,
    PositionIntentKind, RiskPolicy,
};
use crate::secrets::{SecretKeyName, SecretStore};
use crate::state::{PendingExitPlan, PendingExitPlanStatus, RuntimeStateStore};
use crate::symbols::{canonicalize_symbol, symbols_equal};
use bytes::Bytes;
use chrono::Utc;
use hmac::{Hmac, Mac};
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex as TokioMutex, Notify};
use tokio::task::JoinHandle;

/// Process-wide async serialization lock preventing concurrent fill callbacks (`ws-*`) and the
/// 60s background fill monitor (`monitor-*`) from racing duplicate exit orders for the same entry.
static EXIT_FILL_MUTEX: OnceLock<TokioMutex<()>> = OnceLock::new();

/// Rate-limit immediate priority AI wakeups (at most once per 60s) when an unprotected filled
/// holding is discovered without a stored AI exit plan.
static LAST_UNPROTECTED_WAKE_UNIX: AtomicI64 = AtomicI64::new(0);
const UNPROTECTED_WAKE_COOLDOWN_SECS: i64 = 60;

fn notify_priority_review_if_unprotected(
    notify: Option<&Arc<Notify>>,
    outcome: &ExitFillOutcome,
) {
    let Some(n) = notify else {
        return;
    };
    if !matches!(outcome, ExitFillOutcome::AwaitingAiTargetDecision) {
        return;
    }
    let now = Utc::now().timestamp();
    let prev = LAST_UNPROTECTED_WAKE_UNIX.load(Ordering::Relaxed);
    if now.saturating_sub(prev) >= UNPROTECTED_WAKE_COOLDOWN_SECS
        && LAST_UNPROTECTED_WAKE_UNIX
            .compare_exchange(prev, now, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            "unprotected filled holding discovered without stored AI exit plan; waking AI daemon for priority review"
        );
        n.notify_one();
    }
}

type HmacSha256 = Hmac<Sha256>;

pub const HEADER_GATEWAY_TIMESTAMP: &str = "x-gateway-timestamp";
pub const HEADER_GATEWAY_SIGNATURE: &str = "x-gateway-signature";
pub const MAX_CALLBACK_TIMESTAMP_SKEW_SECS: i64 = 300;

/// Signed programmatic fill callback payload received from `quantvibe-trade-gateway`
/// (`POST /v1/callbacks/order-filled`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderFillCallbackEvent {
    pub fill_id: String,
    pub order_id: String,
    #[serde(default)]
    pub client_order_id: String,
    #[serde(default)]
    pub parent_order_id: Option<String>,
    #[serde(default)]
    pub plugin_id: String,
    pub symbol: String,
    #[serde(default = "default_equity_str")]
    pub asset_type: String,
    pub side: String,
    pub filled_qty: String,
    pub filled_avg_price: String,
    #[serde(default = "default_filled_str")]
    pub order_status: String,
    #[serde(default = "default_simple_str")]
    pub order_class: String,
    #[serde(default)]
    pub has_active_child_legs: bool,
    /// Resting exit order ID(s) already armed by `quantvibe-trade-gateway` for this fill.
    #[serde(default)]
    pub armed_exit_order_ids: Vec<String>,
    #[serde(default)]
    pub occurred_at_utc: String,
}

/// Live broker holding that currently has NO active resting exit order AND NO recovered local
/// `PendingExitPlan` (for example after local DB corruption/quarantine or an external trade).
///
/// Surfaced prominently to the AI trader in `CycleContext::unprotected_holdings` so the AI decides
/// how to handle the holding (attach target/stop via `order_adjustments`, or close via `orders`)
/// — NEVER blindly liquidated or assigned arbitrary invented prices!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnprotectedHolding {
    pub symbol: String,
    pub asset_type: AssetType,
    pub quantity: FixedDecimal,
    pub uncovered_quantity: FixedDecimal,
    pub avg_cost: FixedDecimal,
    pub mark_price: FixedDecimal,
    pub unrealized_pnl_pct: String,
    pub reason: String,
}

/// Result of cycle-start reconciliation across open broker holdings.
#[derive(Debug, Clone, Default)]
pub struct ReconcileExitsOutcome {
    pub auto_armed_refs: Vec<String>,
    pub unprotected_holdings: Vec<UnprotectedHolding>,
}

fn default_equity_str() -> String {
    "equity".to_string()
}

fn default_filled_str() -> String {
    "filled".to_string()
}

fn default_simple_str() -> String {
    "simple".to_string()
}

/// Outcome of processing a single fill event via [`ExitOrderManager::on_entry_fill`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ExitFillOutcome {
    DuplicateFillIgnored,
    ClosingFillRecorded,
    AutoExitDisabled,
    AlreadyProtected {
        exit_order_ids: Vec<String>,
    },
    ExitOrderPlaced {
        exit_order_id: String,
        client_order_id: String,
        order_class: String,
        order_type: String,
        take_profit_price: Option<String>,
        stop_loss_price: Option<String>,
    },
    /// No local AI `PendingExitPlan` with target/stop prices exists (e.g. external trade or
    /// post-DB-quarantine recovery); left for the AI trader to decide via `unprotected_holdings`.
    AwaitingAiTargetDecision,
}

/// Compute `X-Gateway-Signature` (`sha256=<hex>`) matching `quantvibe-trade-gateway`.
pub fn sign_gateway_callback_payload(secret: &str, timestamp_secs: i64, body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC-SHA256 accepts any key length");
    let ts_str = timestamp_secs.to_string();
    mac.update(ts_str.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Resolve the shared gateway auth secret (`TRADE_GATEWAY_TOKEN` / `TRADE_GATEWAY_AUTH_TOKEN` /
/// `QUANT_GATEWAY_AUTH_TOKEN`) used to verify HMAC-SHA256 fill callbacks from
/// `quantvibe-trade-gateway` via the single canonical `SecretStore` resolver.
pub fn resolve_gateway_callback_secret(secret_store: &SecretStore) -> Option<String> {
    secret_store.resolve_runtime_secret(SecretKeyName::TradeGatewayToken)
}

/// Strictly verify `X-Gateway-Timestamp` (`<= 300s` skew) and constant-time HMAC-SHA256
/// `X-Gateway-Signature` (`sha256=<hex>`). Fails closed on missing secret, bad skew, or mismatch.
pub fn verify_gateway_callback_signature(
    secret: &str,
    timestamp_header: Option<&str>,
    signature_header: Option<&str>,
    body: &[u8],
    now_unix_secs: i64,
) -> Result<(), &'static str> {
    let clean_secret = secret.trim();
    if clean_secret.is_empty() {
        return Err("gateway callback signing secret is not configured");
    }
    let raw_ts = timestamp_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("missing X-Gateway-Timestamp header")?;
    let ts: i64 = raw_ts
        .parse()
        .map_err(|_| "invalid X-Gateway-Timestamp header")?;
    if (now_unix_secs - ts).abs() > MAX_CALLBACK_TIMESTAMP_SKEW_SECS {
        return Err("X-Gateway-Timestamp outside 300s replay window");
    }
    let provided = signature_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("missing X-Gateway-Signature header")?;
    let expected = sign_gateway_callback_payload(clean_secret, ts, body);
    if provided.len() != expected.len()
        || !bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
    {
        return Err("invalid X-Gateway-Signature");
    }
    Ok(())
}

/// Deterministic, idempotent exit `client_order_id` (`exit_<entry_order_id>_<fill_id>`), safely
/// bounded to `max_len` (default 64, Alpaca 48) with a collision-resistant SHA-256 tail when truncated.
pub fn deterministic_exit_client_order_id(
    entry_order_id: &str,
    fill_id: &str,
    max_len: usize,
) -> String {
    let cap = max_len.clamp(24, 128);
    let clean_seg = |raw: &str| -> String {
        raw.trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let e = clean_seg(entry_order_id);
    let f = clean_seg(fill_id);
    let candidate = format!("exit_{e}_{f}");
    if candidate.len() <= cap {
        return candidate;
    }
    let mut hasher = Sha256::new();
    hasher.update(entry_order_id.trim().as_bytes());
    hasher.update(b":");
    hasher.update(fill_id.trim().as_bytes());
    let digest = hex::encode(hasher.finalize());
    let hash_tail = &digest[..12];
    let prefix_budget = cap.saturating_sub(1 + hash_tail.len());
    let mut prefix: String = candidate.chars().take(prefix_budget).collect();
    while prefix.ends_with('_') || prefix.ends_with('-') {
        prefix.pop();
    }
    format!("{prefix}_{hash_tail}")
}

fn quantize_to_tick(price: FixedDecimal, tick: FixedDecimal, round_up: bool) -> FixedDecimal {
    let t = tick.scaled_nanos();
    let p = price.scaled_nanos();
    if t <= 0 || p <= 0 {
        return price;
    }
    let rem = p % t;
    let q = if rem == 0 {
        p
    } else if round_up {
        p.saturating_add(t - rem)
    } else {
        (p - rem).max(t)
    };
    FixedDecimal::from_scaled_nanos(q)
}

/// Safe deterministic fallback target/stop prices when an opening position filled without a stored
/// AI `PendingExitPlan` (e.g. legacy state or pod restart recovery):
/// - Equities/ETFs: `+8%` take-profit, `-5%` stop-loss
/// - Options: `+25%` take-profit, `-20%` stop-loss
pub fn compute_default_exit_prices(
    asset_type: AssetType,
    symbol: &str,
    entry_price: FixedDecimal,
) -> (FixedDecimal, FixedDecimal) {
    let (tp_mult_str, sl_mult_str) = match asset_type {
        AssetType::Option => ("1.25", "0.80"),
        _ => ("1.08", "0.95"),
    };
    let tp_mult = FixedDecimal::from_str_exact(tp_mult_str).unwrap();
    let sl_mult = FixedDecimal::from_str_exact(sl_mult_str).unwrap();
    let raw_tp = entry_price.checked_mul(tp_mult).unwrap_or(entry_price);
    let raw_sl = entry_price.checked_mul(sl_mult).unwrap_or(entry_price);
    let tp_tick = required_price_tick(asset_type, symbol, raw_tp);
    let sl_tick = required_price_tick(asset_type, symbol, raw_sl);
    let mut tp = quantize_to_tick(raw_tp, tp_tick, true);
    let mut sl = quantize_to_tick(raw_sl, sl_tick, false);
    if tp <= entry_price {
        tp = entry_price.checked_add(tp_tick).unwrap_or(entry_price);
    }
    if sl >= entry_price {
        sl = entry_price
            .checked_sub(sl_tick)
            .unwrap_or(sl_tick)
            .max(sl_tick);
    }
    (tp, sl)
}

fn default_stop_limit_below(
    asset_type: AssetType,
    symbol: &str,
    stop_price: FixedDecimal,
) -> FixedDecimal {
    let buf_mult = FixedDecimal::from_str_exact("0.995").unwrap();
    let raw = stop_price.checked_mul(buf_mult).unwrap_or(stop_price);
    let tick = required_price_tick(asset_type, symbol, raw);
    let q = quantize_to_tick(raw, tick, false);
    if q > stop_price {
        stop_price
    } else {
        q
    }
}

fn parse_event_asset_type(raw: &str, symbol: &str) -> AssetType {
    match raw.trim().to_ascii_lowercase().as_str() {
        "option" | "us_option" => AssetType::Option,
        "etf" => AssetType::Etf,
        _ => {
            if crate::broker::alpaca::parse_occ_option_symbol_full(symbol).is_some() {
                AssetType::Option
            } else {
                AssetType::Equity
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_exit_order_intent(
    symbol: &str,
    asset_type: AssetType,
    qty: FixedDecimal,
    take_profit_price: Option<FixedDecimal>,
    stop_loss_price: Option<FixedDecimal>,
    stop_loss_limit_price: Option<FixedDecimal>,
    caps: &BrokerCapabilities,
    is_extended_hours: bool,
    client_order_id: String,
    rationale: String,
) -> Result<OrderIntent, String> {
    let whole_shares = qty.is_whole_integer() && qty >= FixedDecimal::ONE;

    if asset_type == AssetType::Option {
        let tp = take_profit_price.ok_or_else(|| {
            format!("cannot place option exit order for {symbol}: missing take_profit_price")
        })?;
        let tick = required_price_tick(AssetType::Option, symbol, tp);
        let q_tp = quantize_to_tick(tp, tick, true);
        let (occ_ot, occ_st, occ_exp) =
            match crate::broker::alpaca::parse_occ_option_symbol_full(symbol) {
                Some((_, ot, st, exp)) => (Some(ot), Some(st), Some(exp)),
                None => (None, None, None),
            };
        return Ok(OrderIntent {
            client_order_id,
            symbol: symbol.to_string(),
            asset_type: AssetType::Option,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            quantity: qty,
            limit_price: Some(q_tp),
            stop_price: None,
            option_type: occ_ot,
            strike: occ_st,
            expiration: occ_exp,
            position_intent: Some(PositionIntentKind::SellToClose),
            extended_hours: false,
            time_in_force: Some("day".to_string()),
            order_class: Some(OrderClass::Simple),
            take_profit_price: Some(q_tp),
            stop_loss_price,
            stop_loss_limit_price,
            rationale,
        });
    }

    // Equity / ETF exit selection:
    // 1. Atomic broker-native OCO (`SELL` `order_class=oco`, `gtc`, TP + SL) when supported,
    //    regular trading hours, whole shares, and both TP & SL are defined.
    if caps.supports_oco_orders && !is_extended_hours && whole_shares {
        if let (Some(tp), Some(sl)) = (take_profit_price, stop_loss_price) {
            let tp_tick = required_price_tick(asset_type, symbol, tp);
            let sl_tick = required_price_tick(asset_type, symbol, sl);
            let q_tp = quantize_to_tick(tp, tp_tick, true);
            let q_sl = quantize_to_tick(sl, sl_tick, false);
            let q_sl_lim = stop_loss_limit_price.map(|lim| {
                let t = required_price_tick(asset_type, symbol, lim);
                quantize_to_tick(lim, t, false).min(q_sl)
            });
            return Ok(OrderIntent {
                client_order_id,
                symbol: symbol.to_string(),
                asset_type,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                quantity: qty,
                limit_price: Some(q_tp),
                stop_price: None,
                option_type: None,
                strike: None,
                expiration: None,
                position_intent: Some(PositionIntentKind::SellToClose),
                extended_hours: false,
                time_in_force: Some("gtc".to_string()),
                order_class: Some(OrderClass::Oco),
                take_profit_price: Some(q_tp),
                stop_loss_price: Some(q_sl),
                stop_loss_limit_price: q_sl_lim,
                rationale,
            });
        }
    }

    // 2. Resting `SELL LIMIT` at `take_profit_price` (Robinhood / non-OCO broker, extended hours,
    //    fractional shares, or target-only plan); `stop_loss_price` stays recorded on `PendingExitPlan`.
    if let Some(tp) = take_profit_price {
        let tp_tick = required_price_tick(asset_type, symbol, tp);
        let q_tp = quantize_to_tick(tp, tp_tick, true);
        let use_ext = is_extended_hours && whole_shares && caps.supports_extended_hours;
        let tif = if use_ext || !whole_shares {
            "day"
        } else {
            "gtc"
        };
        return Ok(OrderIntent {
            client_order_id,
            symbol: symbol.to_string(),
            asset_type,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            quantity: qty,
            limit_price: Some(q_tp),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: Some(PositionIntentKind::SellToClose),
            extended_hours: use_ext,
            time_in_force: Some(tif.to_string()),
            order_class: Some(OrderClass::Simple),
            take_profit_price: Some(q_tp),
            stop_loss_price,
            stop_loss_limit_price,
            rationale,
        });
    }

    // 3. Protective `SELL STOP_LIMIT` when only `stop_loss_price` is configured.
    if let Some(sl) = stop_loss_price {
        let sl_tick = required_price_tick(asset_type, symbol, sl);
        let q_sl = quantize_to_tick(sl, sl_tick, false);
        let q_sl_lim = stop_loss_limit_price
            .map(|lim| {
                let t = required_price_tick(asset_type, symbol, lim);
                quantize_to_tick(lim, t, false).min(q_sl)
            })
            .unwrap_or_else(|| default_stop_limit_below(asset_type, symbol, q_sl));
        return Ok(OrderIntent {
            client_order_id,
            symbol: symbol.to_string(),
            asset_type,
            side: OrderSide::Sell,
            order_type: OrderType::StopLimit,
            quantity: qty,
            limit_price: Some(q_sl_lim),
            stop_price: Some(q_sl),
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: Some(PositionIntentKind::SellToClose),
            extended_hours: false,
            time_in_force: Some(if whole_shares { "gtc" } else { "day" }.to_string()),
            order_class: Some(OrderClass::Simple),
            take_profit_price: None,
            stop_loss_price: Some(q_sl),
            stop_loss_limit_price: Some(q_sl_lim),
            rationale,
        });
    }

    Err(format!(
        "cannot construct exit order for {symbol}: neither take_profit_price nor stop_loss_price available"
    ))
}

/// Coordinates automatic resting exit order placement across real-time signed fill callbacks,
/// the independent 60s background fill monitor, and cycle-start deterministic reconciliation.
pub struct ExitOrderManager;

impl ExitOrderManager {
    /// Handle a single broker fill event idempotently (called by `POST /v1/callbacks/order-filled`
    /// AND the 60s background fill monitor).
    pub async fn on_entry_fill(
        broker: &dyn Broker,
        state_store: &RuntimeStateStore,
        policy: &RiskPolicy,
        event: &OrderFillCallbackEvent,
    ) -> Result<ExitFillOutcome, String> {
        let _guard = EXIT_FILL_MUTEX
            .get_or_init(|| TokioMutex::new(()))
            .lock()
            .await;

        let fill_id = event.fill_id.trim();
        if fill_id.is_empty() {
            return Err("OrderFillCallbackEvent missing fill_id".to_string());
        }
        let symbol = canonicalize_symbol(&event.symbol);
        if symbol.is_empty() {
            return Err("OrderFillCallbackEvent missing symbol".to_string());
        }
        let side_lower = event.side.trim().to_ascii_lowercase();
        let is_sell = side_lower == "sell" || side_lower == "sell_to_close";
        let is_partial_entry = event.order_status.trim().eq_ignore_ascii_case("partially_filled");

        // 1. Check idempotency ledger & existing PendingExitPlan under corrupt-safe load.
        let (initial_state, _quarantined) = state_store.load_or_quarantine();
        if initial_state.is_callback_fill_processed(fill_id) {
            return Ok(ExitFillOutcome::DuplicateFillIgnored);
        }

        // 2. Closing SELL fill -> mark matching PendingExitPlan Closed and record fill_id processed.
        if is_sell {
            let order_id = event.order_id.clone();
            let parent_id = event.parent_order_id.clone();
            let sym_clone = symbol.clone();
            let fid = fill_id.to_string();
            let _ = state_store.update(|st| {
                st.mark_callback_fill_processed(&fid);
                let now = Utc::now().to_rfc3339();
                for plan in st.pending_exit_plans.values_mut() {
                    let matches_exit = plan.exit_order_ids.iter().any(|id| id == &order_id)
                        || parent_id
                            .as_deref()
                            .is_some_and(|pid| pid == plan.entry_order_id);
                    if matches_exit && symbols_equal(&plan.symbol, &sym_clone) {
                        plan.status = PendingExitPlanStatus::Closed;
                        plan.updated_at_utc = now.clone();
                    }
                }
            });
            return Ok(ExitFillOutcome::ClosingFillRecorded);
        }

        let plan_key =
            initial_state.find_exit_plan_key(&event.order_id, &event.client_order_id);
        let existing_plan = plan_key
            .as_deref()
            .and_then(|k| initial_state.pending_exit_plans.get(k))
            .cloned();

        // 2b. Primary gateway-owned exit arming check: if `quantvibe-trade-gateway` ALREADY armed
        //     resting exit order(s) for this fill, record them locally and skip duplicate placement!
        if !event.armed_exit_order_ids.is_empty() {
            let armed_ids = event.armed_exit_order_ids.clone();
            let filled_qty = FixedDecimal::from_str_rounded(event.filled_qty.trim())
                .ok()
                .filter(|q| q.is_positive())
                .or_else(|| existing_plan.as_ref().map(|p| p.qty))
                .unwrap_or(FixedDecimal::ZERO);
            let filled_avg_price = FixedDecimal::from_str_rounded(event.filled_avg_price.trim())
                .ok()
                .filter(|p| p.is_positive())
                .or_else(|| existing_plan.as_ref().and_then(|p| p.entry_price));
            let asset_type = existing_plan
                .as_ref()
                .map(|p| p.asset_type)
                .unwrap_or_else(|| parse_event_asset_type(&event.asset_type, &symbol));
            let now = Utc::now().to_rfc3339();
            let fid = fill_id.to_string();
            let ids_clone = armed_ids.clone();
            let plan_to_save = match existing_plan {
                Some(mut p) => {
                    p.status = if is_partial_entry {
                        PendingExitPlanStatus::PartiallyProtected
                    } else {
                        PendingExitPlanStatus::ExitOrderPlaced
                    };
                    if filled_qty.is_positive() {
                        p.qty = filled_qty;
                    }
                    if filled_avg_price.is_some() {
                        p.entry_price = filled_avg_price;
                    }
                    for id in &ids_clone {
                        if !id.trim().is_empty() && !p.exit_order_ids.contains(id) {
                            p.exit_order_ids.push(id.clone());
                        }
                    }
                    p.updated_at_utc = now;
                    p
                }
                None => PendingExitPlan {
                    entry_order_id: event.order_id.clone(),
                    client_order_id: event.client_order_id.clone(),
                    symbol: symbol.clone(),
                    asset_type,
                    side: OrderSide::Buy,
                    qty: filled_qty,
                    entry_price: filled_avg_price,
                    take_profit_price: None,
                    stop_loss_price: None,
                    stop_loss_limit_price: None,
                    bracket_attached_natively: event.has_active_child_legs,
                    exit_order_ids: ids_clone,
                    status: if is_partial_entry {
                        PendingExitPlanStatus::PartiallyProtected
                    } else {
                        PendingExitPlanStatus::ExitOrderPlaced
                    },
                    created_at_utc: now.clone(),
                    updated_at_utc: now,
                },
            };
            let _ = state_store.update(|st| {
                st.mark_callback_fill_processed(&fid);
                st.record_pending_exit_plan(plan_to_save.clone());
            });
            tracing::info!(
                symbol = %symbol,
                entry_order_id = %event.order_id,
                armed_exit_order_ids = ?armed_ids,
                "gateway already armed resting exit order(s) on fill; recorded locally with zero duplicates"
            );
            return Ok(ExitFillOutcome::AlreadyProtected {
                exit_order_ids: armed_ids,
            });
        }

        if !policy.auto_place_exit_orders {
            let fid = fill_id.to_string();
            let _ = state_store.update(|st| st.mark_callback_fill_processed(&fid));
            return Ok(ExitFillOutcome::AutoExitDisabled);
        }

        let filled_qty_raw = FixedDecimal::from_str_rounded(event.filled_qty.trim())
            .ok()
            .filter(|q| q.is_positive())
            .or_else(|| existing_plan.as_ref().map(|p| p.qty))
            .ok_or_else(|| format!("invalid positive filled_qty `{}`", event.filled_qty))?;

        // If a concurrent callback or 60s monitor already fully protected this entry order AND the
        // cumulative filled quantity has not grown past what is covered, deduplicate with ZERO
        // duplicate sell orders! (Partial-fill growth continues to the upsize path below.)
        if let Some(ref plan) = existing_plan {
            if plan.status.is_protected()
                && !plan.exit_order_ids.is_empty()
                && !is_partial_entry
                && filled_qty_raw <= plan.qty
            {
                let ids = plan.exit_order_ids.clone();
                let fid = fill_id.to_string();
                let _ = state_store.update(|st| st.mark_callback_fill_processed(&fid));
                return Ok(ExitFillOutcome::AlreadyProtected {
                    exit_order_ids: ids,
                });
            }
        }

        // Clamp against live broker position quantity so partial/raced exits can NEVER oversell!
        // Distinguish `Ok(snap)` with 0 live shares (position already closed -> do NOT place naked
        // short) from transient `Err` (fall back to `filled_qty_raw`).
        let filled_qty = match broker.get_account_snapshot().await {
            Ok(snap) => {
                let live = snap
                    .positions
                    .into_iter()
                    .find(|p| symbols_equal(&p.symbol, &symbol) && p.quantity.is_positive())
                    .map(|p| p.quantity)
                    .unwrap_or(FixedDecimal::ZERO);
                if !live.is_positive() {
                    let fid = fill_id.to_string();
                    let _ = state_store.update(|st| st.mark_callback_fill_processed(&fid));
                    return Ok(ExitFillOutcome::ClosingFillRecorded);
                }
                filled_qty_raw.min(live)
            }
            Err(_) => filled_qty_raw,
        };
        let filled_avg_price = FixedDecimal::from_str_rounded(event.filled_avg_price.trim())
            .ok()
            .filter(|p| p.is_positive())
            .or_else(|| existing_plan.as_ref().and_then(|p| p.entry_price))
            .ok_or_else(|| {
                format!(
                    "invalid positive filled_avg_price `{}`",
                    event.filled_avg_price
                )
            })?;
        let asset_type = existing_plan
            .as_ref()
            .map(|p| p.asset_type)
            .unwrap_or_else(|| parse_event_asset_type(&event.asset_type, &symbol));

        // 3. Query live broker open orders to detect native broker bracket child legs or existing
        //    closing SELL orders covering this filled position (ZERO duplicate sell orders!).
        let open_orders = broker
            .list_open_orders()
            .await
            .map_err(|e| format!("failed listing open orders during fill callback: {e}"))?;
        let matching_closing_sells: Vec<&OpenOrder> = open_orders
            .iter()
            .filter(|o| {
                symbols_equal(&o.symbol, &symbol)
                    && o.side == OrderSide::Sell
                    && o.remaining_quantity.is_positive()
            })
            .collect();
        let linked_child_ids: Vec<String> = matching_closing_sells
            .iter()
            .filter(|o| {
                o.parent_order_id.as_deref() == Some(event.order_id.as_str())
                    || o.order_class.as_deref().is_some_and(|c| {
                        c.eq_ignore_ascii_case("bracket") || c.eq_ignore_ascii_case("oco")
                    })
            })
            .map(|o| o.broker_order_ref.clone())
            .collect();
        let covered_sell_qty: FixedDecimal = matching_closing_sells
            .iter()
            .fold(FixedDecimal::ZERO, |acc, o| {
                acc.checked_add(o.remaining_quantity).unwrap_or(acc)
            });

        if !linked_child_ids.is_empty()
            || (event.has_active_child_legs && !matching_closing_sells.is_empty())
            || covered_sell_qty >= filled_qty
        {
            let is_native_bracket = !linked_child_ids.is_empty() || event.has_active_child_legs;
            let recorded_ids: Vec<String> = if !linked_child_ids.is_empty() {
                linked_child_ids
            } else {
                matching_closing_sells
                    .iter()
                    .map(|o| o.broker_order_ref.clone())
                    .collect()
            };
            let now = Utc::now().to_rfc3339();
            let fid = fill_id.to_string();
            let rec_clone = recorded_ids.clone();
            let resolved_status = if is_partial_entry {
                PendingExitPlanStatus::PartiallyProtected
            } else if is_native_bracket {
                PendingExitPlanStatus::ProtectedByNativeBracket
            } else {
                PendingExitPlanStatus::ExitOrderPlaced
            };
            let plan_to_save = match existing_plan {
                Some(mut p) => {
                    p.status = resolved_status;
                    p.bracket_attached_natively =
                        p.bracket_attached_natively || is_native_bracket;
                    if filled_qty.is_positive() {
                        p.qty = filled_qty;
                    }
                    for id in &rec_clone {
                        if !p.exit_order_ids.contains(id) {
                            p.exit_order_ids.push(id.clone());
                        }
                    }
                    p.updated_at_utc = now;
                    p
                }
                None => PendingExitPlan {
                    entry_order_id: event.order_id.clone(),
                    client_order_id: event.client_order_id.clone(),
                    symbol: symbol.clone(),
                    asset_type,
                    side: OrderSide::Buy,
                    qty: filled_qty,
                    entry_price: Some(filled_avg_price),
                    take_profit_price: matching_closing_sells
                        .iter()
                        .find_map(|o| o.limit_price),
                    stop_loss_price: matching_closing_sells
                        .iter()
                        .find_map(|o| o.stop_price),
                    stop_loss_limit_price: None,
                    bracket_attached_natively: is_native_bracket,
                    exit_order_ids: rec_clone,
                    status: resolved_status,
                    created_at_utc: now.clone(),
                    updated_at_utc: now,
                },
            };
            let _ = state_store.update(|st| {
                st.mark_callback_fill_processed(&fid);
                st.record_pending_exit_plan(plan_to_save.clone());
            });
            tracing::info!(
                symbol = %symbol,
                entry_order_id = %event.order_id,
                exit_order_ids = ?recorded_ids,
                "filled entry already protected by active closing exit leg(s); skipping duplicate sell"
            );
            return Ok(ExitFillOutcome::AlreadyProtected {
                exit_order_ids: recorded_ids,
            });
        }

        // Partial-fill upsize: if a single agent-managed resting exit order is already open for
        // fewer shares/contracts than `filled_qty`, upsize it in place via `replace_order`!
        let mut order_qty_to_place = filled_qty;
        if matching_closing_sells.len() == 1
            && covered_sell_qty.is_positive()
            && covered_sell_qty < filled_qty
        {
            let existing_exit = matching_closing_sells[0];
            let replace_req = ReplaceOrderRequest {
                quantity: Some(filled_qty),
                ..Default::default()
            };
            if let Ok(replaced) = broker
                .replace_order(&existing_exit.broker_order_ref, &replace_req)
                .await
            {
                let fid = fill_id.to_string();
                let new_id = replaced.broker_order_ref.clone();
                let next_status = if is_partial_entry {
                    PendingExitPlanStatus::PartiallyProtected
                } else {
                    PendingExitPlanStatus::ExitOrderPlaced
                };
                let _ = state_store.update(|st| {
                    st.mark_callback_fill_processed(&fid);
                    if let Some(ref k) = plan_key {
                        if let Some(p) = st.pending_exit_plans.get_mut(k) {
                            p.qty = filled_qty;
                            p.exit_order_ids = vec![new_id.clone()];
                            p.status = next_status;
                            p.updated_at_utc = Utc::now().to_rfc3339();
                        }
                    }
                });
                return Ok(ExitFillOutcome::ExitOrderPlaced {
                    exit_order_id: replaced.broker_order_ref,
                    client_order_id: existing_exit.client_order_id.clone(),
                    order_class: existing_exit
                        .order_class
                        .clone()
                        .unwrap_or_else(|| "simple".to_string()),
                    order_type: existing_exit.order_type.as_wire_str().to_string(),
                    take_profit_price: existing_exit.limit_price.map(|d| d.to_string()),
                    stop_loss_price: existing_exit.stop_price.map(|d| d.to_string()),
                });
            }
            // Replace unsupported/failed -> NEVER oversell by submitting full `filled_qty` on top
            // of `covered_sell_qty`; only cover the uncovered delta!
            order_qty_to_place = filled_qty
                .checked_sub(covered_sell_qty)
                .unwrap_or(FixedDecimal::ZERO);
            if !order_qty_to_place.is_positive() {
                let ids: Vec<String> = matching_closing_sells
                    .iter()
                    .map(|o| o.broker_order_ref.clone())
                    .collect();
                let fid = fill_id.to_string();
                let _ = state_store.update(|st| st.mark_callback_fill_processed(&fid));
                return Ok(ExitFillOutcome::AlreadyProtected {
                    exit_order_ids: ids,
                });
            }
        } else if covered_sell_qty.is_positive() && covered_sell_qty < filled_qty {
            order_qty_to_place = filled_qty
                .checked_sub(covered_sell_qty)
                .unwrap_or(FixedDecimal::ZERO);
        }

        // 4. Resolve target & stop prices strictly from the AI's stored `PendingExitPlan`.
        //    NEVER invent arbitrary target/stop prices when no AI plan exists (e.g., after local DB
        //    quarantine or an external manual trade); leave for the AI trader via `unprotected_holdings`!
        let (tp_px, sl_px, sl_lim_px) = match existing_plan.as_ref() {
            Some(p) if p.take_profit_price.is_some() || p.stop_loss_price.is_some() => (
                p.take_profit_price,
                p.stop_loss_price,
                p.stop_loss_limit_price,
            ),
            _ => {
                let fid = fill_id.to_string();
                let _ = state_store.update(|st| st.mark_callback_fill_processed(&fid));
                tracing::info!(
                    symbol = %symbol,
                    entry_order_id = %event.order_id,
                    "filled entry has no stored AI target exit plan; deferring to AI trader review (unprotected_holdings)"
                );
                return Ok(ExitFillOutcome::AwaitingAiTargetDecision);
            }
        };

        let caps = broker.fetch_active_capabilities().await;
        let is_extended_hours = broker
            .get_market_clock()
            .await
            .ok()
            .is_some_and(|c| c.is_extended_hours);
        let cid_tag = if covered_sell_qty.is_positive() {
            format!("delta-{filled_qty}")
        } else {
            "auto".to_string()
        };
        let exit_coid = deterministic_exit_client_order_id(
            &event.order_id,
            &cid_tag,
            caps.max_client_order_id_len,
        );
        let rationale = format!(
            "Automatic post-fill exit for entry order {} (fill_id={fill_id})",
            event.order_id
        );
        let exit_intent = build_exit_order_intent(
            &symbol,
            asset_type,
            order_qty_to_place,
            tp_px,
            sl_px,
            sl_lim_px,
            &caps,
            is_extended_hours,
            exit_coid.clone(),
            rationale,
        )?;

        let submission = broker
            .submit_order(&exit_intent, Some(filled_avg_price))
            .await
            .map_err(|e| format!("failed placing automatic exit order for {symbol}: {e}"))?;

        let (exit_order_id, final_status) = match submission {
            OrderSubmission::Pending {
                broker_order_ref, ..
            } => (
                broker_order_ref,
                if is_partial_entry {
                    PendingExitPlanStatus::PartiallyProtected
                } else {
                    PendingExitPlanStatus::ExitOrderPlaced
                },
            ),
            OrderSubmission::Filled(fill) => (
                fill.broker_order_ref,
                if is_partial_entry {
                    PendingExitPlanStatus::PartiallyProtected
                } else {
                    PendingExitPlanStatus::Closed
                },
            ),
        };

        let now = Utc::now().to_rfc3339();
        let fid = fill_id.to_string();
        let exit_id_clone = exit_order_id.clone();
        let updated_plan = match existing_plan {
            Some(mut p) => {
                p.qty = filled_qty;
                p.entry_price = Some(filled_avg_price);
                p.take_profit_price = exit_intent.take_profit_price;
                p.stop_loss_price = exit_intent.stop_loss_price;
                p.stop_loss_limit_price = exit_intent.stop_loss_limit_price;
                if !exit_id_clone.is_empty() && !p.exit_order_ids.contains(&exit_id_clone) {
                    p.exit_order_ids.push(exit_id_clone);
                }
                p.status = final_status;
                p.updated_at_utc = now;
                p
            }
            None => PendingExitPlan {
                entry_order_id: event.order_id.clone(),
                client_order_id: event.client_order_id.clone(),
                symbol: symbol.clone(),
                asset_type,
                side: OrderSide::Buy,
                qty: filled_qty,
                entry_price: Some(filled_avg_price),
                take_profit_price: exit_intent.take_profit_price,
                stop_loss_price: exit_intent.stop_loss_price,
                stop_loss_limit_price: exit_intent.stop_loss_limit_price,
                bracket_attached_natively: false,
                exit_order_ids: if exit_id_clone.is_empty() {
                    Vec::new()
                } else {
                    vec![exit_id_clone]
                },
                status: final_status,
                created_at_utc: now.clone(),
                updated_at_utc: now,
            },
        };
        let _ = state_store.update(|st| {
            st.mark_callback_fill_processed(&fid);
            st.record_pending_exit_plan(updated_plan.clone());
        });

        let order_class_str = exit_intent
            .order_class
            .unwrap_or_default()
            .as_wire_str()
            .to_string();
        let order_type_str = exit_intent.order_type.as_wire_str().to_string();
        tracing::info!(
            symbol = %symbol,
            entry_order_id = %event.order_id,
            exit_order_id = %exit_order_id,
            client_order_id = %exit_coid,
            order_class = %order_class_str,
            order_type = %order_type_str,
            take_profit = ?exit_intent.take_profit_price,
            stop_loss = ?exit_intent.stop_loss_price,
            "placed automatic resting exit order immediately upon entry fill"
        );

        Ok(ExitFillOutcome::ExitOrderPlaced {
            exit_order_id,
            client_order_id: exit_coid,
            order_class: order_class_str,
            order_type: order_type_str,
            take_profit_price: exit_intent.take_profit_price.map(|d| d.to_string()),
            stop_loss_price: exit_intent.stop_loss_price.map(|d| d.to_string()),
        })
    }

    /// Independent high-frequency post-order fill monitor pass (runs every 60s by default,
    /// decoupled from the slower AI cycle).
    ///
    /// Performs ZERO broker HTTP requests when no `PendingExitPlan` is awaiting an entry fill.
    pub async fn poll_pending_exit_plans(
        broker: &dyn Broker,
        state_store: &RuntimeStateStore,
        policy: &RiskPolicy,
    ) -> Result<Vec<(String, ExitFillOutcome)>, String> {
        if !policy.auto_place_exit_orders {
            return Ok(Vec::new());
        }
        let (state, _quarantined) = state_store.load_or_quarantine();
        let awaiting: Vec<PendingExitPlan> = state
            .pending_exit_plans
            .values()
            .filter(|p| p.status.needs_entry_fill_monitoring())
            .cloned()
            .collect();
        if awaiting.is_empty() {
            return Ok(Vec::new());
        }

        let mut outcomes = Vec::new();
        for plan in awaiting {
            let snap = match broker.get_order_status(&plan.entry_order_id).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::debug!(
                        entry_order_id = %plan.entry_order_id,
                        symbol = %plan.symbol,
                        error = %err,
                        "exit monitor get_order_status transient error"
                    );
                    continue;
                }
            };
            let st_lower = snap.status.trim().to_ascii_lowercase();
            if snap.filled_quantity.is_positive()
                && (st_lower == "filled"
                    || st_lower == "partially_filled"
                    || snap.is_terminal())
            {
                let fill_px = snap
                    .filled_avg_price
                    .or(plan.entry_price)
                    .unwrap_or(FixedDecimal::ZERO);
                if !fill_px.is_positive() {
                    continue;
                }
                // If an earlier partial fill was already protected at this exact filled_quantity
                // and the entry order is still open waiting for more shares, skip redundant calls.
                if plan.status == PendingExitPlanStatus::PartiallyProtected
                    && snap.filled_quantity <= plan.qty
                    && !snap.is_terminal()
                {
                    continue;
                }
                let effective_status = if snap.is_terminal() {
                    "filled".to_string()
                } else {
                    st_lower
                };
                let synthetic_fill_id = format!(
                    "monitor-{}-{}-{}",
                    plan.entry_order_id, snap.filled_quantity, effective_status
                );
                let ev = OrderFillCallbackEvent {
                    fill_id: synthetic_fill_id,
                    order_id: plan.entry_order_id.clone(),
                    client_order_id: plan.client_order_id.clone(),
                    parent_order_id: None,
                    plugin_id: broker.name().to_string(),
                    symbol: plan.symbol.clone(),
                    asset_type: match plan.asset_type {
                        AssetType::Option => "option".to_string(),
                        _ => "equity".to_string(),
                    },
                    side: plan.side.as_wire_str().to_ascii_lowercase(),
                    filled_qty: snap.filled_quantity.to_string(),
                    filled_avg_price: fill_px.to_string(),
                    order_status: effective_status,
                    order_class: if plan.bracket_attached_natively {
                        "bracket".to_string()
                    } else {
                        "simple".to_string()
                    },
                    has_active_child_legs: plan.bracket_attached_natively,
                    armed_exit_order_ids: Vec::new(),
                    occurred_at_utc: snap
                        .filled_at_utc
                        .unwrap_or_else(|| Utc::now().to_rfc3339()),
                };
                match Self::on_entry_fill(broker, state_store, policy, &ev).await {
                    Ok(outcome) => outcomes.push((plan.entry_order_id.clone(), outcome)),
                    Err(err) => {
                        tracing::warn!(
                            entry_order_id = %plan.entry_order_id,
                            symbol = %plan.symbol,
                            error = %err,
                            "exit monitor failed placing post-fill exit order"
                        );
                    }
                }
            } else if snap.is_terminal() && snap.filled_quantity.is_zero() {
                let oid = plan.entry_order_id.clone();
                let _ = state_store.update(|st| {
                    if let Some(p) = st.pending_exit_plans.get_mut(&oid) {
                        p.status = PendingExitPlanStatus::Canceled;
                        p.updated_at_utc = Utc::now().to_rfc3339();
                    }
                });
            }
        }
        Ok(outcomes)
    }

    /// Deterministic cycle-start reconciliation across open broker holdings:
    ///
    /// - If a holding is missing resting exit protection AND has a **recovered `PendingExitPlan`**
    ///   carrying explicit AI target/stop prices, immediately re-arms the exit using the AI's plan.
    /// - **CRITICAL BOTTOM LINE**: If a holding has NO active resting exit order AND NO recovered
    ///   `PendingExitPlan` (e.g. after local DB corruption/quarantine, wipe, or external trade),
    ///   NEVER blindly market-dump it and NEVER invent arbitrary exit prices! Instead return it in
    ///   `ReconcileExitsOutcome::unprotected_holdings` so `engine.rs` surfaces it prominently to
    ///   the AI trader in `CycleContext::unprotected_holdings` for an explicit AI decision!
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile_unprotected_positions(
        broker: &dyn Broker,
        state_store: &RuntimeStateStore,
        policy: &RiskPolicy,
        snapshot: &AccountSnapshot,
        open_orders: &[OpenOrder],
        market_session: Option<&MarketSessionContext>,
        dry_run: bool,
    ) -> ReconcileExitsOutcome {
        let mut outcome = ReconcileExitsOutcome::default();
        let (state, _quarantined) = state_store.load_or_quarantine();
        let market_closed = market_session.is_some_and(|ms| {
            matches!(
                ms.session,
                MarketSession::Closed | MarketSession::MaintenanceBreak
            )
        });
        let is_extended_hours = market_session.is_some_and(|ms| ms.is_extended_hours);
        let caps = if policy.auto_place_exit_orders && !dry_run && !market_closed {
            Some(broker.fetch_active_capabilities().await)
        } else {
            None
        };

        for pos in &snapshot.positions {
            if !pos.quantity.is_positive() {
                continue;
            }
            let sym = canonicalize_symbol(&pos.symbol);
            if sym.is_empty() {
                continue;
            }
            let covered_sell_qty: FixedDecimal = open_orders
                .iter()
                .filter(|o| {
                    symbols_equal(&o.symbol, &sym)
                        && o.side == OrderSide::Sell
                        && o.remaining_quantity.is_positive()
                })
                .fold(FixedDecimal::ZERO, |acc, o| {
                    acc.checked_add(o.remaining_quantity).unwrap_or(acc)
                });
            if covered_sell_qty >= pos.quantity {
                continue;
            }
            let uncovered_qty = pos
                .quantity
                .checked_sub(covered_sell_qty)
                .unwrap_or(FixedDecimal::ZERO);
            if !uncovered_qty.is_positive() {
                continue;
            }

            let existing_plan = state
                .pending_exit_plans
                .values()
                .filter(|p| {
                    symbols_equal(&p.symbol, &sym)
                        && !p.status.is_terminal()
                        && (p.take_profit_price.is_some() || p.stop_loss_price.is_some())
                })
                .max_by(|a, b| a.updated_at_utc.cmp(&b.updated_at_utc))
                .cloned();

            let pnl_pct = if pos.avg_cost.is_positive() && pos.mark_price.is_positive() {
                let pct = ((pos.mark_price.to_f64() - pos.avg_cost.to_f64())
                    / pos.avg_cost.to_f64())
                    * 100.0;
                format!("{pct:+.2}%")
            } else {
                "0.00%".to_string()
            };

            let Some(plan) = existing_plan else {
                // NO recovered AI plan -> NEVER blindly auto-sell or invent target prices!
                // Surface prominently to AI trader in CycleContext::unprotected_holdings!
                outcome.unprotected_holdings.push(UnprotectedHolding {
                    symbol: sym,
                    asset_type: pos.asset_type,
                    quantity: pos.quantity,
                    uncovered_quantity: uncovered_qty,
                    avg_cost: pos.avg_cost,
                    mark_price: pos.mark_price,
                    unrealized_pnl_pct: pnl_pct,
                    reason: "Live broker holding has NO active resting exit order and NO recovered local target plan (e.g. post-recovery or external position). AI trader MUST decide: attach resting target/stop via `order_adjustments` (order_id=null) OR close via `orders`.".to_string(),
                });
                continue;
            };

            if !policy.auto_place_exit_orders
                || dry_run
                || market_closed
                || (pos.asset_type == AssetType::Option && is_extended_hours)
            {
                outcome.unprotected_holdings.push(UnprotectedHolding {
                    symbol: sym,
                    asset_type: pos.asset_type,
                    quantity: pos.quantity,
                    uncovered_quantity: uncovered_qty,
                    avg_cost: pos.avg_cost,
                    mark_price: pos.mark_price,
                    unrealized_pnl_pct: pnl_pct,
                    reason: "Recovered AI exit plan deferred (session closed / dry_run / auto-exit paused); review target/stop or close.".to_string(),
                });
                continue;
            }

            let Some(ref caps_ref) = caps else {
                continue;
            };
            let entry_basis = if pos.avg_cost.is_positive() {
                pos.avg_cost
            } else if pos.mark_price.is_positive() {
                pos.mark_price
            } else {
                continue;
            };
            let exit_coid = deterministic_exit_client_order_id(
                &plan.entry_order_id,
                &format!("reconcile-{sym}-{uncovered_qty}"),
                caps_ref.max_client_order_id_len,
            );
            let rationale = format!(
                "Cycle-start failsafe exit order from recovered AI plan for {sym} ({uncovered_qty} uncovered)"
            );
            let Ok(exit_intent) = build_exit_order_intent(
                &sym,
                pos.asset_type,
                uncovered_qty,
                plan.take_profit_price,
                plan.stop_loss_price,
                plan.stop_loss_limit_price,
                caps_ref,
                is_extended_hours,
                exit_coid.clone(),
                rationale,
            ) else {
                continue;
            };
            match broker.submit_order(&exit_intent, Some(entry_basis)).await {
                Ok(OrderSubmission::Pending {
                    broker_order_ref, ..
                }) => {
                    tracing::info!(
                        symbol = %sym,
                        uncovered_qty = %uncovered_qty,
                        exit_order_id = %broker_order_ref,
                        "cycle failsafe re-armed missing resting exit from recovered AI plan"
                    );
                    let now = Utc::now().to_rfc3339();
                    let plan_key = plan.entry_order_id.clone();
                    let exit_id = broker_order_ref.clone();
                    let _ = state_store.update(|st| {
                        if let Some(p) = st.pending_exit_plans.get_mut(&plan_key) {
                            if !exit_id.is_empty() && !p.exit_order_ids.contains(&exit_id) {
                                p.exit_order_ids.push(exit_id);
                            }
                            p.status = PendingExitPlanStatus::ExitOrderPlaced;
                            p.updated_at_utc = now;
                        }
                    });
                    outcome.auto_armed_refs.push(broker_order_ref);
                }
                Ok(OrderSubmission::Filled(fill)) => {
                    outcome.auto_armed_refs.push(fill.broker_order_ref);
                }
                Err(err) => {
                    tracing::warn!(
                        symbol = %sym,
                        error = %err,
                        "cycle failsafe could not re-arm recovered AI exit plan; surfacing to AI"
                    );
                    outcome.unprotected_holdings.push(UnprotectedHolding {
                        symbol: sym,
                        asset_type: pos.asset_type,
                        quantity: pos.quantity,
                        uncovered_quantity: uncovered_qty,
                        avg_cost: pos.avg_cost,
                        mark_price: pos.mark_price,
                        unrealized_pnl_pct: pnl_pct,
                        reason: format!(
                            "Failed auto-re-arming recovered exit plan ({err}); AI trader MUST review and attach target/stop or close."
                        ),
                    });
                }
            }
        }
        outcome
    }
}

const MAX_CALLBACK_BODY_BYTES: usize = 64 * 1024;

/// Shared dependencies for handling authenticated `POST /v1/callbacks/order-filled` requests
/// in both the embedded Web UI server (`src/ui/mod.rs`) and standalone `--no-ui --callback-bind`.
pub struct FillCallbackHandlerContext {
    pub broker: Arc<dyn Broker>,
    pub state_store: RuntimeStateStore,
    pub policy: RiskPolicy,
    pub secret_store: SecretStore,
    /// Optional daemon run-now notifier awakened when a filled holding has no stored AI target plan.
    pub priority_review_notify: Option<Arc<Notify>>,
}

fn json_http_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let payload = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(payload)))
        .expect("static HTTP response")
}

/// Strictly authenticated HTTP handler for `POST /v1/callbacks/order-filled` (shared between
/// `src/ui/mod.rs` and standalone `--no-ui --callback-bind`).
///
/// Enforces:
/// - `X-Gateway-Timestamp` within 300s skew
/// - Constant-time HMAC-SHA256 `X-Gateway-Signature` using `TRADE_GATEWAY_AUTH_TOKEN`
/// - `401 Unauthorized` fail-closed on missing/invalid/expired signature or unconfigured secret
pub async fn handle_order_filled_http_request(
    req: Request<Incoming>,
    ctx: Arc<FillCallbackHandlerContext>,
) -> Response<Full<Bytes>> {
    let ts_hdr = req
        .headers()
        .get(HEADER_GATEWAY_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let sig_hdr = req
        .headers()
        .get(HEADER_GATEWAY_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body_bytes = match Limited::new(req.into_body(), MAX_CALLBACK_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_http_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": "callback body exceeds 64 KiB limit" }),
            );
        }
    };

    let Some(secret) = resolve_gateway_callback_secret(&ctx.secret_store) else {
        return json_http_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "gateway callback signing secret is not configured" }),
        );
    };

    if let Err(reason) = verify_gateway_callback_signature(
        &secret,
        ts_hdr.as_deref(),
        sig_hdr.as_deref(),
        &body_bytes,
        Utc::now().timestamp(),
    ) {
        return json_http_response(StatusCode::UNAUTHORIZED, json!({ "error": reason }));
    }

    let event: OrderFillCallbackEvent = match serde_json::from_slice(&body_bytes) {
        Ok(ev) => ev,
        Err(err) => {
            return json_http_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("invalid OrderFillCallbackEvent JSON: {err}") }),
            );
        }
    };

    match ExitOrderManager::on_entry_fill(
        ctx.broker.as_ref(),
        &ctx.state_store,
        &ctx.policy,
        &event,
    )
    .await
    {
        Ok(outcome) => {
            notify_priority_review_if_unprotected(ctx.priority_review_notify.as_ref(), &outcome);
            json_http_response(
                StatusCode::OK,
                json!({ "ok": true, "outcome": outcome }),
            )
        }
        Err(err) => json_http_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": err }),
        ),
    }
}

/// Spawn a lightweight standalone HTTP listener for headless `--no-ui --callback-bind` daemons,
/// serving ONLY `GET /healthz` and HMAC-authenticated `POST /v1/callbacks/order-filled`.
pub async fn spawn_callback_listener(
    bind_addr: &str,
    ctx: Arc<FillCallbackHandlerContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding callback listener on `{bind_addr}`: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed inspecting callback listener addr: {e}"))?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else {
                        continue;
                    };
                    let io = TokioIo::new(stream);
                    let handler_ctx = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let c = Arc::clone(&handler_ctx);
                            async move {
                                let resp = match (req.method(), req.uri().path()) {
                                    (&Method::GET, "/healthz") => {
                                        json_http_response(StatusCode::OK, json!({ "ok": true }))
                                    }
                                    (&Method::POST, "/v1/callbacks/order-filled") => {
                                        handle_order_filled_http_request(req, c).await
                                    }
                                    _ => json_http_response(
                                        StatusCode::NOT_FOUND,
                                        json!({ "error": "not found" }),
                                    ),
                                };
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok((local_addr, handle))
}

/// Spawn the independent high-frequency post-order fill monitor loop (default every 60s, decoupled
/// from the 15-min/60-min AI decision cycle). Makes zero broker calls when no entry plans are awaiting.
pub fn spawn_exit_monitor_task(
    broker: Arc<dyn Broker>,
    state_store: RuntimeStateStore,
    policy: RiskPolicy,
    interval_secs: u64,
    priority_review_notify: Option<Arc<Notify>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let poll_every = Duration::from_secs(interval_secs.max(5));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first tick so startup registration finishes first.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    match ExitOrderManager::poll_pending_exit_plans(
                        broker.as_ref(),
                        &state_store,
                        &policy,
                    ).await {
                        Ok(outcomes) => {
                            for (_, outcome) in &outcomes {
                                notify_priority_review_if_unprotected(
                                    priority_review_notify.as_ref(),
                                    outcome,
                                );
                            }
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "background exit fill monitor poll skipped");
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_verification_enforces_signature_and_300s_skew_window() {
        let secret = "shared-gateway-secret-0123456789";
        let body = br#"{"fill_id":"f-1","order_id":"o-1"}"#;
        let now = 1_765_000_000;
        let sig = sign_gateway_callback_payload(secret, now - 10, body);
        assert!(verify_gateway_callback_signature(
            secret,
            Some(&(now - 10).to_string()),
            Some(&sig),
            body,
            now
        )
        .is_ok());

        // Expired (>300s skew) -> rejected
        let old_sig = sign_gateway_callback_payload(secret, now - 301, body);
        assert!(verify_gateway_callback_signature(
            secret,
            Some(&(now - 301).to_string()),
            Some(&old_sig),
            body,
            now
        )
        .is_err());

        // Tampered body -> rejected
        assert!(verify_gateway_callback_signature(
            secret,
            Some(&(now - 10).to_string()),
            Some(&sig),
            b"{}",
            now
        )
        .is_err());

        // Wrong secret -> rejected
        assert!(verify_gateway_callback_signature(
            "wrong-secret-0123456789",
            Some(&(now - 10).to_string()),
            Some(&sig),
            body,
            now
        )
        .is_err());
    }

    #[test]
    fn deterministic_exit_client_order_id_respects_max_len_and_stays_idempotent() {
        let short = deterministic_exit_client_order_id("ord-1", "fill-2", 64);
        assert_eq!(short, "exit_ord-1_fill-2");

        let long_a = deterministic_exit_client_order_id(
            "very-long-broker-entry-order-id-1234567890abcdef",
            "very-long-broker-execution-fill-id-fedcba0987654321",
            48,
        );
        let long_b = deterministic_exit_client_order_id(
            "very-long-broker-entry-order-id-1234567890abcdef",
            "very-long-broker-execution-fill-id-fedcba0987654321",
            48,
        );
        assert_eq!(long_a, long_b);
        assert!(long_a.len() <= 48);
        assert!(long_a.starts_with("exit_"));
    }
}
