//! Thin Protobuf-first External Trade API Gateway broker adapter (`broker = "trade_gateway"`).
//!
//! Speaks wire-exact binary Protobuf (`Content-Type: application/x-protobuf` /
//! `Accept: application/x-protobuf` via `prost`, matching
//! `quantvibe.trade_gateway.v1` tag-for-tag with fixed-point `DecimalValue`
//! `int64 units` + `int32 nanos`) cleanly with `quantvibe-trade-gateway` and
//! edge/Cloudflare Worker Protobuf broker plugins. Users get Alpaca, Robinhood,
//! IBKR, or custom broker plugins without duplicating broker logic or storing
//! broker API keys inside `quant-agent`.

use crate::broker::alpaca::{
    compute_chronological_realized_pnl, is_agent_owned_client_order_id, parse_alpaca_decimal,
    parse_occ_option_symbol, parse_occ_option_symbol_full, resolve_alpaca_endpoint,
};
use crate::broker::{
    AssetSpec, Broker, BrokerError, BrokerFill, DailyOrderStats, GatewayRiskClamp, LiveQuote,
    MarketClock, OpenOrder, OrderStatusSnapshot, OrderSubmission,
};
use crate::config::ExecutionEnv;
use crate::decimal::{DecimalValue as FixedDecimalWire, FixedDecimal};
use crate::dlp::redact_secrets;
use crate::permission::{
    infer_us_market_session_with_mode, resolve_effective_schedule_mode, MarketSession, ScheduleMode,
};
use crate::quantvibe_client::{
    is_docker_internal_host, is_loopback_host, is_rfc1918_or_ula,
};
use crate::risk::{
    AccountSnapshot, AssetType, OrderIntent, OrderSide, OrderType, PositionIntentKind,
    PositionSnapshot,
};
use crate::symbols::{canonicalize_symbol, to_alpaca_symbol};
use async_trait::async_trait;
use chrono::Utc;
use prost::Message;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER,
};
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::Mutex;
use url::{Host, Url};

pub const PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";
const MAX_SYNCED_FILL_CACHE: usize = 2_000;
const DEFAULT_MAX_RETRIES: usize = 3;
const DEFAULT_INITIAL_BACKOFF_MS: u64 = 250;
const MAX_BACKOFF_MS: u64 = 5_000;

/// Wire-exact `quantvibe.trade_gateway.v1` Protobuf messages matching
/// `proto/quantvibe/trade_gateway/v1/trade_gateway.proto` tag-for-tag.
pub mod pb {
    use prost::{Enumeration, Message};
    use std::collections::HashMap;

    #[derive(Clone, Copy, PartialEq, Eq, Message)]
    pub struct DecimalValue {
        #[prost(int64, tag = "1")]
        pub units: i64,
        #[prost(int32, tag = "2")]
        pub nanos: i32,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum ExecutionEnvironment {
        Unspecified = 0,
        Paper = 1,
        Live = 2,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum AssetClass {
        Unspecified = 0,
        UsEquity = 1,
        UsOption = 2,
        Crypto = 3,
        Other = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum OrderSide {
        Unspecified = 0,
        Buy = 1,
        Sell = 2,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum OrderType {
        Unspecified = 0,
        Market = 1,
        Limit = 2,
        Stop = 3,
        StopLimit = 4,
        TrailingStop = 5,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum OrderClass {
        Unspecified = 0,
        Simple = 1,
        Bracket = 2,
        Oco = 3,
        Oto = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum TimeInForce {
        Unspecified = 0,
        Day = 1,
        Gtc = 2,
        Opg = 3,
        Cls = 4,
        Ioc = 5,
        Fok = 6,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum PositionIntent {
        Unspecified = 0,
        BuyToOpen = 1,
        BuyToClose = 2,
        SellToOpen = 3,
        SellToClose = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Enumeration)]
    #[repr(i32)]
    pub enum OrderStatus {
        Unspecified = 0,
        New = 1,
        Submitted = 2,
        PartiallyFilled = 3,
        Filled = 4,
        Canceled = 5,
        Expired = 6,
        Rejected = 7,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct HealthStatus {
        #[prost(bool, tag = "1")]
        pub ok: bool,
        #[prost(string, tag = "2")]
        pub plugin_id: String,
        #[prost(enumeration = "ExecutionEnvironment", tag = "3")]
        pub environment: i32,
        #[prost(string, tag = "4")]
        pub message: String,
        #[prost(uint64, optional, tag = "5")]
        pub latency_ms: Option<u64>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct Account {
        #[prost(string, tag = "1")]
        pub plugin_id: String,
        #[prost(enumeration = "ExecutionEnvironment", tag = "2")]
        pub environment: i32,
        #[prost(string, tag = "3")]
        pub account_id: String,
        #[prost(string, tag = "4")]
        pub account_label: String,
        #[prost(string, tag = "5")]
        pub status: String,
        #[prost(string, tag = "6")]
        pub currency: String,
        #[prost(message, optional, tag = "7")]
        pub cash: Option<DecimalValue>,
        #[prost(message, optional, tag = "8")]
        pub buying_power: Option<DecimalValue>,
        #[prost(message, optional, tag = "9")]
        pub equity: Option<DecimalValue>,
        #[prost(message, optional, tag = "10")]
        pub non_marginable_buying_power: Option<DecimalValue>,
        #[prost(message, optional, tag = "11")]
        pub last_equity: Option<DecimalValue>,
        #[prost(uint32, tag = "12")]
        pub options_trading_level: u32,
        #[prost(bool, tag = "13")]
        pub shorting_enabled: bool,
        #[prost(bool, tag = "14")]
        pub trading_blocked: bool,
        #[prost(bool, tag = "15")]
        pub account_blocked: bool,
        #[prost(bool, tag = "16")]
        pub trade_suspended_by_user: bool,
        #[prost(bool, tag = "17")]
        pub pattern_day_trader: bool,
        #[prost(uint32, tag = "18")]
        pub daytrade_count: u32,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct Position {
        #[prost(string, tag = "1")]
        pub symbol: String,
        #[prost(string, tag = "2")]
        pub broker_symbol: String,
        #[prost(enumeration = "AssetClass", tag = "3")]
        pub asset_class: i32,
        #[prost(string, tag = "4")]
        pub asset_class_other: String,
        #[prost(message, optional, tag = "5")]
        pub qty: Option<DecimalValue>,
        #[prost(message, optional, tag = "6")]
        pub avg_entry_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "7")]
        pub current_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "8")]
        pub market_value: Option<DecimalValue>,
        #[prost(message, optional, tag = "9")]
        pub unrealized_pl: Option<DecimalValue>,
        #[prost(message, optional, tag = "10")]
        pub cost_basis: Option<DecimalValue>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct ListPositionsResponse {
        #[prost(message, repeated, tag = "1")]
        pub positions: Vec<Position>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct TakeProfitSpec {
        #[prost(message, optional, tag = "1")]
        pub limit_price: Option<DecimalValue>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct StopLossSpec {
        #[prost(message, optional, tag = "1")]
        pub stop_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "2")]
        pub limit_price: Option<DecimalValue>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct Order {
        #[prost(string, tag = "1")]
        pub id: String,
        #[prost(string, tag = "2")]
        pub client_order_id: String,
        #[prost(string, tag = "3")]
        pub plugin_id: String,
        #[prost(string, tag = "4")]
        pub symbol: String,
        #[prost(string, tag = "5")]
        pub broker_symbol: String,
        #[prost(enumeration = "AssetClass", tag = "6")]
        pub asset_class: i32,
        #[prost(string, tag = "7")]
        pub asset_class_other: String,
        #[prost(enumeration = "OrderSide", tag = "8")]
        pub side: i32,
        #[prost(enumeration = "OrderType", tag = "9")]
        pub order_type: i32,
        #[prost(enumeration = "OrderClass", tag = "10")]
        pub order_class: i32,
        #[prost(enumeration = "TimeInForce", tag = "11")]
        pub time_in_force: i32,
        #[prost(message, optional, tag = "12")]
        pub qty: Option<DecimalValue>,
        #[prost(message, optional, tag = "13")]
        pub notional: Option<DecimalValue>,
        #[prost(message, optional, tag = "14")]
        pub filled_qty: Option<DecimalValue>,
        #[prost(message, optional, tag = "15")]
        pub filled_avg_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "16")]
        pub limit_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "17")]
        pub stop_price: Option<DecimalValue>,
        #[prost(bool, tag = "18")]
        pub extended_hours: bool,
        #[prost(enumeration = "OrderStatus", tag = "19")]
        pub status: i32,
        #[prost(string, tag = "20")]
        pub raw_status: String,
        #[prost(enumeration = "PositionIntent", tag = "21")]
        pub position_intent: i32,
        #[prost(string, tag = "22")]
        pub submitted_at_utc: String,
        #[prost(string, tag = "23")]
        pub filled_at_utc: String,
        #[prost(string, tag = "24")]
        pub parent_order_id: String,
        #[prost(message, repeated, tag = "25")]
        pub legs: Vec<Order>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct ListOrdersResponse {
        #[prost(message, repeated, tag = "1")]
        pub orders: Vec<Order>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct Fill {
        #[prost(string, tag = "1")]
        pub id: String,
        #[prost(string, tag = "2")]
        pub order_id: String,
        #[prost(string, tag = "3")]
        pub client_order_id: String,
        #[prost(string, tag = "4")]
        pub plugin_id: String,
        #[prost(string, tag = "5")]
        pub symbol: String,
        #[prost(string, tag = "6")]
        pub broker_symbol: String,
        #[prost(enumeration = "OrderSide", tag = "7")]
        pub side: i32,
        #[prost(message, optional, tag = "8")]
        pub qty: Option<DecimalValue>,
        #[prost(message, optional, tag = "9")]
        pub price: Option<DecimalValue>,
        #[prost(string, tag = "10")]
        pub executed_at_utc: String,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct ListFillsResponse {
        #[prost(message, repeated, tag = "1")]
        pub fills: Vec<Fill>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct Asset {
        #[prost(string, tag = "1")]
        pub symbol: String,
        #[prost(string, tag = "2")]
        pub broker_symbol: String,
        #[prost(enumeration = "AssetClass", tag = "3")]
        pub asset_class: i32,
        #[prost(string, tag = "4")]
        pub asset_class_other: String,
        #[prost(string, tag = "5")]
        pub name: String,
        #[prost(string, tag = "6")]
        pub exchange: String,
        #[prost(string, tag = "7")]
        pub status: String,
        #[prost(bool, tag = "8")]
        pub tradable: bool,
        #[prost(bool, tag = "9")]
        pub marginable: bool,
        #[prost(bool, tag = "10")]
        pub shortable: bool,
        #[prost(bool, tag = "11")]
        pub easy_to_borrow: bool,
        #[prost(bool, tag = "12")]
        pub fractionable: bool,
        #[prost(bool, tag = "13")]
        pub overnight_tradable: bool,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct SubmitOrderRequest {
        #[prost(string, tag = "1")]
        pub plugin_id: String,
        #[prost(string, tag = "2")]
        pub symbol: String,
        #[prost(enumeration = "AssetClass", tag = "3")]
        pub asset_class: i32,
        #[prost(enumeration = "OrderSide", tag = "4")]
        pub side: i32,
        #[prost(enumeration = "OrderType", tag = "5")]
        pub order_type: i32,
        #[prost(enumeration = "OrderClass", tag = "6")]
        pub order_class: i32,
        #[prost(enumeration = "TimeInForce", tag = "7")]
        pub time_in_force: i32,
        #[prost(message, optional, tag = "8")]
        pub qty: Option<DecimalValue>,
        #[prost(message, optional, tag = "9")]
        pub notional: Option<DecimalValue>,
        #[prost(message, optional, tag = "10")]
        pub limit_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "11")]
        pub stop_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "12")]
        pub trail_percent: Option<DecimalValue>,
        #[prost(message, optional, tag = "13")]
        pub trail_price: Option<DecimalValue>,
        #[prost(bool, tag = "14")]
        pub extended_hours: bool,
        #[prost(string, tag = "15")]
        pub client_order_id: String,
        #[prost(enumeration = "PositionIntent", tag = "16")]
        pub position_intent: i32,
        #[prost(message, optional, tag = "17")]
        pub take_profit: Option<TakeProfitSpec>,
        #[prost(message, optional, tag = "18")]
        pub stop_loss: Option<StopLossSpec>,
        #[prost(message, optional, tag = "19")]
        pub reference_price: Option<DecimalValue>,
        #[prost(map = "string, string", tag = "20")]
        pub extra: HashMap<String, String>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct ReplaceOrderRequest {
        #[prost(string, tag = "1")]
        pub order_id: String,
        #[prost(string, tag = "2")]
        pub plugin_id: String,
        #[prost(message, optional, tag = "3")]
        pub qty: Option<DecimalValue>,
        #[prost(enumeration = "TimeInForce", tag = "4")]
        pub time_in_force: i32,
        #[prost(message, optional, tag = "5")]
        pub limit_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "6")]
        pub stop_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "7")]
        pub trail: Option<DecimalValue>,
        #[prost(string, tag = "8")]
        pub client_order_id: String,
        #[prost(message, optional, tag = "9")]
        pub stop_limit_price: Option<DecimalValue>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct CancelOrderResponse {
        #[prost(bool, tag = "1")]
        pub canceled: bool,
        #[prost(string, tag = "2")]
        pub order_id: String,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct GatewayRpcError {
        #[prost(string, tag = "1")]
        pub error_code: String,
        #[prost(uint32, tag = "2")]
        pub http_status: u32,
        #[prost(string, tag = "3")]
        pub message: String,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct UserTradingPreferences {
        #[prost(string, repeated, tag = "1")]
        pub allowed_symbols: Vec<String>,
        #[prost(string, repeated, tag = "2")]
        pub blocked_symbols: Vec<String>,
        #[prost(bool, tag = "3")]
        pub allow_equities: bool,
        #[prost(bool, tag = "4")]
        pub allow_options: bool,
        #[prost(bool, tag = "5")]
        pub allow_short_equity: bool,
        #[prost(bool, tag = "6")]
        pub allow_extended_hours: bool,
        #[prost(bool, tag = "7")]
        pub allow_fractional_shares: bool,
        #[prost(bool, tag = "8")]
        pub allow_naked_short_calls: bool,
        #[prost(message, optional, tag = "9")]
        pub max_order_notional: Option<DecimalValue>,
        #[prost(message, optional, tag = "10")]
        pub max_single_position_pct: Option<DecimalValue>,
        #[prost(message, optional, tag = "11")]
        pub max_daily_loss: Option<DecimalValue>,
        #[prost(message, optional, tag = "12")]
        pub max_drawdown_pct: Option<DecimalValue>,
        #[prost(uint32, tag = "13")]
        pub max_orders_per_day: u32,
        #[prost(bool, tag = "14")]
        pub require_approval: bool,
        #[prost(message, optional, tag = "15")]
        pub approval_threshold_usd: Option<DecimalValue>,
        #[prost(string, tag = "16")]
        pub updated_at_utc: String,
        #[prost(bool, optional, tag = "17")]
        pub require_bracket_on_entry: Option<bool>,
        #[prost(string, optional, tag = "18")]
        pub wash_sale_policy: Option<String>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct TradeAlert {
        #[prost(string, tag = "1")]
        pub alert_id: String,
        #[prost(string, tag = "2")]
        pub kind: String,
        #[prost(string, tag = "3")]
        pub plugin_id: String,
        #[prost(enumeration = "ExecutionEnvironment", tag = "4")]
        pub environment: i32,
        #[prost(string, tag = "5")]
        pub symbol: String,
        #[prost(string, tag = "6")]
        pub client_order_id: String,
        #[prost(string, tag = "7")]
        pub broker_order_id: String,
        #[prost(message, optional, tag = "8")]
        pub notional: Option<DecimalValue>,
        #[prost(string, tag = "9")]
        pub detail: String,
        #[prost(string, tag = "10")]
        pub occurred_at_utc: String,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct ListTradeAlertsResponse {
        #[prost(message, repeated, tag = "1")]
        pub alerts: Vec<TradeAlert>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct PendingApprovalOrder {
        #[prost(string, tag = "1")]
        pub approval_id: String,
        #[prost(string, tag = "2")]
        pub plugin_id: String,
        #[prost(enumeration = "ExecutionEnvironment", tag = "3")]
        pub environment: i32,
        #[prost(string, tag = "4")]
        pub canonical_symbol: String,
        #[prost(message, optional, tag = "5")]
        pub estimated_notional: Option<DecimalValue>,
        #[prost(string, tag = "6")]
        pub reason: String,
        #[prost(string, tag = "7")]
        pub status: String,
        #[prost(string, tag = "8")]
        pub created_at_utc: String,
        #[prost(string, tag = "9")]
        pub resolved_at_utc: String,
        #[prost(string, tag = "10")]
        pub resolution_note: String,
        #[prost(string, tag = "11")]
        pub broker_order_id: String,
        #[prost(message, optional, tag = "12")]
        pub request: Option<SubmitOrderRequest>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct ListApprovalsResponse {
        #[prost(message, repeated, tag = "1")]
        pub approvals: Vec<PendingApprovalOrder>,
    }

    /// Optional extension endpoints for edge/custom gateways implementing `/v1/clock` or `/v1/quotes/latest`.
    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct MarketClockProto {
        #[prost(string, tag = "1")]
        pub timestamp_utc: String,
        #[prost(bool, tag = "2")]
        pub is_open: bool,
        #[prost(string, tag = "3")]
        pub next_open_utc: String,
        #[prost(string, tag = "4")]
        pub next_close_utc: String,
        #[prost(string, tag = "5")]
        pub session_phase: String,
        #[prost(bool, tag = "6")]
        pub can_trade_equities: bool,
        #[prost(bool, tag = "7")]
        pub can_trade_options: bool,
        #[prost(bool, tag = "8")]
        pub is_extended_hours: bool,
        #[prost(string, tag = "9")]
        pub schedule_mode: String,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct QuoteProto {
        #[prost(string, tag = "1")]
        pub symbol: String,
        #[prost(message, optional, tag = "2")]
        pub bid_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "3")]
        pub ask_price: Option<DecimalValue>,
        #[prost(message, optional, tag = "4")]
        pub last_price: Option<DecimalValue>,
        #[prost(string, tag = "5")]
        pub timestamp_utc: String,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct QuotesResponse {
        #[prost(message, repeated, tag = "1")]
        pub quotes: Vec<QuoteProto>,
    }
}

/// Non-secret read-only view of gateway-enforced User Trading Preferences (`GET /v1/preferences`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayPreferencesView {
    pub allowed_symbols: Vec<String>,
    pub blocked_symbols: Vec<String>,
    pub allow_equities: bool,
    pub allow_options: bool,
    pub allow_short_equity: bool,
    pub allow_extended_hours: bool,
    pub allow_fractional_shares: bool,
    pub allow_naked_short_calls: bool,
    pub max_order_notional: f64,
    pub max_single_position_pct: f64,
    pub max_daily_loss: f64,
    pub max_drawdown_pct: f64,
    pub max_orders_per_day: u32,
    pub require_approval: bool,
    pub approval_threshold_usd: Option<f64>,
    pub require_bracket_on_entry: bool,
    #[serde(default)]
    pub wash_sale_policy: crate::wash_sale::WashSalePolicy,
    pub updated_at_utc: String,
}

/// Secret-redacted read-only view of a gateway Trade Alert (`GET /v1/alerts`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayAlertView {
    pub alert_id: String,
    pub kind: String,
    pub plugin_id: String,
    pub environment: String,
    pub symbol: Option<String>,
    pub client_order_id: Option<String>,
    pub broker_order_id: Option<String>,
    pub notional: Option<f64>,
    pub detail: String,
    pub occurred_at_utc: String,
}

/// Read-only view of a gateway Stage B Pending Approval (`GET /v1/approvals`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayApprovalView {
    pub approval_id: String,
    pub plugin_id: String,
    pub environment: String,
    pub canonical_symbol: String,
    pub estimated_notional: Option<f64>,
    pub reason: String,
    pub status: String,
    pub created_at_utc: String,
}

fn fixed_to_pb_decimal(d: FixedDecimal) -> Result<pb::DecimalValue, BrokerError> {
    let w = FixedDecimalWire::from_fixed(d)?;
    Ok(pb::DecimalValue {
        units: w.units,
        nanos: w.nanos,
    })
}

fn pb_decimal_to_fixed(opt: Option<pb::DecimalValue>) -> Result<FixedDecimal, BrokerError> {
    let Some(v) = opt else {
        return Ok(FixedDecimal::ZERO);
    };
    let w = FixedDecimalWire::new(v.units, v.nanos)?;
    Ok(w.to_fixed()?)
}

fn opt_pb_decimal_to_fixed(
    opt: Option<pb::DecimalValue>,
) -> Result<Option<FixedDecimal>, BrokerError> {
    match opt {
        None => Ok(None),
        Some(v) => Ok(Some(FixedDecimalWire::new(v.units, v.nanos)?.to_fixed()?)),
    }
}

fn opt_pos_pb_decimal(
    opt: Option<pb::DecimalValue>,
) -> Result<Option<FixedDecimal>, BrokerError> {
    Ok(opt_pb_decimal_to_fixed(opt)?.filter(|d| d.is_positive()))
}

fn env_enum_str(raw: i32) -> &'static str {
    match pb::ExecutionEnvironment::try_from(raw) {
        Ok(pb::ExecutionEnvironment::Live) => "live",
        Ok(pb::ExecutionEnvironment::Paper) => "paper",
        _ => "unspecified",
    }
}

fn env_str_to_pb(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "live" | "execution_environment_live" => pb::ExecutionEnvironment::Live as i32,
        "paper" | "execution_environment_paper" => pb::ExecutionEnvironment::Paper as i32,
        _ => pb::ExecutionEnvironment::Unspecified as i32,
    }
}

fn asset_class_to_domain(raw: i32, other: &str) -> AssetType {
    match pb::AssetClass::try_from(raw) {
        Ok(pb::AssetClass::UsOption) => AssetType::Option,
        Ok(pb::AssetClass::Other) if other.trim().eq_ignore_ascii_case("etf") => AssetType::Etf,
        _ => AssetType::Equity,
    }
}

fn asset_class_to_str(raw: i32, other: &str) -> String {
    match pb::AssetClass::try_from(raw) {
        Ok(pb::AssetClass::UsEquity) => "us_equity".to_string(),
        Ok(pb::AssetClass::UsOption) => "us_option".to_string(),
        Ok(pb::AssetClass::Crypto) => "crypto".to_string(),
        Ok(pb::AssetClass::Other) if !other.trim().is_empty() => other.trim().to_string(),
        _ => "us_equity".to_string(),
    }
}

fn asset_class_str_to_pb(raw: &str) -> (i32, String) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "us_option" | "option" | "options" => (pb::AssetClass::UsOption as i32, String::new()),
        "crypto" => (pb::AssetClass::Crypto as i32, String::new()),
        "" | "us_equity" | "equity" | "stock" => (pb::AssetClass::UsEquity as i32, String::new()),
        other => (pb::AssetClass::Other as i32, other.to_string()),
    }
}

fn side_to_pb(side: OrderSide) -> i32 {
    match side {
        OrderSide::Buy => pb::OrderSide::Buy as i32,
        OrderSide::Sell => pb::OrderSide::Sell as i32,
    }
}

fn side_from_pb(raw: i32) -> Option<OrderSide> {
    match pb::OrderSide::try_from(raw) {
        Ok(pb::OrderSide::Buy) => Some(OrderSide::Buy),
        Ok(pb::OrderSide::Sell) => Some(OrderSide::Sell),
        _ => None,
    }
}

fn side_str_to_pb(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "buy" | "buy_to_open" | "buy_to_close" | "buy_to_cover" => pb::OrderSide::Buy as i32,
        "sell" | "sell_to_open" | "sell_to_close" | "sell_short" => pb::OrderSide::Sell as i32,
        _ => pb::OrderSide::Unspecified as i32,
    }
}

fn order_type_to_pb(ot: OrderType) -> i32 {
    match ot {
        OrderType::Market => pb::OrderType::Market as i32,
        OrderType::Limit => pb::OrderType::Limit as i32,
        OrderType::Stop => pb::OrderType::Stop as i32,
        OrderType::StopLimit => pb::OrderType::StopLimit as i32,
    }
}

fn order_type_from_pb(raw: i32) -> OrderType {
    match pb::OrderType::try_from(raw) {
        Ok(pb::OrderType::Market) => OrderType::Market,
        Ok(pb::OrderType::Limit) => OrderType::Limit,
        Ok(pb::OrderType::Stop) | Ok(pb::OrderType::TrailingStop) => OrderType::Stop,
        Ok(pb::OrderType::StopLimit) => OrderType::StopLimit,
        _ => OrderType::Limit,
    }
}

fn order_type_str_to_pb(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "market" => pb::OrderType::Market as i32,
        "limit" => pb::OrderType::Limit as i32,
        "stop" | "stop_market" => pb::OrderType::Stop as i32,
        "stop_limit" | "stop-limit" => pb::OrderType::StopLimit as i32,
        "trailing_stop" => pb::OrderType::TrailingStop as i32,
        _ => pb::OrderType::Unspecified as i32,
    }
}

fn order_class_to_str(raw: i32) -> Option<String> {
    match pb::OrderClass::try_from(raw) {
        Ok(pb::OrderClass::Simple) => Some("simple".to_string()),
        Ok(pb::OrderClass::Bracket) => Some("bracket".to_string()),
        Ok(pb::OrderClass::Oco) => Some("oco".to_string()),
        Ok(pb::OrderClass::Oto) => Some("oto".to_string()),
        _ => None,
    }
}

fn order_class_str_to_pb(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "simple" => pb::OrderClass::Simple as i32,
        "bracket" => pb::OrderClass::Bracket as i32,
        "oco" => pb::OrderClass::Oco as i32,
        "oto" => pb::OrderClass::Oto as i32,
        _ => pb::OrderClass::Simple as i32,
    }
}

fn tif_str_to_pb(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "day" => pb::TimeInForce::Day as i32,
        "gtc" => pb::TimeInForce::Gtc as i32,
        "opg" => pb::TimeInForce::Opg as i32,
        "cls" => pb::TimeInForce::Cls as i32,
        "ioc" => pb::TimeInForce::Ioc as i32,
        "fok" => pb::TimeInForce::Fok as i32,
        _ => pb::TimeInForce::Unspecified as i32,
    }
}

fn tif_to_str(raw: i32) -> Option<String> {
    match pb::TimeInForce::try_from(raw) {
        Ok(pb::TimeInForce::Day) => Some("day".to_string()),
        Ok(pb::TimeInForce::Gtc) => Some("gtc".to_string()),
        Ok(pb::TimeInForce::Opg) => Some("opg".to_string()),
        Ok(pb::TimeInForce::Cls) => Some("cls".to_string()),
        Ok(pb::TimeInForce::Ioc) => Some("ioc".to_string()),
        Ok(pb::TimeInForce::Fok) => Some("fok".to_string()),
        _ => None,
    }
}

fn position_intent_to_pb(pi: Option<PositionIntentKind>) -> i32 {
    match pi {
        Some(PositionIntentKind::BuyToOpen) => pb::PositionIntent::BuyToOpen as i32,
        Some(PositionIntentKind::BuyToClose) => pb::PositionIntent::BuyToClose as i32,
        Some(PositionIntentKind::SellToOpen) => pb::PositionIntent::SellToOpen as i32,
        Some(PositionIntentKind::SellToClose) => pb::PositionIntent::SellToClose as i32,
        None => pb::PositionIntent::Unspecified as i32,
    }
}

fn order_status_to_str(raw: i32, raw_status: &str) -> String {
    match pb::OrderStatus::try_from(raw) {
        Ok(pb::OrderStatus::New) => "new".to_string(),
        Ok(pb::OrderStatus::Submitted) => "submitted".to_string(),
        Ok(pb::OrderStatus::PartiallyFilled) => "partially_filled".to_string(),
        Ok(pb::OrderStatus::Filled) => "filled".to_string(),
        Ok(pb::OrderStatus::Canceled) => "canceled".to_string(),
        Ok(pb::OrderStatus::Expired) => "expired".to_string(),
        Ok(pb::OrderStatus::Rejected) => "rejected".to_string(),
        _ if !raw_status.trim().is_empty() => raw_status.trim().to_ascii_lowercase(),
        _ => "submitted".to_string(),
    }
}

fn order_status_str_to_pb(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "new" | "accepted" => pb::OrderStatus::New as i32,
        "submitted" | "pending_new" | "pending" => pb::OrderStatus::Submitted as i32,
        "partially_filled" => pb::OrderStatus::PartiallyFilled as i32,
        "filled" => pb::OrderStatus::Filled as i32,
        "canceled" | "cancelled" => pb::OrderStatus::Canceled as i32,
        "expired" | "done_for_day" => pb::OrderStatus::Expired as i32,
        "rejected" | "suspended" => pb::OrderStatus::Rejected as i32,
        _ => pb::OrderStatus::Unspecified as i32,
    }
}

/// Strict SSRF & URL hygiene check for `trade_gateway_url`:
/// - Rejects embedded userinfo (`@`), query/fragment, trailing dot, and cloud metadata IPs.
/// - Permits `https://` for any non-metadata host (including Cloudflare Workers endpoints!).
/// - Permits `http://` ONLY for loopback, RFC1918/ULA private LAN, or single-label Docker
///   Compose service hostnames (e.g. `http://quantvibe-trade-gateway:8788`).
pub fn validate_trade_gateway_url(raw_url: &str) -> Result<Url, BrokerError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(BrokerError::MissingCredentials(
            "trade_gateway_url (or TRADE_GATEWAY_URL) is required when broker=trade_gateway".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        BrokerError::LiveSafetyGateBlocked(format!(
            "malformed trade_gateway_url: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "trade_gateway_url must not contain embedded userinfo credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "trade_gateway_url must not contain query or fragment".into(),
        ));
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(BrokerError::LiveSafetyGateBlocked(format!(
            "unsupported trade_gateway_url scheme `{scheme}` (expected http or https)"
        )));
    }
    let Some(host_str) = parsed.host_str() else {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "trade_gateway_url missing host".into(),
        ));
    };
    let host_lower = host_str.to_ascii_lowercase();
    if host_lower.ends_with('.') {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "trade_gateway_url host must not end with a trailing dot".into(),
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(ip))
            if ip.is_link_local()
                || ip == Ipv4Addr::new(169, 254, 169, 254)
                || ip.is_unspecified() =>
        {
            return Err(BrokerError::LiveSafetyGateBlocked(format!(
                "trade_gateway_url blocks link-local/metadata IP `{ip}`"
            )));
        }
        Some(Host::Ipv6(ip))
            if (ip.segments()[0] & 0xffc0) == 0xfe80 || ip.is_unspecified() =>
        {
            return Err(BrokerError::LiveSafetyGateBlocked(format!(
                "trade_gateway_url blocks link-local/unspecified IPv6 `{ip}`"
            )));
        }
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {}
        Some(Host::Domain(d)) => {
            let dl = d.to_ascii_lowercase();
            if dl == "metadata.internal"
                || (dl.ends_with(".internal") && dl.contains("metadata"))
            {
                return Err(BrokerError::LiveSafetyGateBlocked(format!(
                    "trade_gateway_url blocks metadata host `{dl}`"
                )));
            }
        }
        None => {}
    }

    let local_or_private =
        is_loopback_host(&parsed) || is_rfc1918_or_ula(&parsed) || is_docker_internal_host(&parsed);
    if scheme == "http" && !local_or_private {
        return Err(BrokerError::LiveSafetyGateBlocked(format!(
            "non-local trade_gateway_url `{host_lower}` requires https:// (plaintext http:// allowed only for loopback/LAN/Compose hosts)"
        )));
    }
    Ok(parsed)
}

#[derive(Default)]
struct SyncedFillCache {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl SyncedFillCache {
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: String) {
        if self.set.contains(&id) {
            return;
        }
        if self.order.len() >= MAX_SYNCED_FILL_CACHE {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
    }
}

pub use crate::broker::ReplaceOrderRequest;

/// Thin Protobuf-over-HTTP Trade API Gateway broker (`broker = "trade_gateway"`).
/// Credentials (`auth_token`) remain strictly private and never leave the local host except
/// to the configured gateway URL.
pub struct TradeGatewayBroker {
    base_url: String,
    auth_token: Option<String>,
    is_live: bool,
    http: reqwest::Client,
    synced_fill_ids: Mutex<SyncedFillCache>,
    cached_capabilities: std::sync::RwLock<crate::broker::BrokerCapabilities>,
    max_retries: usize,
    initial_backoff_ms: u64,
    schedule_mode: ScheduleMode,
}

impl fmt::Debug for TradeGatewayBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TradeGatewayBroker")
            .field("base_url", &self.base_url)
            .field("is_live", &self.is_live)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl TradeGatewayBroker {
    /// Constructs a `TradeGatewayBroker` enforcing the full 4-lock Live Safety Gate.
    pub fn new(
        base_url: String,
        auth_token: Option<String>,
        execution_env: ExecutionEnv,
        paper_mode: bool,
        allow_live_flag: bool,
        confirm_live_trading: bool,
    ) -> Result<Self, BrokerError> {
        let (_, is_live) = resolve_alpaca_endpoint(
            execution_env,
            paper_mode,
            allow_live_flag,
            confirm_live_trading,
        )?;
        let parsed = validate_trade_gateway_url(&base_url)?;
        let clean_token = auth_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if (is_live || !is_loopback_host(&parsed)) && clean_token.is_none() {
            return Err(BrokerError::MissingCredentials(
                "TRADE_GATEWAY_TOKEN is strictly required for live or non-loopback trade_gateway_url".into(),
            ));
        }

        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("quant-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()?;

        Ok(Self {
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            auth_token: clean_token,
            is_live,
            http,
            synced_fill_ids: Mutex::new(SyncedFillCache::default()),
            cached_capabilities: std::sync::RwLock::new(crate::broker::BrokerCapabilities {
                supports_equities: true,
                supports_options: true,
                supports_short: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                supports_replace: true,
                max_client_order_id_len: 64,
                dotted_share_class_symbols: true,
            }),
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff_ms: DEFAULT_INITIAL_BACKOFF_MS,
            schedule_mode: ScheduleMode::Hours23_5,
        })
    }

    pub fn with_retry_config(mut self, max_retries: usize, initial_backoff_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.initial_backoff_ms = initial_backoff_ms;
        self
    }

    pub fn with_schedule_mode(mut self, mode: ScheduleMode) -> Self {
        self.schedule_mode = mode;
        self
    }

    fn build_headers(&self, has_proto_body: bool) -> Result<HeaderMap, BrokerError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        if has_proto_body {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        }
        headers.insert(
            HeaderName::from_static("x-execution-env"),
            HeaderValue::from_static(if self.is_live { "live" } else { "paper" }),
        );
        if let Some(ref token) = self.auth_token {
            let mut val = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|e| BrokerError::MissingCredentials(e.to_string()))?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
        Ok(headers)
    }

    fn redact_body(&self, body: &str) -> String {
        let extra: Vec<&str> = self.auth_token.as_deref().into_iter().collect();
        redact_secrets(body, &extra)
    }

    fn decode_error_body(&self, is_proto: bool, bytes: &[u8]) -> String {
        if is_proto {
            if let Ok(err) = pb::GatewayRpcError::decode(bytes) {
                let formatted = if err.error_code.trim().is_empty() {
                    err.message
                } else {
                    format!("{}: {}", err.error_code, err.message)
                };
                return self.redact_body(&formatted);
            }
        }
        if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
            let code = v
                .get("error_code")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let detail = v
                .get("detail")
                .or_else(|| v.get("message"))
                .or_else(|| v.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !detail.is_empty() {
                let formatted = if code.is_empty() {
                    detail.to_string()
                } else {
                    format!("{code}: {detail}")
                };
                return self.redact_body(&formatted);
            }
        }
        let body_str = String::from_utf8_lossy(bytes);
        self.redact_body(&body_str)
    }

    fn retry_backoff(&self, attempt: usize, retry_after_header: Option<&HeaderValue>) -> Duration {
        if let Some(hdr) = retry_after_header.and_then(|v| v.to_str().ok()) {
            if let Ok(secs) = hdr.trim().parse::<u64>() {
                return Duration::from_millis((secs * 1000).min(MAX_BACKOFF_MS));
            }
        }
        let ms = self
            .initial_backoff_ms
            .saturating_mul(1u64 << attempt.min(6))
            .min(MAX_BACKOFF_MS);
        Duration::from_millis(ms)
    }

    async fn get_wire(&self, path: &str) -> Result<(bool, Vec<u8>), BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let attempts = self.max_retries + 1;
        for attempt in 0..attempts {
            let headers = self.build_headers(false)?;
            match self.http.get(&url).headers(headers).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let retry_after = resp.headers().get(RETRY_AFTER).cloned();
                    let is_proto = response_is_protobuf(resp.headers());
                    let bytes = resp.bytes().await.unwrap_or_default().to_vec();
                    if status.is_success() {
                        return Ok((is_proto, bytes));
                    }
                    let should_retry = attempt + 1 < attempts
                        && (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error());
                    if should_retry {
                        tokio::time::sleep(self.retry_backoff(attempt, retry_after.as_ref())).await;
                        continue;
                    }
                    return Err(BrokerError::HttpStatus {
                        status: status.as_u16(),
                        body: self.decode_error_body(is_proto, &bytes),
                    });
                }
                Err(err) => {
                    if attempt + 1 < attempts {
                        tokio::time::sleep(self.retry_backoff(attempt, None)).await;
                        continue;
                    }
                    return Err(BrokerError::Transport(err.without_url()));
                }
            }
        }
        unreachable!("retry loop always returns")
    }

    async fn send_proto_body(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(StatusCode, bool, Vec<u8>), BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .request(method, &url)
            .headers(self.build_headers(true)?)
            .body(body)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let status = resp.status();
        let is_proto = response_is_protobuf(resp.headers());
        let bytes = resp.bytes().await.unwrap_or_default().to_vec();
        if !status.is_success() {
            return Err(BrokerError::HttpStatus {
                status: status.as_u16(),
                body: self.decode_error_body(is_proto, &bytes),
            });
        }
        Ok((status, is_proto, bytes))
    }

    async fn delete_request(&self, path: &str) -> Result<(), BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .delete(&url)
            .headers(self.build_headers(false)?)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let status = resp.status();
        let is_proto = response_is_protobuf(resp.headers());
        let bytes = resp.bytes().await.unwrap_or_default();
        if !status.is_success() {
            return Err(BrokerError::HttpStatus {
                status: status.as_u16(),
                body: self.decode_error_body(is_proto, &bytes),
            });
        }
        Ok(())
    }

    /// Replaces a resting order via binary Protobuf `PATCH /v1/orders/{broker_order_ref}`.
    pub async fn replace_order(
        &self,
        broker_order_ref: &str,
        req: &ReplaceOrderRequest,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let clean_id = broker_order_ref.trim();
        let proto_req = pb::ReplaceOrderRequest {
            order_id: clean_id.to_string(),
            plugin_id: req.plugin_id.clone().unwrap_or_default(),
            qty: req.quantity.map(fixed_to_pb_decimal).transpose()?,
            time_in_force: req
                .time_in_force
                .as_deref()
                .map(tif_str_to_pb)
                .unwrap_or(pb::TimeInForce::Unspecified as i32),
            limit_price: req.limit_price.map(fixed_to_pb_decimal).transpose()?,
            stop_price: req.stop_price.map(fixed_to_pb_decimal).transpose()?,
            trail: req.trail.map(fixed_to_pb_decimal).transpose()?,
            client_order_id: req.client_order_id.clone().unwrap_or_default(),
            stop_limit_price: req.stop_limit_price.map(fixed_to_pb_decimal).transpose()?,
        };
        let (_status, is_proto, bytes) = self
            .send_proto_body(
                reqwest::Method::PATCH,
                &format!("/v1/orders/{}", encode_segment(clean_id)),
                proto_req.encode_to_vec(),
            )
            .await?;
        let order_proto = decode_order(is_proto, &bytes)?;
        order_proto_to_status(order_proto)
    }

    /// Reads gateway-enforced User Trading Preferences (`GET /v1/preferences`, binary Protobuf).
    pub async fn get_gateway_preferences(&self) -> Result<GatewayPreferencesView, BrokerError> {
        let (is_proto, bytes) = self.get_wire("/v1/preferences").await?;
        let proto: pb::UserTradingPreferences = if is_proto {
            decode_pb(&bytes)?
        } else {
            json_to_preferences_pb(&decode_json::<Value>(&bytes)?)?
        };
        Ok(GatewayPreferencesView {
            allowed_symbols: proto
                .allowed_symbols
                .iter()
                .map(|s| canonicalize_symbol(s))
                .filter(|s| !s.is_empty())
                .collect(),
            blocked_symbols: proto
                .blocked_symbols
                .iter()
                .map(|s| canonicalize_symbol(s))
                .filter(|s| !s.is_empty())
                .collect(),
            allow_equities: proto.allow_equities,
            allow_options: proto.allow_options,
            allow_short_equity: proto.allow_short_equity,
            allow_extended_hours: proto.allow_extended_hours,
            allow_fractional_shares: proto.allow_fractional_shares,
            allow_naked_short_calls: proto.allow_naked_short_calls,
            max_order_notional: pb_decimal_to_fixed(proto.max_order_notional)?.to_f64(),
            max_single_position_pct: pb_decimal_to_fixed(proto.max_single_position_pct)?.to_f64(),
            max_daily_loss: pb_decimal_to_fixed(proto.max_daily_loss)?.to_f64(),
            max_drawdown_pct: pb_decimal_to_fixed(proto.max_drawdown_pct)?.to_f64(),
            max_orders_per_day: proto.max_orders_per_day,
            require_approval: proto.require_approval,
            approval_threshold_usd: opt_pb_decimal_to_fixed(proto.approval_threshold_usd)?
                .map(|d| d.to_f64()),
            require_bracket_on_entry: proto.require_bracket_on_entry.unwrap_or(true),
            wash_sale_policy: proto
                .wash_sale_policy
                .as_deref()
                .and_then(|s| crate::wash_sale::WashSalePolicy::parse_str(s).ok())
                .unwrap_or_default(),
            updated_at_utc: proto.updated_at_utc,
        })
    }

    /// Reads metadata-only fill callback registration status from `quantvibe-trade-gateway` (`GET /v1/callbacks/status`).
    pub async fn fetch_gateway_callbacks_status(&self) -> Result<Value, BrokerError> {
        tokio::time::timeout(
            Duration::from_millis(2500),
            self.send_json_request(reqwest::Method::GET, "/v1/callbacks/status", None),
        )
        .await
        .map_err(|_| BrokerError::HttpStatus {
            status: 504,
            body: "gateway /v1/callbacks/status timed out".to_string(),
        })?
    }

    /// Reads gateway-owned write-ahead exit arming plan status (`GET /v1/exit-plans`).
    pub async fn fetch_gateway_exit_plans(&self) -> Result<Value, BrokerError> {
        tokio::time::timeout(
            Duration::from_millis(2500),
            self.send_json_request(reqwest::Method::GET, "/v1/exit-plans", None),
        )
        .await
        .map_err(|_| BrokerError::HttpStatus {
            status: 504,
            body: "gateway /v1/exit-plans timed out".to_string(),
        })?
    }

    /// Reads active 30-day IRS wash-sale cooldowns & policy from `quantvibe-trade-gateway` (`GET /v1/wash-sales`).
    pub async fn fetch_gateway_wash_sale_status(&self) -> Result<Value, BrokerError> {
        tokio::time::timeout(
            Duration::from_millis(2500),
            self.send_json_request(reqwest::Method::GET, "/v1/wash-sales", None),
        )
        .await
        .map_err(|_| BrokerError::HttpStatus {
            status: 504,
            body: "gateway /v1/wash-sales timed out".to_string(),
        })?
    }

    /// Reads recent secret-redacted Trade Alerts from `quantvibe-trade-gateway` (`GET /v1/alerts`).
    pub async fn list_gateway_alerts(
        &self,
        limit: usize,
    ) -> Result<Vec<GatewayAlertView>, BrokerError> {
        let capped = limit.clamp(1, 100);
        let (is_proto, bytes) = self.get_wire(&format!("/v1/alerts?limit={capped}")).await?;
        let items: Vec<pb::TradeAlert> = if is_proto {
            decode_pb::<pb::ListTradeAlertsResponse>(&bytes)?.alerts
        } else {
            let v: Value = decode_json(&bytes)?;
            let arr = v
                .as_array()
                .or_else(|| v.get("alerts").and_then(Value::as_array))
                .cloned()
                .unwrap_or_default();
            arr.iter()
                .map(json_to_alert_pb)
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut out = Vec::with_capacity(items.len());
        for a in items {
            out.push(GatewayAlertView {
                alert_id: a.alert_id,
                kind: a.kind,
                plugin_id: a.plugin_id,
                environment: env_enum_str(a.environment).to_string(),
                symbol: (!a.symbol.trim().is_empty()).then(|| canonicalize_symbol(&a.symbol)),
                client_order_id: (!a.client_order_id.trim().is_empty()).then_some(a.client_order_id),
                broker_order_id: (!a.broker_order_id.trim().is_empty()).then_some(a.broker_order_id),
                notional: opt_pb_decimal_to_fixed(a.notional)?.map(|d| d.to_f64()),
                detail: self.redact_body(&a.detail),
                occurred_at_utc: a.occurred_at_utc,
            });
        }
        Ok(out)
    }

    /// Reads gateway Stage B Pending Approval orders (`GET /v1/approvals`, read-only inspection).
    pub async fn list_gateway_approvals(&self) -> Result<Vec<GatewayApprovalView>, BrokerError> {
        let (is_proto, bytes) = self.get_wire("/v1/approvals").await?;
        let items: Vec<pb::PendingApprovalOrder> = if is_proto {
            decode_pb::<pb::ListApprovalsResponse>(&bytes)?.approvals
        } else {
            let v: Value = decode_json(&bytes)?;
            let arr = v
                .as_array()
                .or_else(|| v.get("approvals").and_then(Value::as_array))
                .cloned()
                .unwrap_or_default();
            arr.iter()
                .map(json_to_approval_pb)
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut out = Vec::with_capacity(items.len());
        for a in items {
            out.push(GatewayApprovalView {
                approval_id: a.approval_id,
                plugin_id: a.plugin_id,
                environment: env_enum_str(a.environment).to_string(),
                canonical_symbol: canonicalize_symbol(&a.canonical_symbol),
                estimated_notional: opt_pb_decimal_to_fixed(a.estimated_notional)?
                    .map(|d| d.to_f64()),
                reason: self.redact_body(&a.reason),
                status: a.status,
                created_at_utc: a.created_at_utc,
            });
        }
        Ok(out)
    }

    /// Updates gateway-enforced User Trading Preferences (`PUT /v1/preferences`, JSON).
    pub async fn put_gateway_preferences(&self, payload: &Value) -> Result<Value, BrokerError> {
        self.send_json_request(reqwest::Method::PUT, "/v1/preferences", Some(payload))
            .await
    }

    /// Toggles or clears the emergency kill switch on `quantvibe-trade-gateway` (`POST /v1/kill-switch`).
    pub async fn set_gateway_kill_switch(
        &self,
        active: bool,
        reason: &str,
    ) -> Result<Value, BrokerError> {
        let body = serde_json::json!({ "enabled": active, "reason": reason });
        self.send_json_request(reqwest::Method::POST, "/v1/kill-switch", Some(&body))
            .await
    }

    /// Approves or rejects a gateway Stage B pending approval (`POST /v1/approvals/{id}/{action}`).
    pub async fn resolve_gateway_approval(
        &self,
        approval_id: &str,
        approve: bool,
        note: Option<&str>,
    ) -> Result<Value, BrokerError> {
        let action = if approve { "approve" } else { "reject" };
        let path = format!(
            "/v1/approvals/{}/{}",
            encode_segment(approval_id),
            action
        );
        let body = serde_json::json!({ "note": note });
        self.send_json_request(reqwest::Method::POST, &path, Some(&body))
            .await
    }

    /// Dispatches a redacted test alert via `quantvibe-trade-gateway` (`POST /v1/alerts/test`).
    pub async fn send_gateway_test_alert(
        &self,
        message: Option<&str>,
    ) -> Result<Value, BrokerError> {
        let body = serde_json::json!({ "message": message });
        self.send_json_request(reqwest::Method::POST, "/v1/alerts/test", Some(&body))
            .await
    }

    async fn send_json_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let mut headers = self.build_headers(false)?;
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut req = self.http.request(method, &url).headers(headers);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|e| e.without_url())?;
        let status = resp.status();
        let is_proto = response_is_protobuf(resp.headers());
        let bytes = resp.bytes().await.unwrap_or_default();
        if !status.is_success() {
            return Err(BrokerError::HttpStatus {
                status: status.as_u16(),
                body: self.decode_error_body(is_proto, &bytes),
            });
        }
        decode_json(&bytes)
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<pb::Order, BrokerError> {
        let (is_proto, bytes) = self
            .get_wire(&format!(
                "/v1/orders/by-client-id/{}",
                encode_segment(client_order_id)
            ))
            .await?;
        decode_order(is_proto, &bytes)
    }

    async fn fetch_orders_pb(&self, status_filter: &str) -> Result<Vec<pb::Order>, BrokerError> {
        let (is_proto, bytes) = self
            .get_wire(&format!(
                "/v1/orders?status={}",
                encode_segment(status_filter)
            ))
            .await?;
        if is_proto {
            Ok(decode_pb::<pb::ListOrdersResponse>(&bytes)?.orders)
        } else {
            let v: Value = decode_json(&bytes)?;
            let arr = v
                .as_array()
                .or_else(|| v.get("orders").and_then(Value::as_array))
                .cloned()
                .unwrap_or_default();
            arr.into_iter()
                .filter_map(|item| serde_json::from_value::<JsonOrder>(item).ok())
                .map(json_order_to_pb)
                .collect()
        }
    }
}

fn response_is_protobuf(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let low = ct.to_ascii_lowercase();
            low.contains(PROTOBUF_CONTENT_TYPE) || low.contains("application/protobuf")
        })
}

fn encode_segment(raw: &str) -> String {
    raw.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn decode_pb<M: Message + Default>(bytes: &[u8]) -> Result<M, BrokerError> {
    M::decode(bytes).map_err(|e| {
        BrokerError::OrderRejected(format!("failed to decode trade_gateway protobuf payload: {e}"))
    })
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BrokerError> {
    Ok(serde_json::from_slice(bytes)?)
}

fn parse_val_decimal(field: &str, v: Option<&Value>) -> Result<FixedDecimal, BrokerError> {
    match v {
        None | Some(Value::Null) => Ok(FixedDecimal::ZERO),
        Some(Value::String(s)) => parse_alpaca_decimal(field, s),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                FixedDecimal::from_i64(i).map_err(BrokerError::from)
            } else if let Some(f) = n.as_f64() {
                FixedDecimal::from_f64_checked(f).map_err(BrokerError::from)
            } else {
                parse_alpaca_decimal(field, &n.to_string())
            }
        }
        Some(Value::Object(map)) if map.contains_key("units") => {
            let units = map.get("units").and_then(Value::as_i64).unwrap_or(0);
            let nanos = map.get("nanos").and_then(Value::as_i64).unwrap_or(0) as i32;
            Ok(FixedDecimalWire::new(units, nanos)?.to_fixed()?)
        }
        Some(other) => Err(BrokerError::OrderRejected(format!(
            "invalid gateway decimal for `{field}`: {other}"
        ))),
    }
}

fn parse_opt_val_pb_decimal(
    field: &str,
    v: Option<&Value>,
) -> Result<Option<pb::DecimalValue>, BrokerError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(_) => Ok(Some(fixed_to_pb_decimal(parse_val_decimal(field, v)?)?)),
    }
}

// --- JSON fallback adapters so JSON gateways interoperate cleanly alongside binary Protobuf ---

#[derive(Debug, Deserialize)]
struct JsonOrder {
    #[serde(default, alias = "broker_order_ref")]
    id: String,
    #[serde(default)]
    client_order_id: String,
    #[serde(default)]
    plugin_id: String,
    #[serde(default)]
    symbol: String,
    #[serde(default)]
    broker_symbol: String,
    #[serde(default, alias = "asset_type")]
    asset_class: String,
    #[serde(default)]
    side: String,
    #[serde(default, rename = "type", alias = "order_type")]
    order_type: String,
    #[serde(default)]
    order_class: String,
    #[serde(default)]
    time_in_force: String,
    #[serde(default, alias = "quantity")]
    qty: Option<Value>,
    #[serde(default)]
    notional: Option<Value>,
    #[serde(default, alias = "filled_quantity")]
    filled_qty: Option<Value>,
    #[serde(default, alias = "fill_price")]
    filled_avg_price: Option<Value>,
    #[serde(default)]
    limit_price: Option<Value>,
    #[serde(default)]
    stop_price: Option<Value>,
    #[serde(default)]
    extended_hours: bool,
    #[serde(default)]
    status: String,
    #[serde(default)]
    raw_status: String,
    #[serde(default)]
    position_intent: Option<String>,
    #[serde(default, alias = "submitted_at")]
    submitted_at_utc: String,
    #[serde(default, alias = "filled_at", alias = "executed_at_utc")]
    filled_at_utc: String,
    #[serde(default)]
    parent_order_id: Option<String>,
    #[serde(default)]
    legs: Vec<JsonOrder>,
}

fn json_order_to_pb(o: JsonOrder) -> Result<pb::Order, BrokerError> {
    let (ac, ac_other) = asset_class_str_to_pb(&o.asset_class);
    let pos_intent = match o
        .position_intent
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "buy_to_open" => pb::PositionIntent::BuyToOpen as i32,
        "buy_to_close" => pb::PositionIntent::BuyToClose as i32,
        "sell_to_open" => pb::PositionIntent::SellToOpen as i32,
        "sell_to_close" => pb::PositionIntent::SellToClose as i32,
        _ => pb::PositionIntent::Unspecified as i32,
    };
    Ok(pb::Order {
        id: o.id,
        client_order_id: o.client_order_id,
        plugin_id: o.plugin_id,
        symbol: o.symbol,
        broker_symbol: o.broker_symbol,
        asset_class: ac,
        asset_class_other: ac_other,
        side: side_str_to_pb(&o.side),
        order_type: order_type_str_to_pb(&o.order_type),
        order_class: order_class_str_to_pb(&o.order_class),
        time_in_force: tif_str_to_pb(&o.time_in_force),
        qty: parse_opt_val_pb_decimal("order.qty", o.qty.as_ref())?,
        notional: parse_opt_val_pb_decimal("order.notional", o.notional.as_ref())?,
        filled_qty: Some(fixed_to_pb_decimal(parse_val_decimal(
            "order.filled_qty",
            o.filled_qty.as_ref(),
        )?)?),
        filled_avg_price: parse_opt_val_pb_decimal(
            "order.filled_avg_price",
            o.filled_avg_price.as_ref(),
        )?,
        limit_price: parse_opt_val_pb_decimal("order.limit_price", o.limit_price.as_ref())?,
        stop_price: parse_opt_val_pb_decimal("order.stop_price", o.stop_price.as_ref())?,
        extended_hours: o.extended_hours,
        status: order_status_str_to_pb(&o.status),
        raw_status: if o.raw_status.is_empty() {
            o.status
        } else {
            o.raw_status
        },
        position_intent: pos_intent,
        submitted_at_utc: o.submitted_at_utc,
        filled_at_utc: o.filled_at_utc,
        parent_order_id: o.parent_order_id.unwrap_or_default(),
        legs: o
            .legs
            .into_iter()
            .map(json_order_to_pb)
            .collect::<Result<Vec<_>, _>>()?,
    })
}

fn decode_order(is_proto: bool, bytes: &[u8]) -> Result<pb::Order, BrokerError> {
    if is_proto {
        decode_pb::<pb::Order>(bytes)
    } else {
        json_order_to_pb(decode_json::<JsonOrder>(bytes)?)
    }
}

fn decode_pending_approval(
    is_proto: bool,
    bytes: &[u8],
) -> Result<pb::PendingApprovalOrder, BrokerError> {
    if is_proto {
        decode_pb::<pb::PendingApprovalOrder>(bytes)
    } else {
        let v: Value = decode_json(bytes)?;
        let target = v.get("approval").unwrap_or(&v);
        json_to_approval_pb(target)
    }
}

fn is_terminal_order_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "filled" | "canceled" | "cancelled" | "expired" | "rejected" | "suspended" | "done_for_day"
    )
}

fn push_pb_order_as_open(
    o: pb::Order,
    inherited_parent_id: Option<&str>,
    seen_ids: &mut HashSet<String>,
    out: &mut Vec<OpenOrder>,
) -> Result<(), BrokerError> {
    let status_str = order_status_to_str(o.status, &o.raw_status);
    let order_id = o.id.clone();
    let legs = o.legs;
    let parent_order_id = (!o.parent_order_id.trim().is_empty())
        .then_some(o.parent_order_id)
        .or_else(|| inherited_parent_id.map(str::to_string));

    if !is_terminal_order_status(&status_str)
        && (order_id.is_empty() || seen_ids.insert(order_id.clone()))
    {
        let symbol = canonicalize_symbol(if !o.symbol.trim().is_empty() {
            &o.symbol
        } else {
            &o.broker_symbol
        });
        if !symbol.is_empty() {
            if let Some(side) = side_from_pb(o.side) {
                let quantity = pb_decimal_to_fixed(o.qty)?;
                let filled_quantity = pb_decimal_to_fixed(o.filled_qty)?;
                let remaining_quantity = quantity
                    .checked_sub(filled_quantity)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                out.push(OpenOrder {
                    broker_order_ref: o.id,
                    client_order_id: o.client_order_id,
                    symbol,
                    asset_type: asset_class_to_domain(o.asset_class, &o.asset_class_other),
                    side,
                    order_type: order_type_from_pb(o.order_type),
                    quantity,
                    filled_quantity,
                    remaining_quantity,
                    notional: opt_pos_pb_decimal(o.notional)?,
                    limit_price: opt_pos_pb_decimal(o.limit_price)?,
                    stop_price: opt_pos_pb_decimal(o.stop_price)?,
                    status: status_str,
                    order_class: order_class_to_str(o.order_class),
                    time_in_force: tif_to_str(o.time_in_force),
                    submitted_at_utc: (!o.submitted_at_utc.trim().is_empty())
                        .then_some(o.submitted_at_utc),
                    parent_order_id,
                });
            }
        }
    }

    for leg in legs {
        let parent_ref = if order_id.is_empty() {
            inherited_parent_id
        } else {
            Some(order_id.as_str())
        };
        push_pb_order_as_open(leg, parent_ref, seen_ids, out)?;
    }
    Ok(())
}

fn order_proto_to_status(o: pb::Order) -> Result<OrderStatusSnapshot, BrokerError> {
    Ok(OrderStatusSnapshot {
        broker_order_ref: o.id,
        client_order_id: o.client_order_id,
        symbol: canonicalize_symbol(if !o.symbol.trim().is_empty() {
            &o.symbol
        } else {
            &o.broker_symbol
        }),
        status: order_status_to_str(o.status, &o.raw_status),
        quantity: pb_decimal_to_fixed(o.qty)?,
        filled_quantity: pb_decimal_to_fixed(o.filled_qty)?,
        filled_avg_price: opt_pos_pb_decimal(o.filled_avg_price)?,
        filled_at_utc: (!o.filled_at_utc.trim().is_empty()).then_some(o.filled_at_utc),
    })
}

fn position_proto_to_snapshot(p: pb::Position) -> Result<PositionSnapshot, BrokerError> {
    let asset_type = asset_class_to_domain(p.asset_class, &p.asset_class_other);
    let sym = canonicalize_symbol(if !p.symbol.trim().is_empty() {
        &p.symbol
    } else {
        &p.broker_symbol
    });
    let (occ_ot, occ_st, occ_exp) = if asset_type == AssetType::Option {
        match parse_occ_option_symbol(&sym) {
            Some((ot, st, exp)) => (Some(ot), Some(st), Some(exp)),
            None => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    Ok(PositionSnapshot {
        symbol: sym,
        asset_type,
        quantity: pb_decimal_to_fixed(p.qty)?,
        avg_cost: pb_decimal_to_fixed(p.avg_entry_price)?,
        mark_price: pb_decimal_to_fixed(p.current_price)?,
        market_value: pb_decimal_to_fixed(p.market_value)?,
        unrealized_pnl: pb_decimal_to_fixed(p.unrealized_pl)?,
        option_type: occ_ot,
        strike: occ_st,
        expiration: occ_exp,
    })
}

fn json_value_to_position_pb(v: &Value) -> Result<pb::Position, BrokerError> {
    let get_str = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|k| v.get(*k).and_then(Value::as_str))
            .unwrap_or("")
            .to_string()
    };
    let get_dec = |field: &str, keys: &[&str]| -> Result<Option<pb::DecimalValue>, BrokerError> {
        let val = keys.iter().find_map(|k| v.get(*k));
        Ok(Some(fixed_to_pb_decimal(parse_val_decimal(field, val)?)?))
    };
    let (ac, ac_other) = asset_class_str_to_pb(&get_str(&["asset_class", "asset_type"]));
    Ok(pb::Position {
        symbol: get_str(&["symbol"]),
        broker_symbol: get_str(&["broker_symbol"]),
        asset_class: ac,
        asset_class_other: ac_other,
        qty: get_dec("position.qty", &["qty", "quantity"])?,
        avg_entry_price: get_dec("position.avg_cost", &["avg_entry_price", "avg_cost"])?,
        current_price: get_dec("position.mark_price", &["current_price", "mark_price"])?,
        market_value: get_dec("position.market_value", &["market_value"])?,
        unrealized_pl: get_dec("position.unrealized_pl", &["unrealized_pl", "unrealized_pnl"])?,
        cost_basis: parse_opt_val_pb_decimal("position.cost_basis", v.get("cost_basis"))?,
    })
}

fn json_to_preferences_pb(v: &Value) -> Result<pb::UserTradingPreferences, BrokerError> {
    let str_vec = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let gb = |k: &str, def: bool| v.get(k).and_then(Value::as_bool).unwrap_or(def);
    Ok(pb::UserTradingPreferences {
        allowed_symbols: str_vec("allowed_symbols"),
        blocked_symbols: str_vec("blocked_symbols"),
        allow_equities: gb("allow_equities", true),
        allow_options: gb("allow_options", false),
        allow_short_equity: gb("allow_short_equity", false),
        allow_extended_hours: gb("allow_extended_hours", false),
        allow_fractional_shares: gb("allow_fractional_shares", false),
        allow_naked_short_calls: gb("allow_naked_short_calls", false),
        max_order_notional: parse_opt_val_pb_decimal(
            "prefs.max_order_notional",
            v.get("max_order_notional"),
        )?,
        max_single_position_pct: parse_opt_val_pb_decimal(
            "prefs.max_single_position_pct",
            v.get("max_single_position_pct"),
        )?,
        max_daily_loss: parse_opt_val_pb_decimal("prefs.max_daily_loss", v.get("max_daily_loss"))?,
        max_drawdown_pct: parse_opt_val_pb_decimal(
            "prefs.max_drawdown_pct",
            v.get("max_drawdown_pct"),
        )?,
        max_orders_per_day: v
            .get("max_orders_per_day")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
        require_approval: gb("require_approval", false),
        approval_threshold_usd: parse_opt_val_pb_decimal(
            "prefs.approval_threshold_usd",
            v.get("approval_threshold_usd"),
        )?,
        updated_at_utc: v
            .get("updated_at_utc")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        require_bracket_on_entry: Some(gb("require_bracket_on_entry", true)),
        wash_sale_policy: v
            .get("wash_sale_policy")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    })
}

fn json_to_alert_pb(v: &Value) -> Result<pb::TradeAlert, BrokerError> {
    let gs = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Ok(pb::TradeAlert {
        alert_id: gs("alert_id"),
        kind: gs("kind"),
        plugin_id: gs("plugin_id"),
        environment: env_str_to_pb(&gs("environment")),
        symbol: gs("symbol"),
        client_order_id: gs("client_order_id"),
        broker_order_id: gs("broker_order_id"),
        notional: parse_opt_val_pb_decimal("alert.notional", v.get("notional"))?,
        detail: gs("detail"),
        occurred_at_utc: gs("occurred_at_utc"),
    })
}

fn json_to_approval_pb(v: &Value) -> Result<pb::PendingApprovalOrder, BrokerError> {
    let gs = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Ok(pb::PendingApprovalOrder {
        approval_id: gs("approval_id"),
        plugin_id: gs("plugin_id"),
        environment: env_str_to_pb(&gs("environment")),
        canonical_symbol: gs("canonical_symbol"),
        estimated_notional: parse_opt_val_pb_decimal(
            "approval.estimated_notional",
            v.get("estimated_notional"),
        )?,
        reason: gs("reason"),
        status: gs("status"),
        created_at_utc: gs("created_at_utc"),
        resolved_at_utc: gs("resolved_at_utc"),
        resolution_note: gs("resolution_note"),
        broker_order_id: gs("broker_order_id"),
        request: None,
    })
}

#[async_trait]
impl Broker for TradeGatewayBroker {
    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
        let (is_proto, bytes) = self.get_wire("/v1/account").await?;
        let acct: pb::Account = if is_proto {
            decode_pb(&bytes)?
        } else {
            let v: Value = decode_json(&bytes)?;
            let get_str = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let get_bool = |k: &str, def: bool| v.get(k).and_then(Value::as_bool).unwrap_or(def);
            let get_dec =
                |field: &str, keys: &[&str]| -> Result<Option<pb::DecimalValue>, BrokerError> {
                    Ok(Some(fixed_to_pb_decimal(parse_val_decimal(
                        field,
                        keys.iter().find_map(|k| v.get(*k)),
                    )?)?))
                };
            pb::Account {
                plugin_id: get_str("plugin_id"),
                environment: env_str_to_pb(&get_str("environment")),
                account_id: get_str("account_id"),
                account_label: get_str("account_label"),
                status: get_str("status"),
                currency: get_str("currency"),
                cash: get_dec("account.cash", &["cash"])?,
                buying_power: get_dec("account.buying_power", &["buying_power", "cash"])?,
                equity: get_dec("account.equity", &["equity", "equity_nav"])?,
                non_marginable_buying_power: parse_opt_val_pb_decimal(
                    "account.nmbp",
                    v.get("non_marginable_buying_power"),
                )?,
                last_equity: parse_opt_val_pb_decimal(
                    "account.last_equity",
                    v.get("last_equity"),
                )?,
                options_trading_level: v
                    .get("options_trading_level")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
                shorting_enabled: get_bool("shorting_enabled", true),
                trading_blocked: get_bool("trading_blocked", false),
                account_blocked: get_bool("account_blocked", false),
                trade_suspended_by_user: get_bool("trade_suspended_by_user", false),
                pattern_day_trader: get_bool("pattern_day_trader", false),
                daytrade_count: v
                    .get("daytrade_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
            }
        };

        // Fail-closed environment parity check (prevent paper agent hitting live gateway or vice versa)
        match pb::ExecutionEnvironment::try_from(acct.environment) {
            Ok(pb::ExecutionEnvironment::Live) if !self.is_live => {
                return Err(BrokerError::LiveSafetyGateBlocked(
                    "trade_gateway reports LIVE environment while quant-agent is configured for PAPER".into(),
                ));
            }
            Ok(pb::ExecutionEnvironment::Paper) if self.is_live => {
                return Err(BrokerError::LiveSafetyGateBlocked(
                    "trade_gateway reports PAPER environment while quant-agent is configured for LIVE".into(),
                ));
            }
            _ => {}
        }

        let status_upper = if acct.status.trim().is_empty() {
            "ACTIVE".to_string()
        } else {
            acct.status.trim().to_ascii_uppercase()
        };
        if status_upper != "ACTIVE" {
            return Err(BrokerError::AccountUnhealthy(format!(
                "trade_gateway account status is `{status_upper}` (must be ACTIVE)"
            )));
        }
        if acct.account_blocked || acct.trading_blocked || acct.trade_suspended_by_user {
            return Err(BrokerError::AccountUnhealthy(
                "trade_gateway account is blocked or suspended".into(),
            ));
        }

        let (pos_proto, pos_bytes) = self.get_wire("/v1/positions").await?;
        let raw_positions = if pos_proto {
            decode_pb::<pb::ListPositionsResponse>(&pos_bytes)?.positions
        } else {
            let v: Value = decode_json(&pos_bytes)?;
            let arr = v
                .as_array()
                .or_else(|| v.get("positions").and_then(Value::as_array))
                .cloned()
                .unwrap_or_default();
            arr.iter()
                .map(json_value_to_position_pb)
                .collect::<Result<Vec<_>, _>>()?
        };

        let equity_nav = pb_decimal_to_fixed(acct.equity)?;
        let cash = pb_decimal_to_fixed(acct.cash)?;
        let raw_bp = pb_decimal_to_fixed(acct.buying_power)?;
        let buying_power = if !raw_bp.is_zero() { raw_bp } else { cash };
        let last_equity = opt_pb_decimal_to_fixed(acct.last_equity)?.unwrap_or(equity_nav);
        let non_marginable_buying_power =
            opt_pb_decimal_to_fixed(acct.non_marginable_buying_power)?;

        let mut unrealized_pnl = FixedDecimal::ZERO;
        let mut positions = Vec::with_capacity(raw_positions.len());
        for p in raw_positions {
            let snap = position_proto_to_snapshot(p)?;
            unrealized_pnl = unrealized_pnl
                .checked_add(snap.unrealized_pnl)
                .unwrap_or(unrealized_pnl);
            positions.push(snap);
        }

        let roi_pct = if last_equity.is_positive() {
            equity_nav
                .checked_sub(last_equity)
                .and_then(|d| FixedDecimal::pct_points(d, last_equity))
                .unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };
        let drawdown_pct = if last_equity.is_positive() && equity_nav < last_equity {
            last_equity
                .checked_sub(equity_nav)
                .and_then(|loss| FixedDecimal::pct_points(loss, last_equity))
                .unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };

        Ok(AccountSnapshot {
            as_of_utc: Utc::now().to_rfc3339(),
            equity_nav,
            cash,
            buying_power,
            realized_pnl: FixedDecimal::ZERO,
            unrealized_pnl,
            roi_pct,
            drawdown_pct,
            positions,
            account_number: (!acct.account_label.trim().is_empty())
                .then_some(acct.account_label)
                .or_else(|| (!acct.account_id.trim().is_empty()).then_some(acct.account_id)),
            account_status: status_upper,
            last_equity,
            non_marginable_buying_power,
            trading_blocked: acct.trading_blocked,
            account_blocked: acct.account_blocked,
            transfers_blocked: false,
            trade_suspended_by_user: acct.trade_suspended_by_user,
            shorting_enabled: acct.shorting_enabled,
            pattern_day_trader: acct.pattern_day_trader,
            daytrade_count: acct.daytrade_count,
            options_trading_level: u8::try_from(acct.options_trading_level).ok(),
            multiplier: None,
            currency: if acct.currency.trim().is_empty() {
                "USD".to_string()
            } else {
                acct.currency.trim().to_ascii_uppercase()
            },
        })
    }

    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
        let orders = self.fetch_orders_pb("open").await?;
        let mut out = Vec::with_capacity(orders.len());
        let mut seen_ids: HashSet<String> = HashSet::new();
        for o in orders {
            push_pb_order_as_open(o, None, &mut seen_ids, &mut out)?;
        }
        Ok(out)
    }

    async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
        let clean = broker_order_ref.trim();
        if clean.is_empty() {
            return Ok(());
        }
        self.delete_request(&format!("/v1/orders/{}", encode_segment(clean)))
            .await
    }

    async fn replace_order(
        &self,
        broker_order_ref: &str,
        req: &ReplaceOrderRequest,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        TradeGatewayBroker::replace_order(self, broker_order_ref, req).await
    }

    async fn register_fill_callback(&self, callback_url: &str) -> Result<(), BrokerError> {
        let body = serde_json::json!({ "callback_url": callback_url });
        let _ = self
            .send_json_request(reqwest::Method::POST, "/v1/callbacks/register", Some(&body))
            .await?;
        Ok(())
    }

    async fn fetch_active_capabilities(&self) -> crate::broker::BrokerCapabilities {
        if let Ok(val) = self
            .send_json_request(reqwest::Method::GET, "/v1/plugins", None)
            .await
        {
            let default_id = val
                .get("default_plugin")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let plugins = val
                .get("plugins")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let active = plugins
                .iter()
                .find(|p| {
                    p.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| id.eq_ignore_ascii_case(&default_id))
                })
                .or_else(|| plugins.first());
            if let Some(caps_val) = active.and_then(|p| p.get("capabilities")) {
                let mut caps = self.capabilities();
                if let Some(v) = caps_val.get("supports_equities").and_then(Value::as_bool) {
                    caps.supports_equities = v;
                }
                if let Some(v) = caps_val.get("supports_options").and_then(Value::as_bool) {
                    caps.supports_options = v;
                }
                if let Some(v) = caps_val.get("supports_fractional").and_then(Value::as_bool) {
                    caps.supports_fractional = v;
                }
                if let Some(v) = caps_val.get("supports_extended_hours").and_then(Value::as_bool) {
                    caps.supports_extended_hours = v;
                }
                if let Some(v) = caps_val.get("supports_bracket_orders").and_then(Value::as_bool) {
                    caps.supports_bracket_orders = v;
                }
                if let Some(v) = caps_val.get("supports_oco_orders").and_then(Value::as_bool) {
                    caps.supports_oco_orders = v;
                }
                if let Some(v) = caps_val.get("supports_order_replace").and_then(Value::as_bool) {
                    caps.supports_replace = v;
                }
                if let Ok(mut g) = self.cached_capabilities.write() {
                    *g = caps.clone();
                }
                return caps;
            }
        }
        self.capabilities()
    }

    async fn get_order_status(
        &self,
        broker_order_ref: &str,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let clean = broker_order_ref.trim();
        match self
            .get_wire(&format!("/v1/orders/{}", encode_segment(clean)))
            .await
        {
            Ok((is_proto, bytes)) => order_proto_to_status(decode_order(is_proto, &bytes)?),
            Err(BrokerError::HttpStatus { status, .. }) if status == 404 || status == 405 => {
                // Fallback for older trade-gateway builds without `GET /v1/orders/{id}`.
                let all = self.fetch_orders_pb("all").await?;
                if let Some(found) = all
                    .into_iter()
                    .find(|o| o.id.trim() == clean || o.client_order_id.trim() == clean)
                {
                    return order_proto_to_status(found);
                }
                Err(BrokerError::HttpStatus {
                    status: 404,
                    body: format!("order `{clean}` not found on trade_gateway"),
                })
            }
            Err(err) => Err(err),
        }
    }

    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
        match self.get_wire("/v1/clock").await {
            Ok((is_proto, bytes)) => {
                let c: pb::MarketClockProto = if is_proto {
                    decode_pb(&bytes)?
                } else {
                    let v: Value = decode_json(&bytes)?;
                    pb::MarketClockProto {
                        timestamp_utc: v
                            .get("timestamp_utc")
                            .or_else(|| v.get("timestamp"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        is_open: v.get("is_open").and_then(Value::as_bool).unwrap_or(false),
                        next_open_utc: v
                            .get("next_open_utc")
                            .or_else(|| v.get("next_open"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        next_close_utc: v
                            .get("next_close_utc")
                            .or_else(|| v.get("next_close"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        session_phase: v
                            .get("session_phase")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        can_trade_equities: v
                            .get("can_trade_equities")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        can_trade_options: v
                            .get("can_trade_options")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        is_extended_hours: v
                            .get("is_extended_hours")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        schedule_mode: v
                            .get("schedule_mode")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    }
                };
                let now_fallback = Utc::now();
                let ts_str = if c.timestamp_utc.trim().is_empty() {
                    now_fallback.to_rfc3339()
                } else {
                    c.timestamp_utc.clone()
                };
                let clock_dt = chrono::DateTime::parse_from_rfc3339(ts_str.trim())
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or(now_fallback);

                let raw_clock = MarketClock {
                    timestamp_utc: ts_str.clone(),
                    is_open: c.is_open,
                    next_open_utc: c.next_open_utc.clone(),
                    next_close_utc: c.next_close_utc.clone(),
                    session_phase: c.session_phase,
                    can_trade_equities: c.can_trade_equities,
                    can_trade_options: c.can_trade_options,
                    is_extended_hours: c.is_extended_hours,
                    schedule_mode: c.schedule_mode,
                };
                let effective_mode =
                    resolve_effective_schedule_mode(self.schedule_mode, Some(&raw_clock));
                let resolved_session =
                    infer_us_market_session_with_mode(clock_dt, Some(&raw_clock), effective_mode);
                let clock = MarketClock {
                    timestamp_utc: ts_str,
                    is_open: c.is_open || resolved_session == MarketSession::Regular,
                    next_open_utc: c.next_open_utc,
                    next_close_utc: c.next_close_utc,
                    session_phase: resolved_session.as_phase_str().to_string(),
                    can_trade_equities: resolved_session.can_trade_equities(),
                    can_trade_options: resolved_session.can_trade_options(),
                    is_extended_hours: resolved_session.is_extended_hours(),
                    schedule_mode: effective_mode.as_str().to_string(),
                };
                Ok(clock)
            }
            Err(BrokerError::HttpStatus { status, .. }) if status == 404 || status == 405 => {
                let now = Utc::now();
                let inferred = infer_us_market_session_with_mode(now, None, self.schedule_mode);
                Ok(MarketClock::from_session(
                    now.to_rfc3339(),
                    inferred,
                    self.schedule_mode,
                    String::new(),
                    String::new(),
                ))
            }
            Err(err) => Err(err),
        }
    }

    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
        let canonical = to_alpaca_symbol(symbol);
        let lookup_sym = parse_occ_option_symbol_full(&canonical)
            .map(|(root, _, _, _)| to_alpaca_symbol(&root))
            .unwrap_or_else(|| canonical.clone());
        let (is_proto, bytes) = self
            .get_wire(&format!("/v1/assets/{}", encode_segment(&lookup_sym)))
            .await?;
        let raw: pb::Asset = if is_proto {
            decode_pb(&bytes)?
        } else {
            let v: Value = decode_json(&bytes)?;
            let gs = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let gb = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
            let ac_raw = v
                .get("asset_class")
                .or_else(|| v.get("class"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let (ac, ac_other) = asset_class_str_to_pb(ac_raw);
            let attrs: Vec<String> = v
                .get("attributes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            let halted = attrs.iter().any(|a| a == "overnight_halted");
            let attr_overnight = attrs
                .iter()
                .any(|a| a == "overnight_tradable" || a == "24_5" || a == "overnight");
            let tradable = gb("tradable");
            let is_option = ac == pb::AssetClass::UsOption as i32;
            let explicit_overnight = v.get("overnight_tradable").and_then(Value::as_bool);
            let overnight_tradable = if is_option || !tradable || halted {
                false
            } else {
                explicit_overnight.unwrap_or(attr_overnight)
            };
            pb::Asset {
                symbol: gs("symbol"),
                broker_symbol: gs("broker_symbol"),
                asset_class: ac,
                asset_class_other: ac_other,
                name: gs("name"),
                exchange: gs("exchange"),
                status: gs("status"),
                tradable,
                marginable: gb("marginable"),
                shortable: gb("shortable"),
                easy_to_borrow: gb("easy_to_borrow"),
                fractionable: gb("fractionable"),
                overnight_tradable,
            }
        };
        Ok(AssetSpec {
            symbol: if !raw.symbol.trim().is_empty() {
                canonicalize_symbol(&raw.symbol)
            } else if !raw.broker_symbol.trim().is_empty() {
                canonicalize_symbol(&raw.broker_symbol)
            } else {
                lookup_sym
            },
            status: if raw.status.trim().is_empty() {
                "active".to_string()
            } else {
                raw.status
            },
            tradable: raw.tradable,
            marginable: raw.marginable,
            shortable: raw.shortable,
            easy_to_borrow: raw.easy_to_borrow,
            fractionable: raw.fractionable,
            asset_class: asset_class_to_str(raw.asset_class, &raw.asset_class_other),
            name: raw.name,
            overnight_tradable: raw.overnight_tradable,
        })
    }

    async fn get_daily_order_stats(
        &self,
        session_start_utc: &str,
    ) -> Result<DailyOrderStats, BrokerError> {
        let orders = self.fetch_orders_pb("all").await?;
        let session_start_dt = chrono::DateTime::parse_from_rfc3339(session_start_utc.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc));

        let mut orders_submitted_today = 0usize;
        let mut gross_notional_today_usd = FixedDecimal::ZERO;
        for o in orders {
            if pb::OrderStatus::try_from(o.status).ok() == Some(pb::OrderStatus::Rejected) {
                continue;
            }
            if let Some(start_dt) = session_start_dt {
                if let Ok(sub_dt) = chrono::DateTime::parse_from_rfc3339(o.submitted_at_utc.trim())
                {
                    if sub_dt.with_timezone(&Utc) < start_dt {
                        continue;
                    }
                }
            }
            orders_submitted_today += 1;
            let asset_type = asset_class_to_domain(o.asset_class, &o.asset_class_other);
            let mult = asset_type.contract_multiplier();
            let filled_q = pb_decimal_to_fixed(o.filled_qty).unwrap_or(FixedDecimal::ZERO);
            let ord_notional = if filled_q.is_positive() {
                opt_pos_pb_decimal(o.filled_avg_price)
                    .ok()
                    .flatten()
                    .and_then(|px| filled_q.checked_mul(px).and_then(|v| v.checked_mul(mult)).ok())
            } else {
                opt_pos_pb_decimal(o.notional)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        let q = opt_pos_pb_decimal(o.qty).ok().flatten()?;
                        let px = opt_pos_pb_decimal(o.limit_price)
                            .ok()
                            .flatten()
                            .or_else(|| opt_pos_pb_decimal(o.stop_price).ok().flatten())?;
                        q.checked_mul(px).and_then(|v| v.checked_mul(mult)).ok()
                    })
            };
            if let Some(n) = ord_notional.filter(|n| n.is_positive()) {
                gross_notional_today_usd = gross_notional_today_usd
                    .checked_add(n)
                    .unwrap_or(gross_notional_today_usd);
            }
        }
        Ok(DailyOrderStats {
            orders_submitted_today,
            gross_notional_today_usd,
        })
    }

    async fn list_recent_fills(
        &self,
        agent_order_prefix: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        let (is_proto, bytes) = self.get_wire("/v1/fills?limit=200").await?;
        let items: Vec<pb::Fill> = if is_proto {
            decode_pb::<pb::ListFillsResponse>(&bytes)?.fills
        } else {
            let v: Value = decode_json(&bytes)?;
            let arr = v
                .as_array()
                .or_else(|| v.get("fills").and_then(Value::as_array))
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let gs = |keys: &[&str]| -> String {
                    keys.iter()
                        .find_map(|k| item.get(*k).and_then(Value::as_str))
                        .unwrap_or("")
                        .to_string()
                };
                let gd =
                    |field: &str, keys: &[&str]| -> Result<Option<pb::DecimalValue>, BrokerError> {
                        Ok(Some(fixed_to_pb_decimal(parse_val_decimal(
                            field,
                            keys.iter().find_map(|k| item.get(*k)),
                        )?)?))
                    };
                out.push(pb::Fill {
                    id: gs(&["client_fill_id", "id"]),
                    order_id: gs(&["order_id", "broker_order_ref"]),
                    client_order_id: gs(&["client_order_id"]),
                    plugin_id: gs(&["plugin_id"]),
                    symbol: gs(&["symbol"]),
                    broker_symbol: gs(&["broker_symbol"]),
                    side: side_str_to_pb(&gs(&["side"])),
                    qty: gd("fill.qty", &["qty", "quantity"])?,
                    price: gd("fill.price", &["price", "fill_price", "filled_avg_price"])?,
                    executed_at_utc: gs(&["executed_at_utc", "filled_at", "transaction_time"]),
                });
            }
            out
        };

        let synced_guard = self.synced_fill_ids.lock().await;
        let mut fills = Vec::new();
        for item in items {
            if let Some(prefix) = agent_order_prefix.filter(|p| !p.is_empty()) {
                if !item.client_order_id.is_empty()
                    && !is_agent_owned_client_order_id(&item.client_order_id, prefix)
                {
                    continue;
                }
            }
            let client_fill_id = if !item.id.trim().is_empty() {
                if item.id.starts_with("gateway-") || item.id.starts_with("alpaca-") {
                    item.id.trim().to_string()
                } else {
                    format!("gateway-{}", item.id.trim())
                }
            } else if !item.order_id.trim().is_empty() {
                format!("gateway-{}", item.order_id.trim())
            } else {
                continue;
            };
            if synced_guard.contains(&client_fill_id) {
                continue;
            }
            let symbol = canonicalize_symbol(if !item.symbol.trim().is_empty() {
                &item.symbol
            } else {
                &item.broker_symbol
            });
            if symbol.is_empty() {
                continue;
            }
            let Some(side) = side_from_pb(item.side) else {
                continue;
            };
            let quantity = pb_decimal_to_fixed(item.qty)?;
            let fill_price = pb_decimal_to_fixed(item.price)?;
            if !quantity.is_positive() || !fill_price.is_positive() {
                continue;
            }
            let asset_type = if parse_occ_option_symbol_full(&symbol).is_some() {
                AssetType::Option
            } else {
                AssetType::Equity
            };
            let notional = quantity
                .checked_mul(fill_price)?
                .checked_mul(asset_type.contract_multiplier())?;
            let (option_type, strike, expiration) = if asset_type == AssetType::Option {
                match parse_occ_option_symbol(&symbol) {
                    Some((ot, st, exp)) => (Some(ot), Some(st), Some(exp)),
                    None => (None, None, None),
                }
            } else {
                (None, None, None)
            };
            let executed_at_utc = if item.executed_at_utc.trim().is_empty() {
                Utc::now().to_rfc3339()
            } else {
                item.executed_at_utc
            };
            fills.push(BrokerFill {
                client_fill_id,
                broker_order_ref: if !item.order_id.trim().is_empty() {
                    item.order_id
                } else {
                    item.id
                },
                symbol: symbol.clone(),
                asset_type,
                side,
                order_type: OrderType::Limit,
                quantity,
                fill_price,
                notional,
                fee: FixedDecimal::ZERO,
                realized_pnl: FixedDecimal::ZERO,
                option_type,
                strike,
                expiration,
                executed_at_utc,
                rationale: format!(
                    "Synced trade_gateway fill: {} {} @ {}",
                    side.as_wire_str(),
                    symbol,
                    fill_price
                ),
            });
        }
        drop(synced_guard);
        compute_chronological_realized_pnl(&mut fills);
        Ok(fills)
    }

    async fn mark_fills_synced(&self, client_fill_ids: &[String]) {
        if client_fill_ids.is_empty() {
            return;
        }
        let mut guard = self.synced_fill_ids.lock().await;
        for id in client_fill_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                guard.insert(trimmed.to_string());
            }
        }
    }

    async fn get_latest_quotes(
        &self,
        symbols: &[String],
    ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
        if symbols.is_empty() {
            return Ok(BTreeMap::new());
        }
        let joined = symbols
            .iter()
            .map(|s| encode_segment(&to_alpaca_symbol(s)))
            .collect::<Vec<_>>()
            .join(",");
        let path = format!("/v1/quotes/latest?symbols={joined}");
        let Ok((is_proto, bytes)) = self.get_wire(&path).await else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        if is_proto {
            if let Ok(resp) = decode_pb::<pb::QuotesResponse>(&bytes) {
                for q in resp.quotes {
                    let key = canonicalize_symbol(&q.symbol);
                    if key.is_empty() {
                        continue;
                    }
                    out.insert(
                        key.clone(),
                        LiveQuote {
                            symbol: key,
                            bid_price: opt_pos_pb_decimal(q.bid_price).ok().flatten(),
                            ask_price: opt_pos_pb_decimal(q.ask_price).ok().flatten(),
                            last_price: opt_pos_pb_decimal(q.last_price).ok().flatten(),
                            timestamp_utc: (!q.timestamp_utc.trim().is_empty())
                                .then_some(q.timestamp_utc),
                        },
                    );
                }
            }
        } else if let Ok(raw) = decode_json::<Value>(&bytes) {
            let target = raw.get("quotes").unwrap_or(&raw);
            if let Some(obj) = target.as_object() {
                for (sym, q) in obj {
                    let key = canonicalize_symbol(sym);
                    let bid_price = q
                        .get("bid_price")
                        .or_else(|| q.get("bid"))
                        .or_else(|| q.get("bp"))
                        .and_then(|v| parse_val_decimal("quote.bid", Some(v)).ok())
                        .filter(|d| d.is_positive());
                    let ask_price = q
                        .get("ask_price")
                        .or_else(|| q.get("ask"))
                        .or_else(|| q.get("ap"))
                        .and_then(|v| parse_val_decimal("quote.ask", Some(v)).ok())
                        .filter(|d| d.is_positive());
                    let last_price = q
                        .get("last_price")
                        .or_else(|| q.get("price"))
                        .and_then(|v| parse_val_decimal("quote.last", Some(v)).ok())
                        .filter(|d| d.is_positive());
                    let timestamp_utc = q
                        .get("timestamp_utc")
                        .or_else(|| q.get("t"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if bid_price.is_some()
                        || ask_price.is_some()
                        || last_price.is_some()
                        || timestamp_utc.is_some()
                    {
                        out.insert(
                            key.clone(),
                            LiveQuote {
                                symbol: key,
                                bid_price,
                                ask_price,
                                last_price,
                                timestamp_utc,
                            },
                        );
                    }
                }
            }
        }
        Ok(out)
    }

    async fn submit_order(
        &self,
        order: &OrderIntent,
        spot_price: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError> {
        let canonical_sym = to_alpaca_symbol(&order.symbol);
        let default_tif = if matches!(
            order.order_class,
            Some(crate::risk::OrderClass::Bracket | crate::risk::OrderClass::Oco)
        ) {
            "gtc"
        } else {
            "day"
        };
        let tif_str = order
            .time_in_force
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_tif);
        let tif_enum = match tif_str_to_pb(tif_str) {
            0 => pb::TimeInForce::Day as i32,
            other => other,
        };
        let effective_class = order.order_class.unwrap_or_default();
        // Forward take_profit/stop_loss on Bracket/Oco/Oto orders AND on Simple opening BUY orders
        // so `quantvibe-trade-gateway` persists the write-ahead exit target plan durably BEFORE
        // stripping broker-unsupported bracket fields on the wire to options/non-bracket brokers!
        let attach_wire_legs = matches!(
            effective_class,
            crate::risk::OrderClass::Bracket
                | crate::risk::OrderClass::Oco
                | crate::risk::OrderClass::Oto
        ) || (effective_class == crate::risk::OrderClass::Simple
            && order.side == OrderSide::Buy
            && !matches!(
                order.position_intent,
                Some(PositionIntentKind::BuyToClose | PositionIntentKind::SellToClose)
            ));
        let order_class_pb = match effective_class {
            crate::risk::OrderClass::Simple => pb::OrderClass::Simple as i32,
            crate::risk::OrderClass::Bracket => pb::OrderClass::Bracket as i32,
            crate::risk::OrderClass::Oco => pb::OrderClass::Oco as i32,
            crate::risk::OrderClass::Oto => pb::OrderClass::Oto as i32,
        };
        let take_profit = if attach_wire_legs {
            order
                .take_profit_price
                .map(|p| -> Result<pb::TakeProfitSpec, BrokerError> {
                    Ok(pb::TakeProfitSpec {
                        limit_price: Some(fixed_to_pb_decimal(p)?),
                    })
                })
                .transpose()?
        } else {
            None
        };
        let stop_loss = if attach_wire_legs {
            order
                .stop_loss_price
                .map(|sp| -> Result<pb::StopLossSpec, BrokerError> {
                    Ok(pb::StopLossSpec {
                        stop_price: Some(fixed_to_pb_decimal(sp)?),
                        limit_price: order
                            .stop_loss_limit_price
                            .map(fixed_to_pb_decimal)
                            .transpose()?,
                    })
                })
                .transpose()?
        } else {
            None
        };
        let mut extra = HashMap::new();
        if let Some(ref ot) = order.option_type {
            if !ot.trim().is_empty() {
                extra.insert("option_type".to_string(), ot.clone());
            }
        }
        if let Some(st) = order.strike {
            extra.insert("strike".to_string(), st.to_string());
        }
        if let Some(ref exp) = order.expiration {
            if !exp.trim().is_empty() {
                extra.insert("expiration".to_string(), exp.clone());
            }
        }

        let proto_req = pb::SubmitOrderRequest {
            plugin_id: String::new(),
            symbol: canonical_sym.clone(),
            asset_class: match order.asset_type {
                AssetType::Option => pb::AssetClass::UsOption as i32,
                _ => pb::AssetClass::UsEquity as i32,
            },
            side: side_to_pb(order.side),
            order_type: order_type_to_pb(order.order_type),
            order_class: order_class_pb,
            time_in_force: tif_enum,
            qty: Some(fixed_to_pb_decimal(order.quantity)?),
            notional: None,
            limit_price: order.limit_price.map(fixed_to_pb_decimal).transpose()?,
            stop_price: order.stop_price.map(fixed_to_pb_decimal).transpose()?,
            trail_percent: None,
            trail_price: None,
            extended_hours: order.extended_hours,
            client_order_id: order.client_order_id.clone(),
            position_intent: position_intent_to_pb(order.position_intent),
            take_profit,
            stop_loss,
            reference_price: spot_price
                .filter(|p| p.is_positive())
                .map(fixed_to_pb_decimal)
                .transpose()?,
            extra,
        };
        let encoded = proto_req.encode_to_vec();

        let (resp_status, is_proto, bytes) = match self
            .send_proto_body(reqwest::Method::POST, "/v1/orders", encoded.clone())
            .await
        {
            Ok(v) => v,
            Err(BrokerError::Transport(err)) => {
                match self.get_order_by_client_id(&order.client_order_id).await {
                    Ok(recovered) => (StatusCode::OK, true, recovered.encode_to_vec()),
                    Err(_) => return Err(BrokerError::Transport(err)),
                }
            }
            Err(BrokerError::HttpStatus { status, body }) if status == 429 || status >= 500 => {
                tokio::time::sleep(self.retry_backoff(0, None)).await;
                match self.get_order_by_client_id(&order.client_order_id).await {
                    Ok(recovered) => (StatusCode::OK, true, recovered.encode_to_vec()),
                    Err(BrokerError::HttpStatus { status: 404, .. }) => {
                        self.send_proto_body(reqwest::Method::POST, "/v1/orders", encoded)
                            .await?
                    }
                    Err(_) => return Err(BrokerError::HttpStatus { status, body }),
                }
            }
            Err(other) => return Err(other),
        };

        // HTTP 202 ACCEPTED -> queued inside `quantvibe-trade-gateway`'s Stage B operator approval queue!
        if resp_status == StatusCode::ACCEPTED {
            let pending = decode_pending_approval(is_proto, &bytes)?;
            return Ok(OrderSubmission::Pending {
                client_order_id: order.client_order_id.clone(),
                broker_order_ref: if pending.approval_id.trim().is_empty() {
                    order.client_order_id.clone()
                } else {
                    pending.approval_id
                },
                status: match pending.status.trim() {
                    "" | "pending" => "pending_approval".to_string(),
                    other => other.to_string(),
                },
            });
        }

        let created = decode_order(is_proto, &bytes)?;
        let status_str = order_status_to_str(created.status, &created.raw_status);
        let status_lower = status_str.trim().to_ascii_lowercase();
        let is_terminal = matches!(
            status_lower.as_str(),
            "filled" | "rejected" | "canceled" | "cancelled" | "expired" | "suspended" | "done_for_day"
        );
        let filled_qty = pb_decimal_to_fixed(created.filled_qty)?;
        let client_id = if created.client_order_id.is_empty() {
            order.client_order_id.clone()
        } else {
            created.client_order_id.clone()
        };

        if !is_terminal {
            return Ok(OrderSubmission::Pending {
                client_order_id: client_id,
                broker_order_ref: created.id,
                status: status_str,
            });
        }
        if !filled_qty.is_positive() {
            return Err(BrokerError::OrderRejected(format!(
                "trade_gateway order {} for {} ended with status `{status_str}` and 0 filled qty",
                created.id, canonical_sym
            )));
        }
        let fill_price = opt_pos_pb_decimal(created.filled_avg_price)?.ok_or_else(|| {
            BrokerError::OrderRejected(format!(
                "trade_gateway order {} reported filled without positive fill price",
                created.id
            ))
        })?;
        let notional = filled_qty
            .checked_mul(fill_price)?
            .checked_mul(order.asset_type.contract_multiplier())?;
        let client_fill_id = if created.id.trim().is_empty() {
            client_id
        } else {
            format!("gateway-{}", created.id.trim())
        };
        let executed_at_utc = if !created.filled_at_utc.trim().is_empty() {
            created.filled_at_utc
        } else {
            Utc::now().to_rfc3339()
        };

        Ok(OrderSubmission::Filled(Box::new(BrokerFill {
            client_fill_id,
            broker_order_ref: created.id,
            symbol: canonical_sym,
            asset_type: order.asset_type,
            side: order.side,
            order_type: order.order_type,
            quantity: filled_qty,
            fill_price,
            notional,
            fee: FixedDecimal::ZERO,
            realized_pnl: FixedDecimal::ZERO,
            option_type: order.option_type.clone(),
            strike: order.strike,
            expiration: order.expiration.clone(),
            executed_at_utc,
            rationale: order.rationale.clone(),
        })))
    }

    async fn health_check(&self) -> Result<String, BrokerError> {
        let banner = if self.is_live {
            "[LIVE REAL-MONEY]"
        } else {
            "[PAPER]"
        };
        let res = match self.get_wire("/healthz").await {
            Ok(v) => Ok(v),
            Err(BrokerError::HttpStatus { status: 404, .. }) => self.get_wire("/v1/health").await,
            Err(err) => Err(err),
        }?;
        let (is_proto, bytes) = res;
        let (ok, plugin, kill_switch) = if is_proto {
            let h = decode_pb::<pb::HealthStatus>(&bytes)?;
            (h.ok, h.plugin_id, false)
        } else {
            let v = decode_json::<Value>(&bytes).unwrap_or(Value::Null);
            let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(true);
            let plugin = v
                .get("default_plugin")
                .or_else(|| v.get("plugin_id"))
                .or_else(|| v.get("active_plugin"))
                .or_else(|| v.get("broker"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ks = v
                .get("kill_switch_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !ok {
                let detail = v
                    .get("plugin_health")
                    .and_then(|ph| ph.get("message"))
                    .and_then(Value::as_str)
                    .or_else(|| v.get("message").and_then(Value::as_str))
                    .unwrap_or("gateway reported ok=false");
                return Err(BrokerError::AccountUnhealthy(format!(
                    "trade_gateway health check unhealthy (plugin={plugin}): {}",
                    self.redact_body(detail)
                )));
            }
            (ok, plugin, ks)
        };
        if !ok {
            return Err(BrokerError::AccountUnhealthy(format!(
                "trade_gateway health check reported ok=false (plugin={plugin})"
            )));
        }
        let backend = if plugin.trim().is_empty() {
            "protobuf-gateway"
        } else {
            plugin.trim()
        };
        Ok(format!(
            "trade_gateway {banner} base_url={} plugin={backend} protocol=protobuf-v1 kill_switch={} status=ok",
            self.base_url, kill_switch
        ))
    }

    fn capabilities(&self) -> crate::broker::BrokerCapabilities {
        self.cached_capabilities
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| crate::broker::BrokerCapabilities {
                supports_equities: true,
                supports_options: true,
                supports_short: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                supports_replace: true,
                max_client_order_id_len: 64,
                dotted_share_class_symbols: true,
            })
    }

    fn format_symbol(&self, symbol: &str) -> String {
        to_alpaca_symbol(symbol)
    }

    fn validate_order_for_broker(
        &self,
        order: &OrderIntent,
        _snapshot: &AccountSnapshot,
    ) -> Result<(), String> {
        let sym = to_alpaca_symbol(&order.symbol);
        if sym.is_empty() {
            return Err("trade_gateway order symbol cannot be empty".into());
        }
        if !order.quantity.is_positive() {
            return Err("trade_gateway order quantity must be strictly positive".into());
        }
        fixed_to_pb_decimal(order.quantity)
            .map_err(|e| format!("trade_gateway quantity exceeds DecimalValue range: {e}"))?;
        if let Some(lim) = order.limit_price {
            if !lim.is_positive() {
                return Err("trade_gateway limit_price must be strictly positive".into());
            }
            fixed_to_pb_decimal(lim).map_err(|e| {
                format!("trade_gateway limit_price exceeds DecimalValue range: {e}")
            })?;
        }
        if let Some(stp) = order.stop_price {
            if !stp.is_positive() {
                return Err("trade_gateway stop_price must be strictly positive".into());
            }
            fixed_to_pb_decimal(stp).map_err(|e| {
                format!("trade_gateway stop_price exceeds DecimalValue range: {e}")
            })?;
        }
        if let Some(tp) = order.take_profit_price {
            if !tp.is_positive() {
                return Err("trade_gateway take_profit_price must be strictly positive".into());
            }
            fixed_to_pb_decimal(tp).map_err(|e| {
                format!("trade_gateway take_profit_price exceeds DecimalValue range: {e}")
            })?;
        }
        if let Some(sl) = order.stop_loss_price {
            if !sl.is_positive() {
                return Err("trade_gateway stop_loss_price must be strictly positive".into());
            }
            fixed_to_pb_decimal(sl).map_err(|e| {
                format!("trade_gateway stop_loss_price exceeds DecimalValue range: {e}")
            })?;
        }
        if let Some(sl_lim) = order.stop_loss_limit_price {
            if !sl_lim.is_positive() {
                return Err("trade_gateway stop_loss_limit_price must be strictly positive".into());
            }
            fixed_to_pb_decimal(sl_lim).map_err(|e| {
                format!("trade_gateway stop_loss_limit_price exceeds DecimalValue range: {e}")
            })?;
        }
        let cid = order.client_order_id.trim();
        if cid.len() > 64 {
            return Err(format!(
                "trade_gateway client_order_id length {} exceeds 64-character wire limit",
                cid.len()
            ));
        }
        if cid.bytes().any(|b| b.is_ascii_control()) {
            return Err("trade_gateway client_order_id contains control characters".into());
        }
        Ok(())
    }

    async fn list_fills_for_wash_sale(&self) -> Result<Vec<BrokerFill>, BrokerError> {
        let (is_proto, bytes) = self.get_wire("/v1/fills?limit=500").await?;
        let items: Vec<pb::Fill> = if is_proto {
            decode_pb::<pb::ListFillsResponse>(&bytes)?.fills
        } else {
            let v: Value = decode_json(&bytes)?;
            let arr = v
                .as_array()
                .or_else(|| v.get("fills").and_then(Value::as_array))
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let gs = |keys: &[&str]| -> String {
                    keys.iter()
                        .find_map(|k| item.get(*k).and_then(Value::as_str))
                        .unwrap_or("")
                        .to_string()
                };
                let gd =
                    |field: &str, keys: &[&str]| -> Result<Option<pb::DecimalValue>, BrokerError> {
                        Ok(Some(fixed_to_pb_decimal(parse_val_decimal(
                            field,
                            keys.iter().find_map(|k| item.get(*k)),
                        )?)?))
                    };
                out.push(pb::Fill {
                    id: gs(&["client_fill_id", "id"]),
                    order_id: gs(&["order_id", "broker_order_ref"]),
                    client_order_id: gs(&["client_order_id"]),
                    plugin_id: gs(&["plugin_id"]),
                    symbol: gs(&["symbol"]),
                    broker_symbol: gs(&["broker_symbol"]),
                    side: side_str_to_pb(&gs(&["side"])),
                    qty: gd("fill.qty", &["qty", "quantity"])?,
                    price: gd("fill.price", &["price", "fill_price", "filled_avg_price"])?,
                    executed_at_utc: gs(&["executed_at_utc", "filled_at", "transaction_time"]),
                });
            }
            out
        };

        let mut fills = Vec::new();
        for item in items {
            let symbol = canonicalize_symbol(if !item.symbol.trim().is_empty() {
                &item.symbol
            } else {
                &item.broker_symbol
            });
            if symbol.is_empty() {
                continue;
            }
            let Some(side) = side_from_pb(item.side) else {
                continue;
            };
            let quantity = pb_decimal_to_fixed(item.qty)?;
            let fill_price = pb_decimal_to_fixed(item.price)?;
            if !quantity.is_positive() || !fill_price.is_positive() {
                continue;
            }
            let asset_type = if parse_occ_option_symbol_full(&symbol).is_some() {
                AssetType::Option
            } else {
                AssetType::Equity
            };
            let notional = quantity
                .checked_mul(fill_price)?
                .checked_mul(asset_type.contract_multiplier())?;
            let (option_type, strike, expiration) = if asset_type == AssetType::Option {
                match parse_occ_option_symbol(&symbol) {
                    Some((ot, st, exp)) => (Some(ot), Some(st), Some(exp)),
                    None => (None, None, None),
                }
            } else {
                (None, None, None)
            };
            let executed_at_utc = if item.executed_at_utc.trim().is_empty() {
                Utc::now().to_rfc3339()
            } else {
                item.executed_at_utc
            };
            fills.push(BrokerFill {
                client_fill_id: item.id,
                broker_order_ref: item.order_id,
                symbol,
                asset_type,
                side,
                order_type: OrderType::Limit,
                quantity,
                fill_price,
                notional,
                fee: FixedDecimal::ZERO,
                realized_pnl: FixedDecimal::ZERO,
                option_type,
                strike,
                expiration,
                executed_at_utc,
                rationale: String::new(),
            });
        }
        Ok(fills)
    }

    async fn fetch_gateway_wash_sale_cooldowns(
        &self,
    ) -> Option<Vec<crate::wash_sale::WashSaleCooldown>> {
        let val = tokio::time::timeout(
            Duration::from_secs(2),
            self.send_json_request(reqwest::Method::GET, "/v1/wash-sales", None),
        )
        .await
        .ok()?
        .ok()?;
        let arr = val.get("cooldowns")?.clone();
        serde_json::from_value::<Vec<crate::wash_sale::WashSaleCooldown>>(arr).ok()
    }

    async fn fetch_gateway_risk_clamp(&self) -> Option<GatewayRiskClamp> {
        let prefs = tokio::time::timeout(Duration::from_secs(2), self.get_gateway_preferences())
            .await
            .ok()?
            .ok()?;
        let max_single = FixedDecimal::from_f64_checked(prefs.max_single_position_pct).ok()?;
        let max_notional = if prefs.max_order_notional > 0.0 && prefs.max_order_notional.is_finite()
        {
            FixedDecimal::from_f64_checked(prefs.max_order_notional).ok()
        } else {
            None
        };
        Some(GatewayRiskClamp {
            max_single_position_pct: max_single,
            max_order_notional_usd: max_notional,
            allow_short_equity: prefs.allow_short_equity,
            allow_options: prefs.allow_options,
            allow_extended_hours: prefs.allow_extended_hours,
            require_approval: prefs.require_approval,
            require_bracket_on_entry: prefs.require_bracket_on_entry,
            wash_sale_policy: prefs.wash_sale_policy,
        })
    }

    fn is_live(&self) -> bool {
        self.is_live
    }

    fn resolved_base_url(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn name(&self) -> &'static str {
        if self.is_live {
            "trade_gateway_live"
        } else {
            "trade_gateway_paper"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trade_gateway_url_validator_enforces_ssrf_and_https_rules() {
        assert!(validate_trade_gateway_url("http://127.0.0.1:8788").is_ok());
        assert!(validate_trade_gateway_url("http://localhost:8788").is_ok());
        assert!(validate_trade_gateway_url("http://quantvibe-trade-gateway:8788").is_ok());
        assert!(validate_trade_gateway_url("http://192.168.1.20:8788").is_ok());
        assert!(validate_trade_gateway_url("https://trade-plugin.example.workers.dev").is_ok());

        for bad in [
            "",
            "http://trade-plugin.example.workers.dev",
            "http://169.254.169.254/latest",
            "https://user:pass@gw.mybroker.example",
            "https://gw.mybroker.example?x=1",
            "https://gw.mybroker.example.",
            "ftp://127.0.0.1:8788",
        ] {
            assert!(
                validate_trade_gateway_url(bad).is_err(),
                "expected URL `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn trade_gateway_protobuf_messages_match_v1_decimal_value_and_enums() {
        let req = pb::SubmitOrderRequest {
            plugin_id: "alpaca".into(),
            symbol: "BRK.B".into(),
            asset_class: pb::AssetClass::UsEquity as i32,
            side: pb::OrderSide::Buy as i32,
            order_type: pb::OrderType::Limit as i32,
            order_class: pb::OrderClass::Simple as i32,
            time_in_force: pb::TimeInForce::Day as i32,
            qty: Some(pb::DecimalValue { units: 2, nanos: 0 }),
            notional: None,
            limit_price: Some(pb::DecimalValue {
                units: 475,
                nanos: 250_000_000,
            }),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: "qv-12345678-abc".into(),
            position_intent: pb::PositionIntent::BuyToOpen as i32,
            take_profit: None,
            stop_loss: None,
            reference_price: Some(pb::DecimalValue {
                units: 475,
                nanos: 0,
            }),
            extra: HashMap::new(),
        };
        let bytes = req.encode_to_vec();
        let decoded = pb::SubmitOrderRequest::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded, req);
        assert_eq!(
            pb_decimal_to_fixed(decoded.limit_price).unwrap(),
            FixedDecimal::from_str_exact("475.25").unwrap()
        );
    }

    #[test]
    fn trade_gateway_enforces_four_lock_gate_and_redacts_token_in_debug() {
        let secret = "gw-secret-canary-token-99887766";
        assert!(TradeGatewayBroker::new(
            "http://127.0.0.1:8788".into(),
            Some(secret.into()),
            ExecutionEnv::Live,
            false,
            false,
            true,
        )
        .is_err());

        let broker = TradeGatewayBroker::new(
            "http://127.0.0.1:8788".into(),
            Some(secret.into()),
            ExecutionEnv::Paper,
            true,
            false,
            false,
        )
        .unwrap();
        let dbg = format!("{broker:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn set_gateway_kill_switch_sends_canonical_enabled_field() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp_body = r#"{"enabled":true,"reason":"emergency test"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            raw
        });

        let broker = TradeGatewayBroker::new(
            format!("http://{addr}"),
            Some("gw-test-token-1234567890".into()),
            ExecutionEnv::Paper,
            true,
            false,
            false,
        )
        .unwrap();

        let resp = broker
            .set_gateway_kill_switch(true, "emergency test")
            .await
            .unwrap();
        assert_eq!(resp["enabled"], true);

        let raw_req = server.await.unwrap();
        assert!(raw_req.starts_with("POST /v1/kill-switch "));
        let body_str = raw_req.split("\r\n\r\n").nth(1).unwrap_or("");
        let sent: Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(sent["enabled"], true);
        assert_eq!(sent["reason"], "emergency test");
        assert!(sent.get("active").is_none());
    }
}
