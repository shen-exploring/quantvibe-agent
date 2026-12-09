pub mod alpaca;
pub mod gateway;
pub mod paper_sim;

use crate::decimal::{DecimalError, FixedDecimal};
use crate::risk::{AccountSnapshot, AssetType, OrderIntent, OrderSide, OrderType};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("live safety 4-lock gate blocked execution: {0}")]
    LiveSafetyGateBlocked(String),
    #[error("missing or mismatched broker credentials: {0}")]
    MissingCredentials(String),
    #[error("paper_sim broker disallowed in runtime execution: {0}")]
    PaperSimDisallowed(String),
    #[error("account health check failed: {0}")]
    AccountUnhealthy(String),
    #[error("broker HTTP error ({status}): {body}")]
    HttpStatus { status: u16, body: String },
    #[error("broker transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("decimal conversion error: {0}")]
    Decimal(#[from] DecimalError),
    #[error("broker order rejected: {0}")]
    OrderRejected(String),
    #[error("broker persistence I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("broker state serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenOrder {
    pub broker_order_ref: String,
    pub client_order_id: String,
    pub symbol: String,
    pub asset_type: AssetType,
    pub side: OrderSide,
    pub order_type: OrderType,
    pub quantity: FixedDecimal,
    pub filled_quantity: FixedDecimal,
    pub remaining_quantity: FixedDecimal,
    #[serde(default)]
    pub notional: Option<FixedDecimal>,
    pub limit_price: Option<FixedDecimal>,
    pub stop_price: Option<FixedDecimal>,
    pub status: String,
    #[serde(default)]
    pub order_class: Option<String>,
    #[serde(default)]
    pub time_in_force: Option<String>,
    pub submitted_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_order_id: Option<String>,
}

/// Optional order replacement request sent to brokers (`PATCH /v1/orders/{id}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceOrderRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantity: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trail: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_in_force: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_order_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderStatusSnapshot {
    pub broker_order_ref: String,
    pub client_order_id: String,
    pub symbol: String,
    pub status: String,
    pub quantity: FixedDecimal,
    pub filled_quantity: FixedDecimal,
    pub filled_avg_price: Option<FixedDecimal>,
    pub filled_at_utc: Option<String>,
}

impl OrderStatusSnapshot {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "filled" | "canceled" | "cancelled" | "expired" | "rejected" | "suspended" | "done_for_day"
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketClock {
    pub timestamp_utc: String,
    pub is_open: bool,
    pub next_open_utc: String,
    pub next_close_utc: String,
    #[serde(default)]
    pub session_phase: String,
    #[serde(default)]
    pub can_trade_equities: bool,
    #[serde(default)]
    pub can_trade_options: bool,
    #[serde(default)]
    pub is_extended_hours: bool,
    #[serde(default)]
    pub schedule_mode: String,
}

impl MarketClock {
    pub fn from_session(
        timestamp_utc: String,
        session: crate::permission::MarketSession,
        mode: crate::permission::ScheduleMode,
        next_open_utc: String,
        next_close_utc: String,
    ) -> Self {
        Self {
            timestamp_utc,
            is_open: session == crate::permission::MarketSession::Regular,
            next_open_utc,
            next_close_utc,
            session_phase: session.as_phase_str().to_string(),
            can_trade_equities: session.can_trade_equities(),
            can_trade_options: session.can_trade_options(),
            is_extended_hours: session.is_extended_hours(),
            schedule_mode: mode.as_str().to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSpec {
    pub symbol: String,
    pub status: String,
    pub tradable: bool,
    pub marginable: bool,
    pub shortable: bool,
    pub easy_to_borrow: bool,
    pub fractionable: bool,
    pub asset_class: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub overnight_tradable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveQuote {
    pub symbol: String,
    pub bid_price: Option<FixedDecimal>,
    pub ask_price: Option<FixedDecimal>,
    pub last_price: Option<FixedDecimal>,
    pub timestamp_utc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DailyOrderStats {
    pub orders_submitted_today: usize,
    pub gross_notional_today_usd: FixedDecimal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerFill {
    pub client_fill_id: String,
    pub broker_order_ref: String,
    pub symbol: String,
    pub asset_type: AssetType,
    pub side: OrderSide,
    pub order_type: OrderType,
    pub quantity: FixedDecimal,
    pub fill_price: FixedDecimal,
    pub notional: FixedDecimal,
    pub fee: FixedDecimal,
    pub realized_pnl: FixedDecimal,
    pub option_type: Option<String>,
    pub strike: Option<FixedDecimal>,
    pub expiration: Option<String>,
    pub executed_at_utc: String,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderSubmission {
    /// Order settled terminally with real positive filled quantity and verified `filled_avg_price`.
    Filled(Box<BrokerFill>),
    /// Order was accepted by the broker and is resting, pending, or partially filled (non-terminal).
    Pending {
        client_order_id: String,
        broker_order_ref: String,
        status: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRiskClamp {
    pub max_single_position_pct: FixedDecimal,
    pub max_order_notional_usd: Option<FixedDecimal>,
    pub allow_short_equity: bool,
    pub allow_options: bool,
    pub allow_extended_hours: bool,
    pub require_approval: bool,
    pub require_bracket_on_entry: bool,
    #[serde(default)]
    pub wash_sale_policy: crate::wash_sale::WashSalePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerCapabilities {
    pub supports_equities: bool,
    pub supports_options: bool,
    pub supports_short: bool,
    pub supports_fractional: bool,
    pub supports_extended_hours: bool,
    pub supports_bracket_orders: bool,
    pub supports_oco_orders: bool,
    pub supports_replace: bool,
    pub max_client_order_id_len: usize,
    pub dotted_share_class_symbols: bool,
}

impl Default for BrokerCapabilities {
    fn default() -> Self {
        Self {
            supports_equities: true,
            supports_options: true,
            supports_short: true,
            supports_fractional: true,
            supports_extended_hours: true,
            supports_bracket_orders: true,
            supports_oco_orders: true,
            supports_replace: false,
            max_client_order_id_len: 64,
            dotted_share_class_symbols: true,
        }
    }
}

#[async_trait]
pub trait Broker: Send + Sync {
    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError>;

    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError>;

    async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError>;

    /// Atomically replaces a resting open order's limit/stop/stop-limit price or quantity.
    async fn replace_order(
        &self,
        _broker_order_ref: &str,
        _req: &ReplaceOrderRequest,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        Err(BrokerError::OrderRejected(
            "broker does not support atomic order replace".to_string(),
        ))
    }

    /// Registers a programmatic order-fill callback URL on the backing trade gateway (no-op on direct brokers).
    async fn register_fill_callback(&self, _callback_url: &str) -> Result<(), BrokerError> {
        Ok(())
    }

    /// Refreshes and returns live active broker plugin capabilities (e.g. `supports_bracket_orders`,
    /// `supports_oco_orders`) from `trade_gateway` `/v1/plugins` when available.
    async fn fetch_active_capabilities(&self) -> BrokerCapabilities {
        self.capabilities()
    }

    async fn get_order_status(
        &self,
        broker_order_ref: &str,
    ) -> Result<OrderStatusSnapshot, BrokerError>;

    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError>;

    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError>;

    async fn get_daily_order_stats(
        &self,
        _session_start_utc: &str,
    ) -> Result<DailyOrderStats, BrokerError> {
        Ok(DailyOrderStats::default())
    }

    async fn list_recent_fills(
        &self,
        agent_order_prefix: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError>;

    /// Lists trailing broker fills WITHOUT filtering out already-synced fill IDs so 30-day IRS
    /// wash-sale cooldowns can always be reconstructed directly from broker truth even after a
    /// local DB wipe or across multiple cycles.
    async fn list_fills_for_wash_sale(&self) -> Result<Vec<BrokerFill>, BrokerError> {
        self.list_recent_fills(None).await
    }

    /// Optional gateway-computed active 30-day wash-sale cooldowns (`GET /v1/wash-sales`).
    async fn fetch_gateway_wash_sale_cooldowns(
        &self,
    ) -> Option<Vec<crate::wash_sale::WashSaleCooldown>> {
        None
    }

    async fn mark_fills_synced(&self, _client_fill_ids: &[String]) {}

    /// Fetches live bid/ask/timestamp quotes for the given symbols when supported by the broker.
    /// Defaults to empty so simulators/mocks degrade cleanly to platform quotes.
    async fn get_latest_quotes(
        &self,
        _symbols: &[String],
    ) -> Result<std::collections::BTreeMap<String, LiveQuote>, BrokerError> {
        Ok(std::collections::BTreeMap::new())
    }

    async fn submit_order(
        &self,
        order: &OrderIntent,
        spot_price: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError>;

    async fn update_mark_prices(&self, _marks: &BTreeMap<String, FixedDecimal>) {}

    async fn health_check(&self) -> Result<String, BrokerError>;

    /// Declares broker-layer execution capabilities without weakening common-layer risk rules.
    fn capabilities(&self) -> BrokerCapabilities {
        BrokerCapabilities::default()
    }

    /// Formats a canonical symbol for this broker's wire protocol (e.g. `BRK-B` -> `BRK.B`).
    fn format_symbol(&self, symbol: &str) -> String {
        crate::symbols::canonicalize_symbol(symbol)
    }

    /// Additive broker-layer order validation invoked AFTER common Stage A / Stage B enforcement.
    /// Brokers may reject broker-incompatible parameters (e.g. TIF/fractional/client-id length)
    /// but can NEVER relax or bypass common-layer risk caps.
    fn validate_order_for_broker(
        &self,
        _order: &OrderIntent,
        _snapshot: &AccountSnapshot,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Optional broker/gateway-enforced risk clamp fetched at cycle start so Stage A and the
    /// AI prompt stay aligned with hard gateway trading preferences (can ONLY tighten, never relax).
    async fn fetch_gateway_risk_clamp(&self) -> Option<GatewayRiskClamp> {
        None
    }

    fn is_simulated(&self) -> bool {
        false
    }

    fn is_live(&self) -> bool {
        false
    }

    fn resolved_base_url(&self) -> Option<&str> {
        None
    }

    fn name(&self) -> &'static str;
}
