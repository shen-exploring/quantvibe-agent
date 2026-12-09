//! Comprehensive integration & joint two-binary E2E tests for:
//! 1. Always-ON Opposite-Side Wash-Trade Cross Guard (`WASH_TRADE_OPPOSITE_ORDER_CONFLICT`)
//! 2. Configurable IRS 30-Day Wash-Sale Protection (`block` default | `warn` | `off`), including
//!    underlying <-> CALL equivalence, T+10 block/warn/off, T+31 unlock, profitable close exempt,
//!    closing SELL always allowed, prompt banner injection in BOTH `block` and `warn`, and recovery
//!    from broker fill history after local DB/state wipe!
//! 3. Partial-fill upsizing (`3/10` -> `10/10`) in `ExitOrderManager::on_entry_fill` &
//!    `poll_pending_exit_plans`, concurrent callback+monitor serialization (ZERO duplicate sells),
//!    and `Ok(empty position)` guard against naked shorts.
//! 4. Agent Control UI `GET /api/state` + `POST /api/config` `wash_sale_policy` round-trip, invalid
//!    enum `400` rejection, and gateway `block` overriding looser agent `warn`.
//! 5. REAL Joint Two-Binary E2E Test pairing compiled `quantvibe-trade-gateway` binary (`papersim`)
//!    + `quantvibe-agent` (`TradeGatewayBroker` + `spawn_callback_listener`) over loopback HTTP/Protobuf!

use async_trait::async_trait;
use chrono::{Datelike, Duration as ChronoDuration, TimeZone, Utc};
use http::StatusCode;
use quant_agent::adapters::agent_swarm::build_swarm_prompt;
use quant_agent::adapters::codex::build_codex_prompt;
use quant_agent::adapters::openai::build_openai_system_prompt;
use quant_agent::adapters::{AdapterDecision, AdapterError, CycleContext, DecisionAdapter};
use quant_agent::approvals::ApprovalQueue;
use quant_agent::broker::gateway::TradeGatewayBroker;
use quant_agent::broker::{
    AssetSpec, Broker, BrokerCapabilities, BrokerError, BrokerFill, LiveQuote, MarketClock,
    OpenOrder, OrderStatusSnapshot, OrderSubmission, ReplaceOrderRequest,
};
use quant_agent::config::{AgentConfig, BrokerKind, ExecutionEnv, RiskOverrides};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{run_once_cycle, CycleOptions};
use quant_agent::exit_manager::{
    spawn_callback_listener, ExitFillOutcome, ExitOrderManager, FillCallbackHandlerContext,
    OrderFillCallbackEvent,
};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{
    evaluate_order_batch_with_context, AccountSnapshot, AssetType, OrderClass, OrderIntent,
    OrderSide, OrderType, PositionIntentKind, PositionSnapshot, RiskEvalContext, RiskPolicy,
};
use quant_agent::secrets::SecretStore;
use quant_agent::state::{
    resolve_runtime_state_path, PendingExitPlan, PendingExitPlanStatus, RuntimeStateStore,
};
use quant_agent::templates::get_bundled_template;
use quant_agent::ui::{spawn_ui_server, UiControlState};
use quant_agent::ui_config::{UiHistoryStore, UiOverridesStore};
use quant_agent::wash_sale::{reconstruct_wash_sale_cooldowns, WashSaleCooldown, WashSalePolicy};
use quant_agent::wire::AutoTradeRunAnalysisProto;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn mk_fill(
    fid: &str,
    oid: &str,
    sym: &str,
    side: OrderSide,
    qty: &str,
    px: &str,
    ts: String,
) -> BrokerFill {
    let q = fd(qty);
    let p = fd(px);
    BrokerFill {
        client_fill_id: fid.into(),
        broker_order_ref: oid.into(),
        symbol: sym.into(),
        asset_type: AssetType::Equity,
        side,
        order_type: OrderType::Limit,
        quantity: q,
        fill_price: p,
        notional: q.checked_mul(p).unwrap(),
        fee: FixedDecimal::ZERO,
        realized_pnl: FixedDecimal::ZERO,
        option_type: None,
        strike: None,
        expiration: None,
        executed_at_utc: ts,
        rationale: String::new(),
    }
}

fn make_bracket_buy(cid: &str, sym: &str, qty: &str, lim: &str, tp: &str, sl: &str) -> OrderIntent {
    OrderIntent {
        client_order_id: cid.into(),
        symbol: sym.into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(fd(lim)),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("gtc".into()),
        order_class: Some(OrderClass::Bracket),
        take_profit_price: Some(fd(tp)),
        stop_loss_price: Some(fd(sl)),
        stop_loss_limit_price: None,
        rationale: "wash-sale test buy".into(),
    }
}

fn make_long_call(cid: &str, occ: &str, qty: &str, lim: &str, tp: &str) -> OrderIntent {
    OrderIntent {
        client_order_id: cid.into(),
        symbol: occ.into(),
        asset_type: AssetType::Option,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(fd(lim)),
        stop_price: None,
        option_type: Some("CALL".into()),
        strike: Some(fd("140")),
        expiration: Some("2026-12-18".into()),
        position_intent: Some(PositionIntentKind::BuyToOpen),
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: Some(fd(tp)),
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "wash-sale test call".into(),
    }
}

fn healthy_snapshot(positions: Vec<PositionSnapshot>) -> AccountSnapshot {
    AccountSnapshot {
        as_of_utc: "2026-06-11T15:00:00Z".into(),
        equity_nav: fd("100000"),
        cash: fd("80000"),
        buying_power: fd("80000"),
        last_equity: fd("100000"),
        positions,
        options_trading_level: Some(3),
        shorting_enabled: true,
        account_status: "ACTIVE".into(),
        ..Default::default()
    }
}

#[test]
fn opposite_side_wash_trade_cross_guard_rejects_crossing_orders_always_on() {
    let policy = RiskPolicy {
        wash_sale_policy: WashSalePolicy::Off, // Cross guard MUST stay ON even when 30-day guard is off!
        ..Default::default()
    };
    let snap = healthy_snapshot(vec![PositionSnapshot {
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        quantity: fd("10"),
        avg_cost: fd("120"),
        mark_price: fd("130"),
        market_value: fd("1300"),
        unrealized_pnl: fd("100"),
        option_type: None,
        strike: None,
        expiration: None,
    }]);
    let mut spots = BTreeMap::new();
    spots.insert("NVDA".into(), fd("130"));

    // Resting SELL LIMIT @ $130.00
    let resting_sell = OpenOrder {
        broker_order_ref: "ord-sell-1".into(),
        client_order_id: "exit_entry-1_auto".into(),
        parent_order_id: None,
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        order_class: Some("simple".into()),
        quantity: fd("5"),
        filled_quantity: FixedDecimal::ZERO,
        remaining_quantity: fd("5"),
        limit_price: Some(fd("130.00")),
        stop_price: None,
        notional: None,
        time_in_force: Some("gtc".into()),
        status: "accepted".into(),
        submitted_at_utc: None,
    };

    let ctx = RiskEvalContext {
        now_utc: Utc.with_ymd_and_hms(2026, 6, 11, 15, 0, 0).unwrap(),
        open_orders: std::slice::from_ref(&resting_sell),
        agent_order_prefix: Some("qv-ag1-"),
        ..Default::default()
    };

    // 1. Crossing BUY LIMIT @ $130.00 (>= $130.00 resting SELL) -> REJECTED!
    let cross_buy = make_bracket_buy("qv-ag1-buy-cross", "NVDA", "2", "130.00", "150.00", "120.00");
    let res_cross = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![cross_buy], &ctx);
    assert_eq!(res_cross.approved.len(), 0);
    assert_eq!(res_cross.rejected[0].code, "WASH_TRADE_OPPOSITE_ORDER_CONFLICT");

    // 2. Non-crossing BUY LIMIT @ $128.00 (< $130.00 resting SELL) -> ALLOWED!
    let safe_buy = make_bracket_buy("qv-ag1-buy-safe", "NVDA", "2", "128.00", "150.00", "118.00");
    let res_safe = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![safe_buy], &ctx);
    assert_eq!(res_safe.approved.len(), 1, "rejected: {:?}", res_safe.rejected);

    // 3. Closing SELL LIMIT @ $125.00 crossing foreign resting BUY LIMIT @ $128.00 -> REJECTED!
    let foreign_buy = OpenOrder {
        broker_order_ref: "ord-foreign-buy".into(),
        client_order_id: "manual-buy-1".into(),
        parent_order_id: None,
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: Some("simple".into()),
        quantity: fd("2"),
        filled_quantity: FixedDecimal::ZERO,
        remaining_quantity: fd("2"),
        limit_price: Some(fd("128.00")),
        stop_price: None,
        notional: None,
        time_in_force: Some("day".into()),
        status: "accepted".into(),
        submitted_at_utc: None,
    };
    let ctx_buy = RiskEvalContext {
        now_utc: Utc.with_ymd_and_hms(2026, 6, 11, 15, 0, 0).unwrap(),
        open_orders: std::slice::from_ref(&foreign_buy),
        agent_order_prefix: Some("qv-ag1-"),
        ..Default::default()
    };
    let cross_sell = OrderIntent {
        client_order_id: "qv-ag1-sell-cross".into(),
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        quantity: fd("5"),
        limit_price: Some(fd("125.00")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "closing sell crossing resting buy".into(),
    };
    let res_sell_cross =
        evaluate_order_batch_with_context(&policy, &snap, &spots, vec![cross_sell], &ctx_buy);
    assert_eq!(res_sell_cross.approved.len(), 0);
    assert_eq!(res_sell_cross.rejected[0].code, "WASH_TRADE_OPPOSITE_ORDER_CONFLICT");
}

#[test]
fn irs_30_day_wash_sale_policy_block_warn_off_call_equivalence_profit_exempt_and_t31() {
    // Default policy MUST be Block!
    let default_policy = RiskPolicy::default();
    assert_eq!(default_policy.wash_sale_policy, WashSalePolicy::Block);

    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 15, 0, 0).unwrap();
    let t10 = t0 + ChronoDuration::days(10);
    let t31 = t0 + ChronoDuration::days(31);

    // Realized LOSS on NVDA at T0 (buy @ 140, sell @ 120 = -$200),
    // Realized PROFIT on AAPL at T0 (buy @ 180, sell @ 210 = +$300).
    let fills = vec![
        mk_fill("f-nvda-buy", "ord-nvda-buy", "NVDA", OrderSide::Buy, "10", "140", (t0 - ChronoDuration::hours(2)).to_rfc3339()),
        mk_fill("f-nvda-sell-loss", "ord-nvda-sell", "NVDA", OrderSide::Sell, "10", "120", t0.to_rfc3339()),
        mk_fill("f-aapl-buy", "ord-aapl-buy", "AAPL", OrderSide::Buy, "10", "180", (t0 - ChronoDuration::hours(2)).to_rfc3339()),
        mk_fill("f-aapl-sell-gain", "ord-aapl-sell", "AAPL", OrderSide::Sell, "10", "210", t0.to_rfc3339()),
    ];

    let cd_t10 = reconstruct_wash_sale_cooldowns(&fills, &[], t10);
    assert_eq!(cd_t10.len(), 1, "only NVDA loss should trigger cooldown: {cd_t10:?}");
    assert_eq!(cd_t10[0].symbol, "NVDA");
    assert_eq!(cd_t10[0].loss_date_et, "2026-06-01");
    assert_eq!(cd_t10[0].safe_reentry_date, "2026-07-02");

    let cd_t31 = reconstruct_wash_sale_cooldowns(&fills, &[], t31);
    assert!(cd_t31.is_empty(), "cooldown must expire on day 31: {cd_t31:?}");

    let policy = RiskPolicy {
        allow_options: true,
        max_options_allocation_pct: fd("0.15"),
        ..Default::default()
    };
    let snap = healthy_snapshot(vec![PositionSnapshot {
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        quantity: fd("5"),
        avg_cost: fd("125"),
        mark_price: fd("130"),
        market_value: fd("650"),
        unrealized_pnl: fd("25"),
        option_type: None,
        strike: None,
        expiration: None,
    }]);
    let mut spots = BTreeMap::new();
    spots.insert("NVDA".into(), fd("130"));
    spots.insert("AAPL".into(), fd("210"));
    spots.insert("NVDA261218C00140000".into(), fd("6.50"));

    let ctx_t10 = RiskEvalContext {
        now_utc: t10,
        wash_sale_cooldowns: &cd_t10,
        ..Default::default()
    };

    let buy_nvda = make_bracket_buy("qv-b1", "NVDA", "2", "130", "150", "118");
    let buy_nvda_call = make_long_call("qv-c1", "NVDA261218C00140000", "1", "6.50", "9.50");
    let buy_aapl = make_bracket_buy("qv-a1", "AAPL", "2", "210", "240", "195");
    let close_nvda = OrderIntent {
        client_order_id: "qv-close1".into(),
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        quantity: fd("5"),
        limit_price: Some(fd("130")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "risk-reducing close".into(),
    };

    // 1. Default `block` mode: BUY NVDA & BUY_TO_OPEN NVDA CALL blocked; AAPL (profit) & closing SELL NVDA allowed!
    let ev_block = evaluate_order_batch_with_context(
        &policy,
        &snap,
        &spots,
        vec![buy_nvda.clone(), buy_nvda_call.clone(), buy_aapl.clone(), close_nvda.clone()],
        &ctx_t10,
    );
    assert_eq!(ev_block.approved.len(), 2, "approved: {:?}", ev_block.approved);
    assert_eq!(ev_block.rejected.len(), 2, "rejected: {:?}", ev_block.rejected);
    assert!(ev_block.rejected.iter().all(|r| r.code == "WASH_SALE_COOLDOWN_ACTIVE"));
    assert!(ev_block.rejected.iter().all(|r| r.reason.contains("2026-07-02")));

    // 2. `warn` mode: BUY NVDA & BUY_TO_OPEN NVDA CALL allowed through Stage A!
    let mut warn_policy = policy.clone();
    warn_policy.wash_sale_policy = WashSalePolicy::Warn;
    let ev_warn = evaluate_order_batch_with_context(
        &warn_policy,
        &snap,
        &spots,
        vec![buy_nvda.clone(), buy_nvda_call.clone()],
        &ctx_t10,
    );
    assert_eq!(ev_warn.approved.len(), 2, "warn rejected: {:?}", ev_warn.rejected);

    // 3. Prompt banner injection verified across ALL 3 AI adapters in BOTH `block` and `warn`, absent in `off`!
    for (mode, expect_banner) in [
        (WashSalePolicy::Block, true),
        (WashSalePolicy::Warn, true),
        (WashSalePolicy::Off, false),
    ] {
        let mut p = policy.clone();
        p.wash_sale_policy = mode;
        let cycle_ctx = CycleContext {
            run_id: "r-ws".into(),
            agent_id: "ag-ws".into(),
            template: get_bundled_template("system-short-term-alpha").unwrap(),
            account: snap.clone(),
            open_orders: vec![],
            quotes: BTreeMap::new(),
            ground_truth: BTreeMap::new(),
            desk_cards: BTreeMap::new(),
            symbols: vec!["NVDA".into()],
            benchmark_symbol: "SPY".into(),
            risk_policy: p,
            market_session: None,
            permission_summary: None,
            permission_feedback: vec![],
            unprotected_holdings: vec![],
            wash_sale_cooldowns: cd_t10.clone(),
            watched_symbols: vec![],
            option_chains: BTreeMap::new(),
        };
        let p_oai = build_openai_system_prompt(&cycle_ctx);
        let p_codex = build_codex_prompt(&cycle_ctx).unwrap();
        let p_swarm = build_swarm_prompt(&cycle_ctx, "agent_acp").unwrap();
        for (name, txt) in [("openai", p_oai), ("codex", p_codex), ("swarm", p_swarm)] {
            assert_eq!(
                txt.contains("WASH_SALE_COOLDOWN NVDA"),
                expect_banner,
                "adapter {name} mode {mode:?} prompt banner mismatch"
            );
            if expect_banner {
                assert!(txt.contains("2026-07-02"));
            }
        }
    }

    // 4. At T+31 days under `block`, BUY NVDA & BUY_TO_OPEN NVDA CALL are allowed again!
    let ctx_t31 = RiskEvalContext {
        now_utc: t31,
        wash_sale_cooldowns: &cd_t31,
        ..Default::default()
    };
    let ev_t31 = evaluate_order_batch_with_context(
        &policy,
        &snap,
        &spots,
        vec![buy_nvda, buy_nvda_call],
        &ctx_t31,
    );
    assert_eq!(ev_t31.approved.len(), 2, "T+31 rejected: {:?}", ev_t31.rejected);
}

#[derive(Default)]
struct WipeRecoveryBrokerState {
    positions: Vec<PositionSnapshot>,
    open_orders: Vec<OpenOrder>,
    order_statuses: BTreeMap<String, OrderStatusSnapshot>,
    fills: Vec<BrokerFill>,
    submitted: Vec<OrderIntent>,
    replaced: Vec<(String, ReplaceOrderRequest)>,
    seq: u64,
}

struct WipeRecoveryBroker {
    state: Arc<Mutex<WipeRecoveryBrokerState>>,
}

impl WipeRecoveryBroker {
    fn new(fills: Vec<BrokerFill>) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(WipeRecoveryBrokerState {
                fills,
                ..Default::default()
            })),
        })
    }
}

#[async_trait]
impl Broker for WipeRecoveryBroker {
    fn name(&self) -> &'static str {
        "wipe_recovery_mock"
    }
    fn is_live(&self) -> bool {
        false
    }
    fn capabilities(&self) -> BrokerCapabilities {
        BrokerCapabilities {
            supports_equities: true,
            supports_options: true,
            supports_short: false,
            supports_fractional: false,
            supports_extended_hours: true,
            supports_bracket_orders: true,
            supports_oco_orders: true,
            supports_replace: true,
            dotted_share_class_symbols: false,
            max_client_order_id_len: 48,
        }
    }
    async fn health_check(&self) -> Result<String, BrokerError> {
        Ok("ok".into())
    }
    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
        Ok(MarketClock {
            timestamp_utc: "2026-12-08T15:30:00Z".into(),
            is_open: true,
            next_open_utc: "2026-12-09T14:30:00Z".into(),
            next_close_utc: "2026-12-08T21:00:00Z".into(),
            session_phase: "regular".into(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".into(),
        })
    }
    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
        Ok(AssetSpec {
            symbol: symbol.into(),
            asset_class: "us_equity".into(),
            name: symbol.into(),
            tradable: true,
            fractionable: false,
            shortable: true,
            easy_to_borrow: true,
            marginable: true,
            overnight_tradable: true,
            status: "active".into(),
        })
    }
    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
        let st = self.state.lock().unwrap();
        Ok(healthy_snapshot(st.positions.clone()))
    }
    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
        Ok(self.state.lock().unwrap().open_orders.clone())
    }
    async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.open_orders.retain(|o| o.broker_order_ref != broker_order_ref);
        Ok(())
    }
    async fn get_order_status(&self, id: &str) -> Result<OrderStatusSnapshot, BrokerError> {
        let st = self.state.lock().unwrap();
        if let Some(snap) = st.order_statuses.get(id) {
            return Ok(snap.clone());
        }
        Ok(OrderStatusSnapshot {
            broker_order_ref: id.into(),
            client_order_id: format!("cid-{id}"),
            symbol: "NVDA".into(),
            status: "accepted".into(),
            quantity: FixedDecimal::ZERO,
            filled_quantity: FixedDecimal::ZERO,
            filled_avg_price: None,
            filled_at_utc: None,
        })
    }
    async fn replace_order(
        &self,
        broker_order_ref: &str,
        req: &ReplaceOrderRequest,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.replaced.push((broker_order_ref.into(), req.clone()));
        st.seq += 1;
        let new_id = format!("rep-{}", st.seq);
        let mut sym = String::new();
        let mut qty = FixedDecimal::ZERO;
        if let Some(o) = st
            .open_orders
            .iter_mut()
            .find(|o| o.broker_order_ref == broker_order_ref)
        {
            o.broker_order_ref = new_id.clone();
            if let Some(q) = req.quantity {
                o.quantity = q;
                o.remaining_quantity = q;
            }
            if let Some(lp) = req.limit_price {
                o.limit_price = Some(lp);
            }
            sym = o.symbol.clone();
            qty = o.quantity;
        }
        Ok(OrderStatusSnapshot {
            broker_order_ref: new_id,
            client_order_id: format!("cid-rep-{broker_order_ref}"),
            symbol: sym,
            status: "accepted".into(),
            quantity: qty,
            filled_quantity: FixedDecimal::ZERO,
            filled_avg_price: None,
            filled_at_utc: None,
        })
    }
    async fn submit_order(
        &self,
        order: &OrderIntent,
        _spot: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.submitted.push(order.clone());
        st.seq += 1;
        let oid = format!("mock-ord-{}", st.seq);
        st.open_orders.push(OpenOrder {
            broker_order_ref: oid.clone(),
            client_order_id: order.client_order_id.clone(),
            parent_order_id: None,
            symbol: order.symbol.clone(),
            asset_type: order.asset_type,
            side: order.side,
            order_type: order.order_type,
            order_class: order.order_class.map(|c| c.as_wire_str().to_string()),
            quantity: order.quantity,
            filled_quantity: FixedDecimal::ZERO,
            remaining_quantity: order.quantity,
            limit_price: order.limit_price.or(order.take_profit_price),
            stop_price: order.stop_price.or(order.stop_loss_price),
            notional: None,
            time_in_force: order.time_in_force.clone(),
            status: "accepted".into(),
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
        });
        Ok(OrderSubmission::Pending {
            broker_order_ref: oid,
            client_order_id: order.client_order_id.clone(),
            status: "accepted".into(),
        })
    }
    async fn list_recent_fills(
        &self,
        _prefix: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        Ok(self.state.lock().unwrap().fills.clone())
    }
    async fn list_fills_for_wash_sale(&self) -> Result<Vec<BrokerFill>, BrokerError> {
        Ok(self.state.lock().unwrap().fills.clone())
    }
    async fn get_latest_quotes(
        &self,
        symbols: &[String],
    ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
        let mut out = BTreeMap::new();
        for s in symbols {
            out.insert(
                s.clone(),
                LiveQuote {
                    symbol: s.clone(),
                    bid_price: Some(fd("129.95")),
                    ask_price: Some(fd("130.05")),
                    last_price: Some(fd("130.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            );
        }
        Ok(out)
    }
}

struct ProposeBuyAdapter {
    order: OrderIntent,
    captured_cooldowns: Arc<Mutex<Vec<WashSaleCooldown>>>,
}

#[async_trait]
impl DecisionAdapter for ProposeBuyAdapter {
    fn name(&self) -> &'static str {
        "propose_buy_mock"
    }
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        *self.captured_cooldowns.lock().unwrap() = ctx.wash_sale_cooldowns.clone();
        Ok(AdapterDecision {
            orders: vec![self.order.clone()],
            order_adjustments: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::new(),
            ground_truth_snapshot_id: String::new(),
        })
    }
}

#[tokio::test]
async fn wash_sale_cooldown_recovers_from_broker_fills_after_local_state_db_wipe() {
    let dir = tempdir().unwrap();
    let recent_loss = Utc::now() - ChronoDuration::days(5);
    let broker = WipeRecoveryBroker::new(vec![
        mk_fill("hist-buy", "ord-hb", "NVDA", OrderSide::Buy, "5", "150", (recent_loss - ChronoDuration::hours(3)).to_rfc3339()),
        mk_fill("hist-sell-loss", "ord-hs", "NVDA", OrderSide::Sell, "5", "125", recent_loss.to_rfc3339()),
    ]);

    let cfg = AgentConfig {
        agent_id: "ag-ws-wipe".into(),
        template_slug: "system-short-term-alpha".into(),
        execution_env: ExecutionEnv::Paper,
        broker: Some(BrokerKind::PaperSim),
        symbols: vec!["NVDA".into()],
        velocity_ledger_path: Some(dir.path().join("vel.json").to_string_lossy().into_owned()),
        approval_queue_path: Some(dir.path().join("appr.json").to_string_lossy().into_owned()),
        risk_overrides: RiskOverrides {
            wash_sale_policy: Some(WashSalePolicy::Block),
            ..Default::default()
        },
        ..Default::default()
    };

    // Ensure local runtime state DB does NOT exist (fresh/wiped volume!)
    let state_path = resolve_runtime_state_path(&cfg);
    let _ = std::fs::remove_file(&state_path);
    assert!(!state_path.exists());

    let captured = Arc::new(Mutex::new(Vec::new()));
    let adapter = ProposeBuyAdapter {
        order: make_bracket_buy("qv-reentry", "NVDA", "2", "130", "150", "118"),
        captured_cooldowns: Arc::clone(&captured),
    };
    let client = QuantVibeClient::new("http://127.0.0.1:9", None).unwrap();
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live: false,
    };

    let summary = run_once_cycle(&cfg, &client, broker.as_ref(), &adapter, opts)
        .await
        .unwrap();

    // Cooldown MUST have been reconstructed from broker fill history and injected into CycleContext!
    let seen_cd = captured.lock().unwrap().clone();
    assert_eq!(seen_cd.len(), 1);
    assert_eq!(seen_cd[0].symbol, "NVDA");

    // Re-entry BUY NVDA MUST be rejected with WASH_SALE_COOLDOWN_ACTIVE and ZERO broker orders submitted!
    assert_eq!(summary.orders_approved, 0);
    assert!(
        summary
            .orders_rejected
            .iter()
            .any(|r| r.code == "WASH_SALE_COOLDOWN_ACTIVE"),
        "expected WASH_SALE_COOLDOWN_ACTIVE, got: {:?}",
        summary.orders_rejected
    );
    assert!(broker.state.lock().unwrap().submitted.is_empty());
}

#[tokio::test]
async fn exit_manager_partial_fill_upsize_concurrent_race_and_closed_position_guard() {
    let dir = tempdir().unwrap();
    let cfg = AgentConfig {
        agent_id: "ag-partial".into(),
        template_slug: "system-short-term-alpha".into(),
        execution_env: ExecutionEnv::Paper,
        velocity_ledger_path: Some(dir.path().join("vel.json").to_string_lossy().into_owned()),
        ..Default::default()
    };
    let state_store = RuntimeStateStore::from_config(&cfg);
    let broker = WipeRecoveryBroker::new(vec![]);
    let policy = RiskPolicy {
        auto_place_exit_orders: true,
        ..Default::default()
    };

    // Seed awaiting plan for 10 shares of AAPL
    state_store
        .update(|st| {
            st.record_pending_exit_plan(PendingExitPlan {
                entry_order_id: "entry-part-1".into(),
                client_order_id: "qv-entry-part-1".into(),
                symbol: "AAPL".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                qty: fd("10"),
                entry_price: Some(fd("200")),
                take_profit_price: Some(fd("220")),
                stop_loss_price: None,
                stop_loss_limit_price: None,
                bracket_attached_natively: false,
                exit_order_ids: vec![],
                status: PendingExitPlanStatus::AwaitingEntryFill,
                created_at_utc: Utc::now().to_rfc3339(),
                updated_at_utc: Utc::now().to_rfc3339(),
            });
        })
        .unwrap();

    // 1. Live position = 3 (partial fill 3/10) -> concurrent callback + monitor race MUST place ONLY ONE exit for 3!
    {
        let mut st = broker.state.lock().unwrap();
        st.positions.push(PositionSnapshot {
            symbol: "AAPL".into(),
            asset_type: AssetType::Equity,
            quantity: fd("3"),
            avg_cost: fd("200"),
            mark_price: fd("200"),
            market_value: fd("600"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        });
    }
    let ev_ws = OrderFillCallbackEvent {
        fill_id: "ws-partial-1".into(),
        order_id: "entry-part-1".into(),
        client_order_id: "qv-entry-part-1".into(),
        parent_order_id: None,
        plugin_id: "alpaca".into(),
        symbol: "AAPL".into(),
        asset_type: "equity".into(),
        side: "buy".into(),
        filled_qty: "3".into(),
        filled_avg_price: "200".into(),
        order_status: "partially_filled".into(),
        order_class: "simple".into(),
        has_active_child_legs: false,
        armed_exit_order_ids: vec![],
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    let mut ev_mon = ev_ws.clone();
    ev_mon.fill_id = "monitor-partial-1".into();

    let (r1, r2) = tokio::join!(
        ExitOrderManager::on_entry_fill(broker.as_ref(), &state_store, &policy, &ev_ws),
        ExitOrderManager::on_entry_fill(broker.as_ref(), &state_store, &policy, &ev_mon),
    );
    assert!(r1.is_ok() && r2.is_ok());
    assert_eq!(
        broker.state.lock().unwrap().submitted.len(),
        1,
        "concurrent callback + monitor MUST submit exactly 1 exit order!"
    );
    assert_eq!(broker.state.lock().unwrap().submitted[0].quantity, fd("3"));
    let st_after_partial = state_store.load().unwrap();
    assert_eq!(
        st_after_partial.pending_exit_plans["entry-part-1"].status,
        PendingExitPlanStatus::PartiallyProtected
    );

    // 2. Remaining 7 shares fill (total 10/10) -> `poll_pending_exit_plans` MUST upsize resting exit in place from 3 -> 10!
    {
        let mut st = broker.state.lock().unwrap();
        st.positions[0].quantity = fd("10");
        st.order_statuses.insert(
            "entry-part-1".into(),
            OrderStatusSnapshot {
                broker_order_ref: "entry-part-1".into(),
                client_order_id: "qv-entry-part-1".into(),
                symbol: "AAPL".into(),
                status: "filled".into(),
                quantity: fd("10"),
                filled_quantity: fd("10"),
                filled_avg_price: Some(fd("200")),
                filled_at_utc: Some(Utc::now().to_rfc3339()),
            },
        );
    }
    let poll_out = ExitOrderManager::poll_pending_exit_plans(broker.as_ref(), &state_store, &policy)
        .await
        .unwrap();
    assert_eq!(poll_out.len(), 1);
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1, "must upsize via replace_order, not add duplicate sell!");
    assert_eq!(broker.state.lock().unwrap().replaced.len(), 1);
    assert_eq!(broker.state.lock().unwrap().replaced[0].1.quantity, Some(fd("10")));
    let st_after_full = state_store.load().unwrap();
    assert_eq!(
        st_after_full.pending_exit_plans["entry-part-1"].status,
        PendingExitPlanStatus::ExitOrderPlaced
    );

    // 3. Already-closed position (`Ok(snap)` with 0 shares) -> ZERO naked short submitted!
    {
        let mut st = broker.state.lock().unwrap();
        st.positions.clear();
        st.open_orders.clear();
    }
    state_store
        .update(|st| {
            st.record_pending_exit_plan(PendingExitPlan {
                entry_order_id: "entry-already-closed".into(),
                client_order_id: "qv-closed".into(),
                symbol: "MSFT".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                qty: fd("5"),
                entry_price: Some(fd("300")),
                take_profit_price: Some(fd("330")),
                stop_loss_price: None,
                stop_loss_limit_price: None,
                bracket_attached_natively: false,
                exit_order_ids: vec![],
                status: PendingExitPlanStatus::AwaitingEntryFill,
                created_at_utc: Utc::now().to_rfc3339(),
                updated_at_utc: Utc::now().to_rfc3339(),
            });
        })
        .unwrap();
    let closed_ev = OrderFillCallbackEvent {
        fill_id: "late-fill-closed".into(),
        order_id: "entry-already-closed".into(),
        client_order_id: "qv-closed".into(),
        parent_order_id: None,
        plugin_id: "alpaca".into(),
        symbol: "MSFT".into(),
        asset_type: "equity".into(),
        side: "buy".into(),
        filled_qty: "5".into(),
        filled_avg_price: "300".into(),
        order_status: "filled".into(),
        order_class: "simple".into(),
        has_active_child_legs: false,
        armed_exit_order_ids: vec![],
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    let closed_res = ExitOrderManager::on_entry_fill(broker.as_ref(), &state_store, &policy, &closed_ev)
        .await
        .unwrap();
    assert!(matches!(closed_res, ExitFillOutcome::ClosingFillRecorded));
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1, "MUST NOT submit naked short!");
}

#[tokio::test]
async fn agent_ui_wash_sale_policy_default_block_persistence_and_400_validation() {
    let dir = tempdir().unwrap();
    let cfg = AgentConfig {
        agent_id: "ag-ui-ws".into(),
        template_slug: "system-short-term-alpha".into(),
        execution_env: ExecutionEnv::Paper,
        ..Default::default()
    };
    let ctl = Arc::new(UiControlState::with_stores(
        cfg,
        "127.0.0.1:0".into(),
        false,
        true,
        false,
        SecretStore::new(dir.path().join("secrets.json")),
        UiOverridesStore::new(dir.path().join("overrides.json")),
        UiHistoryStore::new(dir.path().join("history.json")),
        ApprovalQueue::new(dir.path().join("approvals.json")),
    ));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = spawn_ui_server("127.0.0.1:0", ctl, rx).await.unwrap();
    let base = format!("http://{}", server.local_addr);
    let http = reqwest::Client::new();

    // 1. Default GET /api/state -> effective_wash_sale_policy == "block"
    let st0: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st0["config"]["effective_wash_sale_policy"], "block");

    // 2. POST /api/config switching wash_sale_policy to "warn" -> 200 OK & persisted!
    let r_warn = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({
            "risk_overrides": {
                "wash_sale_policy": "warn"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_warn.status(), StatusCode::OK);
    let st1: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st1["config"]["effective_wash_sale_policy"], "warn");
    assert_eq!(st1["config"]["risk_overrides"]["wash_sale_policy"], "warn");

    // 3. Invalid wash_sale_policy enum -> 400 Bad Request fail-closed!
    let r_bad = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({
            "risk_overrides": {
                "wash_sale_policy": "never_block_anything"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);

    // 4. Gateway `block` ALWAYS overrides looser agent `warn`!
    assert_eq!(
        WashSalePolicy::Warn.stricter(WashSalePolicy::Block),
        WashSalePolicy::Block
    );

    let _ = tx.send(true);
    let _ = server.join_handle.await;
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn locate_gateway_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("QUANTVIBE_TRADE_GATEWAY_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            assert!(
                path.is_file(),
                "QUANTVIBE_TRADE_GATEWAY_BIN points to missing binary: {}",
                path.display()
            );
            return Some(path);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(
            PathBuf::from(&target_dir)
                .join("debug")
                .join("quantvibe-trade-gateway"),
        );
        candidates.push(
            PathBuf::from(&target_dir)
                .join("release")
                .join("quantvibe-trade-gateway"),
        );
    }
    candidates.push(PathBuf::from(
        "../quantvibe-trade-gateway/target/debug/quantvibe-trade-gateway",
    ));
    candidates.push(PathBuf::from(
        "../quantvibe-trade-gateway/target/release/quantvibe-trade-gateway",
    ));
    candidates.into_iter().find(|cand| cand.is_file())
}

#[tokio::test]
async fn real_two_binary_e2e_gateway_and_agent_callbacks_replace_cross_guard_and_wash_sale() {
    let Some(gw_bin) = locate_gateway_binary() else {
        eprintln!("skipping two-binary E2E: set QUANTVIBE_TRADE_GATEWAY_BIN to run with compiled quantvibe-trade-gateway");
        return;
    };
    let dir = tempdir().unwrap();
    let gw_vault = dir.path().join("gw-vault");
    std::fs::create_dir_all(&gw_vault).unwrap();

    let gw_port = free_loopback_port();
    let gw_url = format!("http://127.0.0.1:{gw_port}");
    let auth_token = "two-binary-e2e-shared-hmac-secret-0123456789";

    // Build real TradeGatewayBroker pointing at the gateway process we are about to spawn.
    let broker = Arc::new(
        TradeGatewayBroker::new(
            gw_url.clone(),
            Some(auth_token.to_string()),
            ExecutionEnv::Paper,
            true,
            false,
            false,
        )
        .unwrap(),
    );

    let agent_cfg = AgentConfig {
        agent_id: "ag-two-bin-e2e".into(),
        template_slug: "system-short-term-alpha".into(),
        execution_env: ExecutionEnv::Paper,
        velocity_ledger_path: Some(dir.path().join("vel.json").to_string_lossy().into_owned()),
        ..Default::default()
    };
    let state_store = RuntimeStateStore::from_config(&agent_cfg);
    let secret_store = SecretStore::new(dir.path().join("agent-secrets.json"));
    std::env::set_var("TRADE_GATEWAY_AUTH_TOKEN", auth_token);

    // 1. Start real agent HMAC-signed callback listener on loopback!
    let (cb_tx, cb_rx) = tokio::sync::watch::channel(false);
    let cb_ctx = Arc::new(FillCallbackHandlerContext {
        broker: broker.clone(),
        state_store: state_store.clone(),
        policy: RiskPolicy {
            auto_place_exit_orders: true,
            wash_sale_policy: WashSalePolicy::Block,
            ..Default::default()
        },
        secret_store,
        priority_review_notify: None,
    });
    let (cb_addr, cb_handle) = spawn_callback_listener("127.0.0.1:0", cb_ctx, cb_rx)
        .await
        .unwrap();
    let cb_url = format!("http://{cb_addr}/v1/callbacks/order-filled");

    // Compute a deterministic recent weekday Regular Trading Hours UTC timestamp (<= Utc::now())
    // so PaperSim executes both RTH options and wash-sale losses identically regardless of host wall clock.
    let mut rth_day = Utc::now().date_naive() - ChronoDuration::days(1);
    while matches!(rth_day.weekday(), chrono::Weekday::Sat | chrono::Weekday::Sun) {
        rth_day -= ChronoDuration::days(1);
    }
    let sim_rth_utc = format!("{rth_day}T15:30:00Z");

    // 2. Spawn the REAL compiled `quantvibe-trade-gateway` binary with `papersim`!
    let child = Command::new(&gw_bin)
        .args([
            "serve",
            "--bind",
            &format!("127.0.0.1:{gw_port}"),
            "--environment",
            "paper",
            "--default-plugin",
            "papersim",
            "--vault-dir",
            gw_vault.to_str().unwrap(),
        ])
        .env("TRADE_GATEWAY_AUTH_TOKEN", auth_token)
        .env("QUANT_GATEWAY_FILL_CALLBACK_URL", &cb_url)
        .env("QUANT_GATEWAY_FILL_POLL_INTERVAL_SECS", "1")
        .env("QUANT_GATEWAY_WASH_SALE_POLICY", "block")
        .env("QUANT_GATEWAY_REQUIRE_BRACKET_ON_ENTRY", "false")
        .env("QUANT_GATEWAY_ALLOW_OPTIONS", "true")
        .env("QUANT_GATEWAY_PAPERSIM_CLOCK_UTC", &sim_rth_utc)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn quantvibe-trade-gateway binary");
    let _gw_guard = ChildGuard(child);

    // Wait for /healthz == 200
    let http = reqwest::Client::new();
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(r) = http.get(format!("{gw_url}/healthz")).send().await {
            if r.status() == StatusCode::OK {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "quantvibe-trade-gateway failed to become healthy on {gw_url}");

    // 3. Verify default wash_sale_policy == "block" & GatewayRiskClamp propagation!
    let clamp0 = broker.fetch_gateway_risk_clamp().await.expect("gateway risk clamp");
    assert_eq!(clamp0.wash_sale_policy, WashSalePolicy::Block);

    // Round-trip PUT /v1/preferences -> warn -> back to block
    let prefs_raw: Value = http
        .get(format!("{gw_url}/v1/preferences"))
        .bearer_auth(auth_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prefs_raw["wash_sale_policy"], "block");
    let mut warn_prefs = prefs_raw.clone();
    warn_prefs["wash_sale_policy"] = json!("warn");
    let updated_warn = broker.put_gateway_preferences(&warn_prefs).await.unwrap();
    assert_eq!(updated_warn["wash_sale_policy"], "warn");
    let clamp_warn = broker.fetch_gateway_risk_clamp().await.unwrap();
    assert_eq!(clamp_warn.wash_sale_policy, WashSalePolicy::Warn);
    let mut block_prefs = warn_prefs;
    block_prefs["wash_sale_policy"] = json!("block");
    broker.put_gateway_preferences(&block_prefs).await.unwrap();
    assert_eq!(
        broker.fetch_gateway_risk_clamp().await.unwrap().wash_sale_policy,
        WashSalePolicy::Block
    );

    // 4. Submit opening BUY_TO_OPEN option with take_profit_price via real Protobuf RPC!
    //    PaperSim fills immediately at $4.00 -> gateway write-ahead arms resting SELL_TO_CLOSE @ $6.50
    //    -> gateway dispatches HMAC-SHA256 signed callback to agent listener!
    let opt_sym = "AAPL261218C00200000";
    let opt_order = make_long_call("e2e-opt-open-1", opt_sym, "2", "4.00", "6.50");
    let sub = broker
        .submit_order(&opt_order, Some(fd("4.00")))
        .await
        .expect("option BUY_TO_OPEN should fill via gateway");
    assert!(matches!(sub, OrderSubmission::Filled(_)), "got {sub:?}");

    // Verify gateway armed exactly ONE resting SELL_TO_CLOSE @ $6.50!
    let open_after_fill = broker.list_open_orders().await.unwrap();
    let armed_sells: Vec<&OpenOrder> = open_after_fill
        .iter()
        .filter(|o| o.symbol == opt_sym && o.side == OrderSide::Sell)
        .collect();
    assert_eq!(
        armed_sells.len(),
        1,
        "expected exactly 1 gateway-armed SELL_TO_CLOSE, got: {open_after_fill:?}"
    );
    assert_eq!(armed_sells[0].limit_price, Some(fd("6.50")));
    let armed_exit_id = armed_sells[0].broker_order_ref.clone();

    // Wait up to 3s for signed callback to be recorded by agent RuntimeStateStore (ZERO duplicate sells!)
    let mut cb_recorded = false;
    for _ in 0..30 {
        let st = state_store.load().unwrap();
        if st
            .pending_exit_plans
            .values()
            .any(|p| p.symbol == opt_sym && p.exit_order_ids.contains(&armed_exit_id))
        {
            cb_recorded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cb_recorded,
        "signed HMAC callback with armed_exit_order_ids was not recorded by agent listener!"
    );
    assert_eq!(
        broker
            .list_open_orders()
            .await
            .unwrap()
            .iter()
            .filter(|o| o.symbol == opt_sym && o.side == OrderSide::Sell)
            .count(),
        1,
        "agent callback MUST NOT place a duplicate sell order!"
    );

    // 5. AI target adjustment via real Protobuf `replace_order` ($6.50 -> $7.25)!
    let replaced = broker
        .replace_order(
            &armed_exit_id,
            &ReplaceOrderRequest {
                limit_price: Some(fd("7.25")),
                ..Default::default()
            },
        )
        .await
        .expect("replace_order should update armed exit target");
    let open_after_rep = broker.list_open_orders().await.unwrap();
    let rep_sell = open_after_rep
        .iter()
        .find(|o| o.broker_order_ref == replaced.broker_order_ref)
        .expect("replaced exit order must remain open");
    assert_eq!(rep_sell.limit_price, Some(fd("7.25")));

    // 6. Opposite-side crossing BUY @ $7.50 against resting SELL @ $7.25 -> gateway REJECTS!
    let cross_opt = make_long_call("e2e-opt-cross-1", opt_sym, "1", "7.50", "9.50");
    let cross_err = broker
        .submit_order(&cross_opt, Some(fd("7.50")))
        .await
        .expect_err("crossing opposite-side order MUST be rejected by gateway");
    assert!(
        cross_err.to_string().contains("WASH_TRADE_OPPOSITE_ORDER_CONFLICT"),
        "expected WASH_TRADE_OPPOSITE_ORDER_CONFLICT, got: {cross_err}"
    );

    // 7. Realized loss on AMD (buy @ $150, sell @ $120) -> GET /v1/wash-sales lists AMD & re-entry BLOCKED!
    let buy_amd = OrderIntent {
        client_order_id: "e2e-amd-buy".into(),
        symbol: "AMD".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("2"),
        limit_price: Some(fd("150")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "buy amd".into(),
    };
    broker
        .submit_order(&buy_amd, Some(fd("150")))
        .await
        .expect("amd buy fills");

    let sell_amd_loss = OrderIntent {
        client_order_id: "e2e-amd-sell-loss".into(),
        symbol: "AMD".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        quantity: fd("2"),
        limit_price: Some(fd("120")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "close amd at loss".into(),
    };
    broker
        .submit_order(&sell_amd_loss, Some(fd("120")))
        .await
        .expect("amd losing sell fills");

    // Fetch gateway wash-sale cooldowns via real `GET /v1/wash-sales`!
    let gw_cd = broker
        .fetch_gateway_wash_sale_cooldowns()
        .await
        .expect("GET /v1/wash-sales must succeed");
    assert!(
        gw_cd.iter().any(|c| c.symbol == "AMD"),
        "expected AMD in gateway wash-sale cooldowns: {gw_cd:?}"
    );

    // Re-buying AMD shares OR AMD call option MUST be rejected by gateway with WASH_SALE_COOLDOWN_ACTIVE!
    let mut rebuy_amd = buy_amd.clone();
    rebuy_amd.client_order_id = "e2e-amd-rebuy".into();
    let ws_err = broker
        .submit_order(&rebuy_amd, Some(fd("125")))
        .await
        .expect_err("re-buying AMD within 30d of loss MUST be blocked by gateway");
    assert!(
        ws_err.to_string().contains("WASH_SALE_COOLDOWN_ACTIVE"),
        "expected WASH_SALE_COOLDOWN_ACTIVE, got: {ws_err}"
    );

    let rebuy_amd_call = make_long_call("e2e-amd-call-rebuy", "AMD261218C00150000", "1", "8.00", "12.00");
    let ws_call_err = broker
        .submit_order(&rebuy_amd_call, Some(fd("8.00")))
        .await
        .expect_err("buying AMD call within 30d of AMD equity loss MUST be blocked by gateway");
    assert!(
        ws_call_err.to_string().contains("WASH_SALE_COOLDOWN_ACTIVE"),
        "expected WASH_SALE_COOLDOWN_ACTIVE for call option, got: {ws_call_err}"
    );

    let _ = cb_tx.send(true);
    let _ = cb_handle.await;
}
