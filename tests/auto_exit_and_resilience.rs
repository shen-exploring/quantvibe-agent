//! End-to-end & non-happy-path resilience integration tests for:
//! 1. Option `BUY_TO_OPEN` with `take_profit_price` in same `OrderIntent` -> 60s monitor places `SELL_TO_CLOSE` LIMIT
//! 2. Signed HTTP `POST /v1/callbacks/order-filled` HMAC auth (401 invalid/expired) + non-bracket equity auto-exit + idempotent dedup
//! 3. Gateway-armed `armed_exit_order_ids` & native bracket child legs -> ZERO duplicate sell orders
//! 4. AI `order_adjustments` (`order_id = Some(...)`) -> calls `replace_order` cleanly & updates `PendingExitPlan`
//! 5. Cancel-before-close race where resting TP fills during cancel -> aborts early close with ZERO accidental short
//! 6. Corrupted `agent_state_*.json` quarantine -> zero crash-loop, zero blind dump, surfaces `UNPROTECTED_HOLDING` to AI -> AI attaches exit via `order_adjustments` (`order_id = None`)

use async_trait::async_trait;
use chrono::Utc;
use http::StatusCode;
use quant_agent::adapters::{
    AdapterDecision, AdapterError, CycleContext, DecisionAdapter, OrderAdjustment,
};
use quant_agent::broker::{
    AssetSpec, Broker, BrokerCapabilities, BrokerError, BrokerFill, LiveQuote, MarketClock,
    OpenOrder, OrderStatusSnapshot, OrderSubmission, ReplaceOrderRequest,
};
use quant_agent::config::{AgentConfig, BrokerKind, ExecutionEnv, RiskOverrides};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{run_once_cycle, CycleOptions};
use quant_agent::exit_manager::{
    sign_gateway_callback_payload, spawn_callback_listener, ExitFillOutcome, ExitOrderManager,
    FillCallbackHandlerContext, OrderFillCallbackEvent, UnprotectedHolding,
    HEADER_GATEWAY_SIGNATURE, HEADER_GATEWAY_TIMESTAMP,
};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{
    AccountSnapshot, AssetType, OrderClass, OrderIntent, OrderSide, OrderType, PositionIntentKind,
    PositionSnapshot, RiskPolicy,
};
use quant_agent::secrets::SecretStore;
use quant_agent::state::{
    resolve_runtime_state_path, PendingExitPlan, PendingExitPlanStatus, RuntimeStateStore,
};
use quant_agent::wire::AutoTradeRunAnalysisProto;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

#[derive(Debug, Default)]
struct MockBrokerState {
    positions: Vec<PositionSnapshot>,
    open_orders: Vec<OpenOrder>,
    order_statuses: BTreeMap<String, OrderStatusSnapshot>,
    submitted: Vec<OrderIntent>,
    replaced: Vec<(String, ReplaceOrderRequest)>,
    canceled: Vec<String>,
    /// If set, cancelling this order_id returns HTTP 422 and marks it filled (cancel race!).
    fill_during_cancel_id: Option<String>,
    seq: u64,
}

struct ScriptedBroker {
    caps: BrokerCapabilities,
    state: Arc<Mutex<MockBrokerState>>,
}

impl ScriptedBroker {
    fn new(supports_bracket: bool, supports_oco: bool) -> Arc<Self> {
        Arc::new(Self {
            caps: BrokerCapabilities {
                supports_equities: true,
                supports_options: true,
                supports_short: true,
                supports_fractional: false,
                supports_extended_hours: true,
                supports_bracket_orders: supports_bracket,
                supports_oco_orders: supports_oco,
                supports_replace: true,
                dotted_share_class_symbols: false,
                max_client_order_id_len: 48,
            },
            state: Arc::new(Mutex::new(MockBrokerState::default())),
        })
    }

    fn simulate_entry_fill(&self, order_id: &str, symbol: &str, asset_type: AssetType, qty: &str, price: &str) {
        let mut st = self.state.lock().unwrap();
        let q = fd(qty);
        let px = fd(price);
        let mult = asset_type.contract_multiplier();
        st.open_orders.retain(|o| o.broker_order_ref != order_id);
        st.order_statuses.insert(
            order_id.to_string(),
            OrderStatusSnapshot {
                broker_order_ref: order_id.to_string(),
                client_order_id: format!("cid-{order_id}"),
                symbol: symbol.to_string(),
                status: "filled".to_string(),
                quantity: q,
                filled_quantity: q,
                filled_avg_price: Some(px),
                filled_at_utc: Some(Utc::now().to_rfc3339()),
            },
        );
        st.positions.push(PositionSnapshot {
            symbol: symbol.to_string(),
            asset_type,
            quantity: q,
            avg_cost: px,
            mark_price: px,
            market_value: q.checked_mul(px).unwrap().checked_mul(mult).unwrap(),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        });
    }
}

#[async_trait]
impl Broker for ScriptedBroker {
    fn name(&self) -> &'static str {
        "scripted_broker"
    }

    fn is_live(&self) -> bool {
        false
    }

    fn capabilities(&self) -> BrokerCapabilities {
        self.caps.clone()
    }

    async fn health_check(&self) -> Result<String, BrokerError> {
        Ok("ok".to_string())
    }

    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
        Ok(MarketClock {
            timestamp_utc: "2026-12-08T15:30:00Z".to_string(),
            is_open: true,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-08T21:00:00Z".to_string(),
            session_phase: "regular".to_string(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
        let is_opt = symbol.len() >= 15;
        Ok(AssetSpec {
            symbol: symbol.to_string(),
            asset_class: if is_opt {
                "us_option".to_string()
            } else {
                "us_equity".to_string()
            },
            name: symbol.to_string(),
            tradable: true,
            fractionable: !is_opt,
            shortable: !is_opt,
            easy_to_borrow: !is_opt,
            marginable: !is_opt,
            overnight_tradable: !is_opt,
            status: "active".to_string(),
        })
    }

    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
        let st = self.state.lock().unwrap();
        Ok(AccountSnapshot {
            as_of_utc: Utc::now().to_rfc3339(),
            equity_nav: fd("100000"),
            cash: fd("80000"),
            buying_power: fd("80000"),
            realized_pnl: FixedDecimal::ZERO,
            unrealized_pnl: FixedDecimal::ZERO,
            last_equity: fd("100000"),
            positions: st.positions.clone(),
            pattern_day_trader: false,
            daytrade_count: 0,
            options_trading_level: Some(3),
            shorting_enabled: true,
            account_blocked: false,
            trading_blocked: false,
            transfers_blocked: false,
            account_status: "ACTIVE".to_string(),
            ..Default::default()
        })
    }

    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
        Ok(self.state.lock().unwrap().open_orders.clone())
    }

    async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.canceled.push(broker_order_ref.to_string());
        if st.fill_during_cancel_id.as_deref() == Some(broker_order_ref) {
            // Simulate resting take-profit filling right as cancel arrived!
            let filled_qty = st
                .open_orders
                .iter()
                .find(|o| o.broker_order_ref == broker_order_ref)
                .map(|o| o.quantity)
                .unwrap_or_else(|| fd("5"));
            let sym = st
                .open_orders
                .iter()
                .find(|o| o.broker_order_ref == broker_order_ref)
                .map(|o| o.symbol.clone())
                .unwrap_or_default();
            st.open_orders.retain(|o| o.broker_order_ref != broker_order_ref);
            st.positions.retain(|p| p.symbol != sym);
            st.order_statuses.insert(
                broker_order_ref.to_string(),
                OrderStatusSnapshot {
                    broker_order_ref: broker_order_ref.to_string(),
                    client_order_id: format!("cid-{broker_order_ref}"),
                    symbol: sym,
                    status: "filled".to_string(),
                    quantity: filled_qty,
                    filled_quantity: filled_qty,
                    filled_avg_price: Some(fd("140")),
                    filled_at_utc: Some(Utc::now().to_rfc3339()),
                },
            );
            return Err(BrokerError::HttpStatus {
                status: 422,
                body: "order already filled".to_string(),
            });
        }
        st.open_orders.retain(|o| o.broker_order_ref != broker_order_ref);
        st.order_statuses.insert(
            broker_order_ref.to_string(),
            OrderStatusSnapshot {
                broker_order_ref: broker_order_ref.to_string(),
                client_order_id: format!("cid-{broker_order_ref}"),
                symbol: String::new(),
                status: "canceled".to_string(),
                quantity: FixedDecimal::ZERO,
                filled_quantity: FixedDecimal::ZERO,
                filled_avg_price: None,
                filled_at_utc: None,
            },
        );
        Ok(())
    }

    async fn replace_order(
        &self,
        broker_order_ref: &str,
        req: &ReplaceOrderRequest,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.replaced.push((broker_order_ref.to_string(), req.clone()));
        st.seq += 1;
        let new_id = format!("replaced-ord-{}", st.seq);
        let mut sym = String::new();
        let mut qty = FixedDecimal::ZERO;
        if let Some(existing) = st
            .open_orders
            .iter_mut()
            .find(|o| o.broker_order_ref == broker_order_ref)
        {
            existing.broker_order_ref = new_id.clone();
            if let Some(lp) = req.limit_price {
                existing.limit_price = Some(lp);
            }
            if let Some(sp) = req.stop_price {
                existing.stop_price = Some(sp);
            }
            if let Some(q) = req.quantity {
                existing.quantity = q;
                existing.remaining_quantity = q;
            }
            sym = existing.symbol.clone();
            qty = existing.quantity;
        }
        Ok(OrderStatusSnapshot {
            broker_order_ref: new_id,
            client_order_id: format!("cid-replaced-{broker_order_ref}"),
            symbol: sym,
            status: "accepted".to_string(),
            quantity: qty,
            filled_quantity: FixedDecimal::ZERO,
            filled_avg_price: None,
            filled_at_utc: None,
        })
    }

    async fn get_order_status(
        &self,
        broker_order_ref: &str,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let st = self.state.lock().unwrap();
        if let Some(snap) = st.order_statuses.get(broker_order_ref) {
            return Ok(snap.clone());
        }
        Ok(OrderStatusSnapshot {
            broker_order_ref: broker_order_ref.to_string(),
            client_order_id: format!("cid-{broker_order_ref}"),
            symbol: String::new(),
            status: "accepted".to_string(),
            quantity: FixedDecimal::ZERO,
            filled_quantity: FixedDecimal::ZERO,
            filled_avg_price: None,
            filled_at_utc: None,
        })
    }

    async fn submit_order(
        &self,
        order: &OrderIntent,
        _spot_price: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.submitted.push(order.clone());
        st.seq += 1;
        let oid = format!("sb-ord-{}", st.seq);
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
            status: "accepted".to_string(),
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
        });
        st.order_statuses.insert(
            oid.clone(),
            OrderStatusSnapshot {
                broker_order_ref: oid.clone(),
                client_order_id: order.client_order_id.clone(),
                symbol: order.symbol.clone(),
                status: "accepted".to_string(),
                quantity: order.quantity,
                filled_quantity: FixedDecimal::ZERO,
                filled_avg_price: None,
                filled_at_utc: None,
            },
        );
        Ok(OrderSubmission::Pending {
            broker_order_ref: oid,
            status: "accepted".to_string(),
            client_order_id: order.client_order_id.clone(),
        })
    }

    async fn list_recent_fills(
        &self,
        _since_utc: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        Ok(Vec::new())
    }

    async fn get_latest_quotes(
        &self,
        symbols: &[String],
    ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
        let mut out = BTreeMap::new();
        let now = Utc::now().to_rfc3339();
        for sym in symbols {
            let px = if sym.len() >= 15 {
                fd("4.00")
            } else if sym.eq_ignore_ascii_case("MSFT") {
                fd("415.00")
            } else if sym.eq_ignore_ascii_case("AAPL") {
                fd("200.00")
            } else {
                fd("135.00")
            };
            out.insert(
                sym.clone(),
                LiveQuote {
                    symbol: sym.clone(),
                    bid_price: Some(px),
                    ask_price: Some(px),
                    last_price: Some(px),
                    timestamp_utc: Some(now.clone()),
                },
            );
        }
        Ok(out)
    }
}

struct ScriptedAdapter {
    orders: Vec<OrderIntent>,
    adjustments: Vec<OrderAdjustment>,
    captured_unprotected: Arc<Mutex<Vec<UnprotectedHolding>>>,
}

#[async_trait]
impl DecisionAdapter for ScriptedAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        *self.captured_unprotected.lock().unwrap() = ctx.unprotected_holdings.clone();
        let mut cited = BTreeMap::new();
        for (sym, pack) in &ctx.ground_truth {
            if let Some(spot) = pack.spot_fixed() {
                cited.insert(format!("{sym}.spot_price"), spot.to_f64());
            }
        }
        for ord in &self.orders {
            if let Some(lp) = ord.limit_price {
                cited
                    .entry(format!("{}.spot_price", ord.symbol))
                    .or_insert_with(|| lp.to_f64());
            }
        }
        Ok(AdapterDecision {
            orders: self.orders.clone(),
            order_adjustments: self.adjustments.clone(),
            run_analysis: AutoTradeRunAnalysisProto {
                schema_version: 1,
                run_id: ctx.run_id.clone(),
                portfolio_id: ctx.agent_id.clone(),
                decision_mode: "scripted".to_string(),
                ..Default::default()
            },
            cited_metrics: cited,
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        })
    }

    fn name(&self) -> &'static str {
        "scripted"
    }
}

fn test_agent_config(dir: &std::path::Path, agent_id: &str) -> AgentConfig {
    AgentConfig {
        agent_id: agent_id.to_string(),
        template_slug: "system-short-term-alpha".to_string(),
        execution_env: ExecutionEnv::Paper,
        broker: Some(BrokerKind::PaperSim),
        symbols: vec!["NVDA".into(), "MSFT".into(), "AAPL".into()],
        velocity_ledger_path: Some(dir.join("velocity.json").to_string_lossy().to_string()),
        approval_queue_path: Some(dir.join("approvals.json").to_string_lossy().to_string()),
        risk_overrides: RiskOverrides {
            allow_options: Some(true),
            auto_place_exit_orders: Some(true),
            require_bracket_on_entry: Some(true),
            ..Default::default()
        },
        ..AgentConfig::default()
    }
}

#[tokio::test]
async fn scenario_1_option_buy_with_target_price_arms_sell_to_close_via_monitor_and_dedups_callback() {
    let dir = tempdir().unwrap();
    let cfg = test_agent_config(dir.path(), "ag-opt-exit");
    let broker = ScriptedBroker::new(true, true);
    let client = QuantVibeClient::new("http://127.0.0.1:9", None).unwrap();

    let opt_sym = "NVDA261218C00150000";
    let opt_intent = OrderIntent {
        client_order_id: String::new(),
        symbol: opt_sym.to_string(),
        asset_type: AssetType::Option,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("2"),
        limit_price: Some(fd("4.00")),
        stop_price: None,
        option_type: Some("CALL".to_string()),
        strike: Some(fd("150")),
        expiration: Some("2026-12-18".to_string()),
        position_intent: Some(PositionIntentKind::BuyToOpen),
        extended_hours: false,
        time_in_force: Some("day".to_string()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: Some(fd("6.50")),
        stop_loss_price: Some(fd("2.40")),
        stop_loss_limit_price: None,
        rationale: "Short-term alpha call with explicit target exit".to_string(),
    };

    let adapter = ScriptedAdapter {
        orders: vec![opt_intent],
        adjustments: Vec::new(),
        captured_unprotected: Arc::new(Mutex::new(Vec::new())),
    };
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live: false,
    };

    let summary = run_once_cycle(&cfg, &client, broker.as_ref(), &adapter, opts)
        .await
        .unwrap();
    assert_eq!(summary.orders_approved, 1, "option with take_profit_price MUST pass Stage A");
    assert_eq!(summary.orders_pending, 1);

    let state_store = RuntimeStateStore::from_config(&cfg);
    let st = state_store.load().unwrap();
    assert_eq!(st.pending_exit_plans.len(), 1);
    let plan = st.pending_exit_plans.values().next().unwrap().clone();
    assert_eq!(plan.symbol, opt_sym);
    assert_eq!(plan.take_profit_price, Some(fd("6.50")));
    assert_eq!(plan.status, PendingExitPlanStatus::AwaitingEntryFill);

    // Broker fills the option entry order -> 60s background fill monitor runs immediately!
    broker.simulate_entry_fill(&plan.entry_order_id, opt_sym, AssetType::Option, "2", "4.00");
    let policy = RiskPolicy {
        auto_place_exit_orders: true,
        ..Default::default()
    };
    let outcomes = ExitOrderManager::poll_pending_exit_plans(broker.as_ref(), &state_store, &policy)
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(matches!(outcomes[0].1, ExitFillOutcome::ExitOrderPlaced { .. }));

    // Verify broker received SELL_TO_CLOSE LIMIT @ $6.50 DAY order!
    let submitted = broker.state.lock().unwrap().submitted.clone();
    assert_eq!(submitted.len(), 2);
    let exit_ord = &submitted[1];
    assert_eq!(exit_ord.side, OrderSide::Sell);
    assert_eq!(exit_ord.asset_type, AssetType::Option);
    assert_eq!(exit_ord.position_intent, Some(PositionIntentKind::SellToClose));
    assert_eq!(exit_ord.order_type, OrderType::Limit);
    assert_eq!(exit_ord.limit_price, Some(fd("6.50")));
    assert_eq!(exit_ord.time_in_force.as_deref(), Some("day"));
    assert_eq!(exit_ord.order_class, Some(OrderClass::Simple));

    // Late duplicate callback for the same entry -> ZERO duplicate sell orders!
    let dup_ev = OrderFillCallbackEvent {
        fill_id: "late-ws-fill-1".to_string(),
        order_id: plan.entry_order_id.clone(),
        client_order_id: plan.client_order_id.clone(),
        parent_order_id: None,
        plugin_id: "alpaca".to_string(),
        symbol: opt_sym.to_string(),
        asset_type: "option".to_string(),
        side: "buy".to_string(),
        filled_qty: "2".to_string(),
        filled_avg_price: "4.00".to_string(),
        order_status: "filled".to_string(),
        order_class: "simple".to_string(),
        has_active_child_legs: false,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    let dup_res = ExitOrderManager::on_entry_fill(broker.as_ref(), &state_store, &policy, &dup_ev)
        .await
        .unwrap();
    assert!(matches!(dup_res, ExitFillOutcome::AlreadyProtected { .. }));
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 2);
}

#[tokio::test]
async fn scenario_2_and_3_signed_http_callback_hmac_auth_non_bracket_exit_and_gateway_armed_dedup() {
    let dir = tempdir().unwrap();
    let cfg = test_agent_config(dir.path(), "ag-cb-http");
    let broker = ScriptedBroker::new(false, false); // non-bracket, non-OCO broker (e.g. Robinhood)
    let state_store = RuntimeStateStore::from_config(&cfg);
    let secret_store = SecretStore::new(dir.path().join("vault.json"));
    let signing_secret = "callback-shared-hmac-secret-0123456789";
    std::env::set_var("TRADE_GATEWAY_AUTH_TOKEN", signing_secret);

    // Seed an awaiting PendingExitPlan + live position for AAPL!
    state_store
        .update(|st| {
            st.record_pending_exit_plan(PendingExitPlan {
                entry_order_id: "rh-entry-1".to_string(),
                client_order_id: "qv-rh-entry-1".to_string(),
                symbol: "AAPL".to_string(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                qty: fd("5"),
                entry_price: Some(fd("200")),
                take_profit_price: Some(fd("222")),
                stop_loss_price: Some(fd("188")),
                stop_loss_limit_price: None,
                bracket_attached_natively: false,
                exit_order_ids: Vec::new(),
                status: PendingExitPlanStatus::AwaitingEntryFill,
                created_at_utc: Utc::now().to_rfc3339(),
                updated_at_utc: Utc::now().to_rfc3339(),
            });
        })
        .unwrap();
    broker.simulate_entry_fill("rh-entry-1", "AAPL", AssetType::Equity, "5", "200");

    let (tx, rx) = tokio::sync::watch::channel(false);
    let ctx = Arc::new(FillCallbackHandlerContext {
        broker: broker.clone(),
        state_store: state_store.clone(),
        policy: RiskPolicy {
            auto_place_exit_orders: true,
            ..Default::default()
        },
        secret_store,
        priority_review_notify: None,
    });
    let (addr, handle) = spawn_callback_listener("127.0.0.1:0", ctx, rx)
        .await
        .unwrap();
    let url = format!("http://{addr}/v1/callbacks/order-filled");
    let http = reqwest::Client::new();

    let ev = OrderFillCallbackEvent {
        fill_id: "rh-fill-101".to_string(),
        order_id: "rh-entry-1".to_string(),
        client_order_id: "qv-rh-entry-1".to_string(),
        parent_order_id: None,
        plugin_id: "robinhood".to_string(),
        symbol: "AAPL".to_string(),
        asset_type: "equity".to_string(),
        side: "buy".to_string(),
        filled_qty: "5".to_string(),
        filled_avg_price: "200".to_string(),
        order_status: "filled".to_string(),
        order_class: "simple".to_string(),
        has_active_child_legs: false,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    let body = serde_json::to_vec(&ev).unwrap();
    let now = Utc::now().timestamp();

    // 1. Missing signature -> 401
    let r_missing = http.post(&url).body(body.clone()).send().await.unwrap();
    assert_eq!(r_missing.status(), StatusCode::UNAUTHORIZED);

    // 2. Bad signature -> 401
    let r_bad = http
        .post(&url)
        .header(HEADER_GATEWAY_TIMESTAMP, now.to_string())
        .header(HEADER_GATEWAY_SIGNATURE, "sha256=deadbeef")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), StatusCode::UNAUTHORIZED);

    // 3. Expired timestamp (>300s skew) -> 401
    let old_ts = now - 305;
    let old_sig = sign_gateway_callback_payload(signing_secret, old_ts, &body);
    let r_old = http
        .post(&url)
        .header(HEADER_GATEWAY_TIMESTAMP, old_ts.to_string())
        .header(HEADER_GATEWAY_SIGNATURE, old_sig)
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_old.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid HMAC -> 200 OK & places resting SELL LIMIT @ $222!
    let good_sig = sign_gateway_callback_payload(signing_secret, now, &body);
    let r_ok = http
        .post(&url)
        .header(HEADER_GATEWAY_TIMESTAMP, now.to_string())
        .header(HEADER_GATEWAY_SIGNATURE, good_sig.clone())
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1);
    assert_eq!(broker.state.lock().unwrap().submitted[0].limit_price, Some(fd("222")));

    // 5. Replay exact same fill_id -> 200 DuplicateFillIgnored, ZERO duplicate sells!
    let r_dup = http
        .post(&url)
        .header(HEADER_GATEWAY_TIMESTAMP, now.to_string())
        .header(HEADER_GATEWAY_SIGNATURE, good_sig)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup.status(), StatusCode::OK);
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1);

    // 6. Gateway ALREADY armed exit (`armed_exit_order_ids = ["gw-exit-99"]`) -> ZERO duplicates!
    let gw_armed_ev = OrderFillCallbackEvent {
        fill_id: "gw-armed-fill-202".to_string(),
        order_id: "gw-entry-202".to_string(),
        client_order_id: "qv-gw-202".to_string(),
        parent_order_id: None,
        plugin_id: "alpaca".to_string(),
        symbol: "NVDA".to_string(),
        asset_type: "equity".to_string(),
        side: "buy".to_string(),
        filled_qty: "3".to_string(),
        filled_avg_price: "130".to_string(),
        order_status: "filled".to_string(),
        order_class: "simple".to_string(),
        has_active_child_legs: false,
        armed_exit_order_ids: vec!["gw-exit-99".to_string()],
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    let gw_body = serde_json::to_vec(&gw_armed_ev).unwrap();
    let gw_sig = sign_gateway_callback_payload(signing_secret, now, &gw_body);
    let r_gw = http
        .post(&url)
        .header(HEADER_GATEWAY_TIMESTAMP, now.to_string())
        .header(HEADER_GATEWAY_SIGNATURE, gw_sig)
        .body(gw_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_gw.status(), StatusCode::OK);
    // Still only 1 broker submission total (zero duplicate for NVDA)!
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1);

    let _ = tx.send(true);
    let _ = handle.await;
}

#[tokio::test]
async fn scenario_4_ai_order_adjustments_replaces_resting_exit_cleanly() {
    let dir = tempdir().unwrap();
    let cfg = test_agent_config(dir.path(), "ag-adj-1");
    let broker = ScriptedBroker::new(true, true);
    let client = QuantVibeClient::new("http://127.0.0.1:9", None).unwrap();

    // Seed held long NVDA + resting exit order `exit-nvda-1 @ $140.00`
    {
        let mut st = broker.state.lock().unwrap();
        st.positions.push(PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("5"),
            avg_cost: fd("125"),
            mark_price: fd("132"),
            market_value: fd("660"),
            unrealized_pnl: fd("35"),
            option_type: None,
            strike: None,
            expiration: None,
        });
        st.open_orders.push(OpenOrder {
            broker_order_ref: "exit-nvda-1".into(),
            client_order_id: "exit_tp_nvda_v1".into(),
            parent_order_id: None,
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            order_class: Some("simple".into()),
            quantity: fd("5"),
            filled_quantity: FixedDecimal::ZERO,
            remaining_quantity: fd("5"),
            limit_price: Some(fd("140")),
            stop_price: None,
            notional: None,
            time_in_force: Some("gtc".into()),
            status: "accepted".into(),
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
        });
    }

    let adapter = ScriptedAdapter {
        orders: Vec::new(),
        adjustments: vec![OrderAdjustment {
            order_id: Some("exit-nvda-1".to_string()),
            symbol: "NVDA".to_string(),
            new_limit_price: Some(fd("152.50")),
            new_stop_price: None,
            new_stop_limit_price: None,
            new_quantity: None,
            rationale: "Raise target after momentum breakout".to_string(),
        }],
        captured_unprotected: Arc::new(Mutex::new(Vec::new())),
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert_eq!(summary.orders_adjusted, 1);
    let replaced = broker.state.lock().unwrap().replaced.clone();
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].0, "exit-nvda-1");
    assert_eq!(replaced[0].1.limit_price, Some(fd("152.50")));
}

#[tokio::test]
async fn scenario_5_cancel_before_close_tp_filled_during_cancel_aborts_with_zero_short() {
    let dir = tempdir().unwrap();
    let cfg = test_agent_config(dir.path(), "ag-cancel-race");
    let broker = ScriptedBroker::new(true, true);
    let client = QuantVibeClient::new("http://127.0.0.1:9", None).unwrap();

    // Seed held long NVDA qty=5 + resting gateway exit `exit_tp_race_v1` that fills during cancel!
    {
        let mut st = broker.state.lock().unwrap();
        st.positions.push(PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("5"),
            avg_cost: fd("125"),
            mark_price: fd("135"),
            market_value: fd("675"),
            unrealized_pnl: fd("50"),
            option_type: None,
            strike: None,
            expiration: None,
        });
        st.open_orders.push(OpenOrder {
            broker_order_ref: "exit-race-1".into(),
            client_order_id: "exit_tp_race_v1".into(),
            parent_order_id: None,
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            order_class: Some("simple".into()),
            quantity: fd("5"),
            filled_quantity: FixedDecimal::ZERO,
            remaining_quantity: fd("5"),
            limit_price: Some(fd("140")),
            stop_price: None,
            notional: None,
            time_in_force: Some("gtc".into()),
            status: "accepted".into(),
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
        });
        st.fill_during_cancel_id = Some("exit-race-1".into());
    }

    // AI emits an early closing SELL NVDA qty=5 @ $134
    let early_close = OrderIntent {
        client_order_id: String::new(),
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        quantity: fd("5"),
        limit_price: Some(fd("134")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: Some(PositionIntentKind::SellToClose),
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "Early close".into(),
    };
    let adapter = ScriptedAdapter {
        orders: vec![early_close],
        adjustments: Vec::new(),
        captured_unprotected: Arc::new(Mutex::new(Vec::new())),
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    // Must detect OPEN_ORDER_FILLED_DURING_CANCEL and submit ZERO closing sells (ZERO accidental short!)
    assert!(
        summary
            .orders_rejected
            .iter()
            .any(|r| r.code == "OPEN_ORDER_FILLED_DURING_CANCEL"),
        "expected OPEN_ORDER_FILLED_DURING_CANCEL rejection, got {:?}",
        summary.orders_rejected
    );
    assert!(
        broker.state.lock().unwrap().submitted.is_empty(),
        "must NEVER submit closing sell after resting TP filled during cancel"
    );
}

#[tokio::test]
async fn scenario_6_corrupt_state_quarantines_surfaces_unprotected_holding_to_ai_with_zero_blind_dump() {
    let dir = tempdir().unwrap();
    let cfg = test_agent_config(dir.path(), "ag-corrupt-ai");
    let state_path = resolve_runtime_state_path(&cfg);
    std::fs::write(&state_path, b"{ \"pending_exit_plans\": { truncated").unwrap();

    let broker = ScriptedBroker::new(true, true);
    let client = QuantVibeClient::new("http://127.0.0.1:9", None).unwrap();

    // Seed unprotected live holding MSFT qty=4 with ZERO resting exit orders!
    broker.state.lock().unwrap().positions.push(PositionSnapshot {
        symbol: "MSFT".into(),
        asset_type: AssetType::Equity,
        quantity: fd("4"),
        avg_cost: fd("400"),
        mark_price: fd("415"),
        market_value: fd("1660"),
        unrealized_pnl: fd("60"),
        option_type: None,
        strike: None,
        expiration: None,
    });

    // AI receives UNPROTECTED_HOLDING MSFT and chooses to attach resting OCO exit ($450 TP / $385 SL)!
    let captured_unprotected = Arc::new(Mutex::new(Vec::new()));
    let adapter = ScriptedAdapter {
        orders: Vec::new(),
        adjustments: vec![OrderAdjustment {
            order_id: None,
            symbol: "MSFT".to_string(),
            new_limit_price: Some(fd("450.00")),
            new_stop_price: Some(fd("385.00")),
            new_stop_limit_price: None,
            new_quantity: None,
            rationale: "Attach AI-selected OCO target/stop after state recovery".to_string(),
        }],
        captured_unprotected: captured_unprotected.clone(),
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    // 1. Corrupt state file was quarantined to `*.corrupt.<ts>` cleanly (no crash-loop!)
    let quarantined: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.contains(".corrupt."))
        .collect();
    assert_eq!(quarantined.len(), 1, "expected quarantined corrupt state file");

    // 2. Unprotected holding MSFT was surfaced prominently to the AI trader (NEVER blindly dumped!)
    let seen_unprotected = captured_unprotected.lock().unwrap().clone();
    assert_eq!(seen_unprotected.len(), 1);
    assert_eq!(seen_unprotected[0].symbol, "MSFT");
    assert_eq!(seen_unprotected[0].uncovered_quantity, fd("4"));

    // 3. AI attached its chosen OCO exit order cleanly via `order_adjustments` (`order_id: None`)!
    assert_eq!(summary.orders_adjusted, 1);
    let submitted = broker.state.lock().unwrap().submitted.clone();
    assert_eq!(submitted.len(), 1, "expected exactly ONE AI-chosen exit order (zero blind dump)");
    assert_eq!(submitted[0].symbol, "MSFT");
    assert_eq!(submitted[0].side, OrderSide::Sell);
    assert_eq!(submitted[0].quantity, fd("4"));
    assert_eq!(submitted[0].order_class, Some(OrderClass::Oco));
    assert_eq!(submitted[0].take_profit_price, Some(fd("450.00")));
    assert_eq!(submitted[0].stop_loss_price, Some(fd("385.00")));
}
