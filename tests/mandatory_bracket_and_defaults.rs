//! Dedicated tests for:
//! 1. Default `interval_seconds == 900` across `AgentConfig::default()` & `DEFAULT_INTERVAL_SECONDS`.
//! 2. Mandatory broker-native GTC bracket protection on opening equity entries by default
//!    (`require_bracket_on_entry: true`) in Stage A, prompt/JSON parsing, GatewayRiskClamp,
//!    TradeGatewayBroker Protobuf serialization, and AlpacaBroker JSON wire serialization.
//! 3. Defined-risk long options (simple, DAY) vs blocked short options & option brackets.
//! 4. Closing / risk-reducing orders always permitted without a bracket (including extended hours
//!    and kill-switch).

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{TimeZone, Utc};
use http::{header, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use prost::Message;
use quant_agent::adapters::{
    decision_output_contract_prompt, parse_adapter_decision_json, AdapterDecision, AdapterError,
    CycleContext, DecisionAdapter, MarketSessionContext,
};
use quant_agent::broker::alpaca::AlpacaBroker;
use quant_agent::broker::gateway::{pb, TradeGatewayBroker};
use quant_agent::broker::Broker;
use quant_agent::config::{
    AgentConfig, BrokerKind, ExecutionEnv, UploadPolicy, DEFAULT_INTERVAL_SECONDS,
};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{run_once_cycle, CycleOptions};
use quant_agent::permission::MarketSession;
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{
    evaluate_order_batch, evaluate_order_batch_with_context, AccountSnapshot, AssetType,
    OrderClass, OrderIntent, OrderSide, OrderType, PositionIntentKind, PositionSnapshot,
    RiskEvalContext, RiskPolicy,
};
use quant_agent::templates::get_bundled_template;
use quant_agent::wire::{AutoTradeReviewedInvestmentProto, AutoTradeRunAnalysisProto};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn base_snapshot() -> AccountSnapshot {
    AccountSnapshot {
        as_of_utc: "2026-06-01T14:30:00Z".into(),
        equity_nav: fd("50000"),
        cash: fd("40000"),
        buying_power: fd("40000"),
        last_equity: fd("50000"),
        account_status: "ACTIVE".into(),
        shorting_enabled: true,
        options_trading_level: Some(2),
        positions: vec![PositionSnapshot {
            symbol: "AAPL".into(),
            asset_type: AssetType::Equity,
            quantity: fd("10"),
            avg_cost: fd("195"),
            mark_price: fd("200"),
            market_value: fd("2000"),
            unrealized_pnl: fd("50"),
            option_type: None,
            strike: None,
            expiration: None,
        }],
        ..Default::default()
    }
}

fn make_order(symbol: &str, side: OrderSide, qty: &str, px: &str) -> OrderIntent {
    OrderIntent {
        client_order_id: format!("qv-test-{symbol}"),
        symbol: symbol.into(),
        asset_type: AssetType::Equity,
        side,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(fd(px)),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: None,
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "test order".into(),
    }
}

async fn spawn_http_mock<F>(handler: F) -> String
where
    F: Fn(&str, &str, Vec<u8>) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let h = Arc::clone(&h);
                    async move {
                        let method = req.method().as_str().to_string();
                        let path = req.uri().path().to_string();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes().to_vec())
                            .unwrap_or_default();
                        let (status, ct, resp_bytes) = h(&method, &path, body);
                        let resp = Response::builder()
                            .status(StatusCode::from_u16(status).unwrap())
                            .header(header::CONTENT_TYPE, ct)
                            .body(Full::new(Bytes::from(resp_bytes)))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

#[test]
fn default_interval_is_900_and_require_bracket_defaults_true_with_env_and_txtpb_overrides() {
    assert_eq!(DEFAULT_INTERVAL_SECONDS, 900);
    let cfg = AgentConfig::default();
    assert_eq!(cfg.interval_seconds, 900);

    let policy = RiskPolicy::default();
    assert!(policy.require_bracket_on_entry);
    assert!(!policy.allow_short_options);

    let tpl = get_bundled_template("system-short-term-alpha").unwrap();
    assert!(tpl.risk_profile.require_bracket_on_entry);

    // txtpb alias support (`require_protective_exit_on_entry` and `require_bracket_on_entry`)
    let parsed_alias = AgentConfig::parse_txtpb("require_protective_exit_on_entry: false\n").unwrap();
    assert_eq!(
        parsed_alias.risk_overrides.require_bracket_on_entry,
        Some(false)
    );
    let parsed_primary = AgentConfig::parse_txtpb("require_bracket_on_entry: true\n").unwrap();
    assert_eq!(
        parsed_primary.risk_overrides.require_bracket_on_entry,
        Some(true)
    );

    // Env override `QUANTVIBE_REQUIRE_BRACKET_ON_ENTRY`
    let mut env_cfg = AgentConfig::default();
    let mut env_map = BTreeMap::new();
    env_map.insert(
        "QUANTVIBE_REQUIRE_BRACKET_ON_ENTRY".to_string(),
        "false".to_string(),
    );
    env_cfg.apply_env_map(&env_map).unwrap();
    assert_eq!(
        env_cfg.risk_overrides.require_bracket_on_entry,
        Some(false)
    );
}

#[test]
fn stage_a_enforces_mandatory_gtc_bracket_on_entry_geometry_collars_options_and_closes() {
    let mut policy = RiskPolicy {
        max_single_position_pct: fd("0.25"),
        max_options_allocation_pct: fd("0.15"),
        allow_options: true,
        allow_extended_hours: true,
        ..Default::default()
    };
    assert!(policy.require_bracket_on_entry);

    let snap = base_snapshot();
    let mut spots = BTreeMap::new();
    spots.insert("NVDA".into(), fd("125.00"));
    spots.insert("AAPL".into(), fd("200.00"));
    spots.insert("NVDA261218C00140000".into(), fd("6.50"));

    // 1. Naked equity opening BUY -> REJECTED with REQUIRE_BRACKET_ON_ENTRY!
    let naked = make_order("NVDA", OrderSide::Buy, "5", "125.00");
    let e_naked = evaluate_order_batch(&policy, &snap, &spots, vec![naked]);
    assert!(e_naked.approved.is_empty());
    assert_eq!(e_naked.rejected[0].code, "REQUIRE_BRACKET_ON_ENTRY");

    // 2. Extended-hours naked equity opening BUY -> REJECTED!
    let mut ext_naked = make_order("NVDA", OrderSide::Buy, "5", "125.00");
    ext_naked.extended_hours = true;
    let e_ext = evaluate_order_batch(&policy, &snap, &spots, vec![ext_naked]);
    assert!(e_ext.approved.is_empty());
    assert_eq!(e_ext.rejected[0].code, "REQUIRE_BRACKET_ON_ENTRY");

    // 3. Valid broker-native GTC bracket equity BUY -> APPROVED!
    let mut good_bracket = make_order("NVDA", OrderSide::Buy, "5", "125.00");
    good_bracket.order_class = Some(OrderClass::Bracket);
    good_bracket.time_in_force = Some("gtc".into());
    good_bracket.take_profit_price = Some(fd("150.00"));
    good_bracket.stop_loss_price = Some(fd("112.50"));
    let e_ok = evaluate_order_batch(&policy, &snap, &spots, vec![good_bracket.clone()]);
    assert_eq!(e_ok.approved.len(), 1, "rejected: {:?}", e_ok.rejected);

    // 4. DAY TIF on mandatory bracket -> REJECTED (BRACKET_TIF_GTC)!
    let mut day_br = good_bracket.clone();
    day_br.time_in_force = Some("day".into());
    let e_day = evaluate_order_batch(&policy, &snap, &spots, vec![day_br]);
    assert_eq!(e_day.rejected[0].code, "BRACKET_TIF_GTC");

    // 5. Inverted TP/SL geometry -> REJECTED (INVALID_BRACKET_GEOMETRY)!
    let mut inv_br = good_bracket.clone();
    inv_br.take_profit_price = Some(fd("120.00"));
    let e_inv = evaluate_order_batch(&policy, &snap, &spots, vec![inv_br]);
    assert_eq!(e_inv.rejected[0].code, "INVALID_BRACKET_GEOMETRY");

    // 6. Adversarial wide fake stop ($1.00 stop on $125 stock) -> REJECTED (BRACKET_STOP_COLLAR_EXCEEDED)!
    let mut fake_sl = good_bracket.clone();
    fake_sl.stop_loss_price = Some(fd("1.00"));
    let e_sl = evaluate_order_batch(&policy, &snap, &spots, vec![fake_sl]);
    assert_eq!(e_sl.rejected[0].code, "BRACKET_STOP_COLLAR_EXCEEDED");

    // 7. Bad reward-to-risk ratio (reward $2, risk $20 => 0.10 < 0.50) -> REJECTED!
    let mut bad_rr = good_bracket.clone();
    bad_rr.take_profit_price = Some(fd("127.00"));
    bad_rr.stop_loss_price = Some(fd("105.00"));
    let e_rr = evaluate_order_batch(&policy, &snap, &spots, vec![bad_rr]);
    assert_eq!(e_rr.rejected[0].code, "BRACKET_RISK_REWARD_TOO_LOW");

    // 8. Fractional share bracket -> REJECTED (BRACKET_WHOLE_SHARES)!
    let mut frac_br = good_bracket.clone();
    frac_br.quantity = fd("2.5");
    let e_frac = evaluate_order_batch(&policy, &snap, &spots, vec![frac_br]);
    assert_eq!(e_frac.rejected[0].code, "BRACKET_WHOLE_SHARES");

    // 9. Closing SELL on held AAPL -> ALLOWED without bracket (even with extended_hours=true AND kill-switch)!
    let mut close_sell = make_order("AAPL", OrderSide::Sell, "5", "200.00");
    close_sell.position_intent = Some(PositionIntentKind::SellToClose);
    close_sell.extended_hours = true;
    close_sell.time_in_force = Some("day".into());
    let ks_ctx = RiskEvalContext {
        now_utc: Utc.with_ymd_and_hms(2026, 6, 1, 14, 30, 0).unwrap(),
        kill_switch_active: true,
        kill_switch_allow_risk_reducing: true,
        ..Default::default()
    };
    let e_close =
        evaluate_order_batch_with_context(&policy, &snap, &spots, vec![close_sell], &ks_ctx);
    assert_eq!(e_close.approved.len(), 1, "rejected: {:?}", e_close.rejected);

    // 10. Defined-risk LONG option (simple, DAY, >= 1 DTE):
    //     - Without `take_profit_price` under default `auto_place_exit_orders=true` -> REJECTED (`REQUIRE_EXIT_TARGET_ON_ENTRY`)!
    //     - WITH `take_profit_price` (> limit_price) -> ALLOWED without bracket!
    //     - With `auto_place_exit_orders=false` -> ALLOWED without `take_profit_price`!
    //     - SHORT option -> BLOCKED (`SHORT_OPTIONS_DISALLOWED`);
    //     - Bracket on option -> REJECTED (`OPTION_BRACKET_UNSUPPORTED`)!
    let opt_ctx = RiskEvalContext {
        now_utc: Utc.with_ymd_and_hms(2026, 6, 1, 14, 30, 0).unwrap(),
        ..Default::default()
    };
    let long_opt_no_target = OrderIntent {
        client_order_id: "qv-opt-long".into(),
        symbol: "NVDA261218C00140000".into(),
        asset_type: AssetType::Option,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("1"),
        limit_price: Some(fd("6.50")),
        stop_price: None,
        option_type: Some("CALL".into()),
        strike: Some(fd("140")),
        expiration: Some("2026-12-18".into()),
        position_intent: Some(PositionIntentKind::BuyToOpen),
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "defined-risk long call".into(),
    };
    let e_opt_missing_tp = evaluate_order_batch_with_context(
        &policy,
        &snap,
        &spots,
        vec![long_opt_no_target.clone()],
        &opt_ctx,
    );
    assert_eq!(e_opt_missing_tp.rejected.len(), 1);
    assert_eq!(e_opt_missing_tp.rejected[0].code, "REQUIRE_EXIT_TARGET_ON_ENTRY");

    let mut long_opt = long_opt_no_target.clone();
    long_opt.take_profit_price = Some(fd("9.50"));
    let e_opt =
        evaluate_order_batch_with_context(&policy, &snap, &spots, vec![long_opt.clone()], &opt_ctx);
    assert_eq!(e_opt.approved.len(), 1, "rejected: {:?}", e_opt.rejected);

    let mut opt_out_auto_exit_policy = policy.clone();
    opt_out_auto_exit_policy.auto_place_exit_orders = false;
    let e_opt_no_auto = evaluate_order_batch_with_context(
        &opt_out_auto_exit_policy,
        &snap,
        &spots,
        vec![long_opt_no_target],
        &opt_ctx,
    );
    assert_eq!(e_opt_no_auto.approved.len(), 1, "rejected: {:?}", e_opt_no_auto.rejected);

    let mut short_opt = long_opt.clone();
    short_opt.side = OrderSide::Sell;
    short_opt.position_intent = Some(PositionIntentKind::SellToOpen);
    let e_short_opt =
        evaluate_order_batch_with_context(&policy, &snap, &spots, vec![short_opt], &opt_ctx);
    assert_eq!(e_short_opt.rejected[0].code, "SHORT_OPTIONS_DISALLOWED");

    let mut bracket_opt = long_opt;
    bracket_opt.order_class = Some(OrderClass::Bracket);
    bracket_opt.take_profit_price = Some(fd("9.50"));
    bracket_opt.stop_loss_price = Some(fd("4.50"));
    let e_br_opt =
        evaluate_order_batch_with_context(&policy, &snap, &spots, vec![bracket_opt], &opt_ctx);
    assert_eq!(e_br_opt.rejected[0].code, "OPTION_BRACKET_UNSUPPORTED");

    // 11. Explicit opt-out (`require_bracket_on_entry = false`) permits simple opening equity orders.
    policy.require_bracket_on_entry = false;
    let simple_open = make_order("NVDA", OrderSide::Buy, "5", "125.00");
    let e_opt_out = evaluate_order_batch(&policy, &snap, &spots, vec![simple_open]);
    assert_eq!(
        e_opt_out.approved.len(),
        1,
        "rejected: {:?}",
        e_opt_out.rejected
    );
}

#[test]
fn prompt_contract_and_parser_support_bracket_fields_and_nested_alpaca_syntax() {
    let prompt = decision_output_contract_prompt("agent_acp");
    assert!(prompt.contains("\"order_class\": \"bracket\""));
    assert!(prompt.contains("\"take_profit_price\""));
    assert!(prompt.contains("\"stop_loss_price\""));
    assert!(prompt.contains("require_bracket_on_entry=true"));

    let ms = MarketSessionContext {
        session_phase: "overnight".into(),
        session: MarketSession::Overnight,
        can_trade_equities: true,
        can_trade_options: false,
        is_extended_hours: true,
        schedule_mode: "23_5".into(),
        overnight_tradable_by_symbol: BTreeMap::new(),
    };
    let guidance = ms.prompt_guidance_with_bracket(true, true);
    assert!(guidance.contains("NEW OPENING equity/ETF orders are BLOCKED"));

    let ctx = CycleContext {
        run_id: "run-1".into(),
        agent_id: "agent-1".into(),
        template: get_bundled_template("system-short-term-alpha").unwrap(),
        account: base_snapshot(),
        open_orders: vec![],
        quotes: BTreeMap::new(),
        ground_truth: BTreeMap::new(),
        desk_cards: BTreeMap::new(),
        symbols: vec!["NVDA".into()],
        benchmark_symbol: "SPY".into(),
        risk_policy: RiskPolicy::default(),
        market_session: None,
        permission_summary: None,
        permission_feedback: vec![],
        unprotected_holdings: vec![],
        wash_sale_cooldowns: vec![],
        watched_symbols: vec![],
        option_chains: BTreeMap::new(),
    };

    // Nested Alpaca syntax (`take_profit: {"limit_price": ...}`) auto-infers Bracket + GTC
    let raw = json!({
        "orders": [{
            "symbol": "NVDA",
            "asset_type": "EQUITY",
            "side": "BUY",
            "order_type": "LIMIT",
            "quantity": 4,
            "limit_price": 125.0,
            "take_profit": { "limit_price": 150.0 },
            "stop_loss": { "stop_price": 112.0 }
        }]
    })
    .to_string();
    let dec = parse_adapter_decision_json(&raw, &ctx, "agent_acp").unwrap();
    assert_eq!(dec.orders.len(), 1);
    assert_eq!(dec.orders[0].order_class, Some(OrderClass::Bracket));
    assert_eq!(dec.orders[0].time_in_force.as_deref(), Some("gtc"));
    assert_eq!(dec.orders[0].take_profit_price, Some(fd("150")));
    assert_eq!(dec.orders[0].stop_loss_price, Some(fd("112")));
}

#[tokio::test]
async fn trade_gateway_and_alpaca_brokers_serialize_bracket_legs_and_gtc_tif() {
    // 1. Mock TradeGateway capturing binary Protobuf SubmitOrderRequest
    let captured_pb: Arc<Mutex<Vec<pb::SubmitOrderRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_gw = Arc::clone(&captured_pb);
    let gw_url = spawn_http_mock(move |method, path, body| match (method, path) {
        ("POST", "/v1/orders") => {
            let req = pb::SubmitOrderRequest::decode(body.as_slice()).unwrap();
            cap_gw.lock().unwrap().push(req.clone());
            let resp = pb::Order {
                id: "gw-br-1".into(),
                client_order_id: req.client_order_id,
                symbol: req.symbol.clone(),
                broker_symbol: req.symbol,
                asset_class: req.asset_class,
                side: req.side,
                order_type: req.order_type,
                order_class: req.order_class,
                time_in_force: req.time_in_force,
                qty: req.qty,
                limit_price: req.limit_price,
                status: pb::OrderStatus::Submitted as i32,
                raw_status: "new".into(),
                ..Default::default()
            };
            (201, "application/x-protobuf", resp.encode_to_vec())
        }
        ("GET", "/v1/preferences") => {
            let prefs = pb::UserTradingPreferences {
                allow_equities: true,
                allow_options: true,
                allow_short_equity: false,
                allow_extended_hours: true,
                max_order_notional: Some(pb::DecimalValue {
                    units: 10_000,
                    nanos: 0,
                }),
                max_single_position_pct: Some(pb::DecimalValue {
                    units: 0,
                    nanos: 250_000_000,
                }),
                require_bracket_on_entry: Some(true),
                ..Default::default()
            };
            (200, "application/x-protobuf", prefs.encode_to_vec())
        }
        _ => (404, "application/json", b"{\"error\":\"not found\"}".to_vec()),
    })
    .await;

    let gw_broker = TradeGatewayBroker::new(
        gw_url,
        Some("tok-bracket-test-123456".into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();

    let clamp = gw_broker.fetch_gateway_risk_clamp().await.unwrap();
    assert!(clamp.require_bracket_on_entry);

    let mut ord = make_order("BRK-B", OrderSide::Buy, "3", "450.00");
    ord.order_class = Some(OrderClass::Bracket);
    ord.time_in_force = Some("gtc".into());
    ord.take_profit_price = Some(fd("495.00"));
    ord.stop_loss_price = Some(fd("425.00"));

    gw_broker
        .submit_order(&ord, Some(fd("450.00")))
        .await
        .unwrap();
    {
        let sent = captured_pb.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].symbol, "BRK.B");
        assert_eq!(sent[0].order_class, pb::OrderClass::Bracket as i32);
        assert_eq!(sent[0].time_in_force, pb::TimeInForce::Gtc as i32);
        assert_eq!(
            sent[0]
                .take_profit
                .as_ref()
                .unwrap()
                .limit_price
                .as_ref()
                .unwrap()
                .units,
            495
        );
        assert_eq!(
            sent[0]
                .stop_loss
                .as_ref()
                .unwrap()
                .stop_price
                .as_ref()
                .unwrap()
                .units,
            425
        );
    }

    // 2. Mock direct Alpaca /v2/orders capturing JSON wire payload
    let captured_json: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_alp = Arc::clone(&captured_json);
    let alp_url = spawn_http_mock(move |method, path, body| match (method, path) {
        ("POST", "/v2/orders") => {
            let v: Value = serde_json::from_slice(&body).unwrap();
            cap_alp.lock().unwrap().push(v.clone());
            let resp = json!({
                "id": "alp-br-1",
                "client_order_id": v["client_order_id"],
                "symbol": v["symbol"],
                "side": v["side"],
                "type": v["type"],
                "order_class": v["order_class"],
                "time_in_force": v["time_in_force"],
                "qty": v["qty"],
                "filled_qty": "0",
                "status": "new"
            });
            (200, "application/json", resp.to_string().into_bytes())
        }
        _ => (404, "application/json", b"{\"error\":\"not found\"}".to_vec()),
    })
    .await;

    let alp_broker = AlpacaBroker::new_with_base_url(
        "PKTESTBRACKET123456".into(),
        "secret-test".into(),
        alp_url,
        false,
    )
    .unwrap();
    alp_broker
        .submit_order(&ord, Some(fd("450.00")))
        .await
        .unwrap();
    {
        let sent = captured_json.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["symbol"], "BRK.B");
        assert_eq!(sent[0]["order_class"], "bracket");
        assert_eq!(sent[0]["time_in_force"], "gtc");
        assert_eq!(sent[0]["take_profit"]["limit_price"], "495");
        assert_eq!(sent[0]["stop_loss"]["stop_price"], "425");
    }
}

struct StandaloneBracketAdapter;

#[async_trait]
impl DecisionAdapter for StandaloneBracketAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        // Prove broker quotes were hydrated into BOTH ctx.quotes and ctx.ground_truth!
        let spot = ctx
            .spot_prices_map()
            .get("NVDA")
            .copied()
            .expect("broker live quote must populate NVDA spot_price in standalone/offline mode");
        let spot_f64 = spot.to_f64();
        let mut cited = BTreeMap::new();
        cited.insert("NVDA.spot_price".to_string(), spot_f64);
        Ok(AdapterDecision {
            order_adjustments: Vec::new(),
            orders: vec![OrderIntent {
                client_order_id: "standalone-nvda-1".into(),
                symbol: "NVDA".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("5"),
                limit_price: Some(spot),
                stop_price: None,
                option_type: None,
                strike: None,
                expiration: None,
                position_intent: None,
                time_in_force: Some("gtc".into()),
                extended_hours: false,
                order_class: Some(OrderClass::Bracket),
                take_profit_price: Some(fd("140")),
                stop_loss_price: Some(fd("115")),
                stop_loss_limit_price: None,
                rationale: "Standalone broker-quoted GTC bracket entry.".into(),
            }],
            run_analysis: AutoTradeRunAnalysisProto {
                schema_version: 1,
                decision_mode: "standalone_test".into(),
                reviewed_investments: vec![AutoTradeReviewedInvestmentProto {
                    symbol: "NVDA".into(),
                    asset_type: "equity".into(),
                    outcome: "ORDER_PROPOSED".into(),
                    verdict: "BUY".into(),
                    sentiment: "bullish".into(),
                    conviction: 80,
                    spot_price: Some(spot_f64),
                    decision_reason: "Standalone broker quote verified.".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            cited_metrics: cited,
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        })
    }

    fn name(&self) -> &'static str {
        "standalone_test"
    }
}

fn pb_dec(units: i64, nanos: i32) -> Option<pb::DecimalValue> {
    Some(pb::DecimalValue { units, nanos })
}

async fn spawn_standalone_mock_gateway(
    captured_orders: Arc<Mutex<Vec<pb::SubmitOrderRequest>>>,
) -> String {
    spawn_http_mock(move |method, raw_path, body| {
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let now_rfc = Utc::now().to_rfc3339();
        match (method, path) {
            ("GET", "/v1/account") => {
                let msg = pb::Account {
                    plugin_id: "alpaca".into(),
                    environment: pb::ExecutionEnvironment::Paper as i32,
                    account_id: "PA-STANDALONE-1".into(),
                    account_label: "Standalone Paper".into(),
                    status: "ACTIVE".into(),
                    currency: "USD".into(),
                    cash: pb_dec(50_000, 0),
                    buying_power: pb_dec(50_000, 0),
                    equity: pb_dec(50_000, 0),
                    non_marginable_buying_power: pb_dec(50_000, 0),
                    last_equity: pb_dec(50_000, 0),
                    options_trading_level: 2,
                    shorting_enabled: true,
                    ..Default::default()
                };
                (200, "application/x-protobuf", msg.encode_to_vec())
            }
            ("GET", "/v1/positions") => (
                200,
                "application/x-protobuf",
                pb::ListPositionsResponse { positions: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/orders") => (
                200,
                "application/x-protobuf",
                pb::ListOrdersResponse { orders: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/fills") => (
                200,
                "application/x-protobuf",
                pb::ListFillsResponse { fills: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/clock") => {
                let clock = pb::MarketClockProto {
                    timestamp_utc: "2026-06-01T14:30:00Z".into(),
                    is_open: true,
                    next_open_utc: "2026-06-02T13:30:00Z".into(),
                    next_close_utc: "2026-06-01T20:00:00Z".into(),
                    session_phase: "regular".into(),
                    can_trade_equities: true,
                    can_trade_options: true,
                    is_extended_hours: false,
                    schedule_mode: "23_5".into(),
                };
                (200, "application/x-protobuf", clock.encode_to_vec())
            }
            ("GET", "/v1/preferences") => {
                let prefs = pb::UserTradingPreferences {
                    allow_equities: true,
                    allow_options: true,
                    allow_short_equity: false,
                    allow_extended_hours: true,
                    allow_fractional_shares: true,
                    allow_naked_short_calls: false,
                    max_order_notional: pb_dec(25_000, 0),
                    max_single_position_pct: pb_dec(0, 250_000_000),
                    max_daily_loss: pb_dec(2_500, 0),
                    max_drawdown_pct: pb_dec(0, 150_000_000),
                    max_orders_per_day: 100,
                    require_approval: false,
                    require_bracket_on_entry: Some(true),
                    ..Default::default()
                };
                (200, "application/x-protobuf", prefs.encode_to_vec())
            }
            ("GET", p) if p.starts_with("/v1/assets/") => {
                let sym = p.trim_start_matches("/v1/assets/").to_ascii_uppercase();
                let asset = pb::Asset {
                    symbol: sym.clone(),
                    broker_symbol: sym,
                    asset_class: pb::AssetClass::UsEquity as i32,
                    asset_class_other: String::new(),
                    name: "NVIDIA Corporation".into(),
                    exchange: "NASDAQ".into(),
                    status: "active".into(),
                    tradable: true,
                    marginable: true,
                    shortable: true,
                    easy_to_borrow: true,
                    fractionable: true,
                    overnight_tradable: true,
                };
                (200, "application/x-protobuf", asset.encode_to_vec())
            }
            ("GET", "/v1/quotes/latest") => {
                let resp = pb::QuotesResponse {
                    quotes: vec![pb::QuoteProto {
                        symbol: "NVDA".into(),
                        bid_price: pb_dec(124, 900_000_000),
                        ask_price: pb_dec(125, 100_000_000),
                        last_price: pb_dec(125, 0),
                        timestamp_utc: now_rfc,
                    }],
                };
                (200, "application/x-protobuf", resp.encode_to_vec())
            }
            ("POST", "/v1/orders") => {
                let req = pb::SubmitOrderRequest::decode(body.as_slice()).unwrap();
                captured_orders.lock().unwrap().push(req.clone());
                let resp = pb::Order {
                    id: "gw-standalone-1".into(),
                    client_order_id: req.client_order_id,
                    plugin_id: "alpaca".into(),
                    symbol: req.symbol.clone(),
                    broker_symbol: req.symbol,
                    asset_class: req.asset_class,
                    side: req.side,
                    order_type: req.order_type,
                    order_class: req.order_class,
                    time_in_force: req.time_in_force,
                    qty: req.qty,
                    filled_qty: req.qty,
                    filled_avg_price: req.limit_price,
                    limit_price: req.limit_price,
                    extended_hours: req.extended_hours,
                    status: pb::OrderStatus::Filled as i32,
                    raw_status: "filled".into(),
                    submitted_at_utc: now_rfc.clone(),
                    filled_at_utc: now_rfc,
                    ..Default::default()
                };
                (200, "application/x-protobuf", resp.encode_to_vec())
            }
            _ => (404, "application/x-protobuf", Vec::new()),
        }
    })
    .await
}

#[tokio::test]
async fn standalone_without_api_key_makes_zero_platform_calls_and_trades_via_broker_quotes() {
    let platform_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&platform_hits);
    let platform_url = spawn_http_mock(move |_method, _path, _body| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
        (500, "application/json", b"{\"error\":\"should never be called\"}".to_vec())
    })
    .await;

    let captured_orders = Arc::new(Mutex::new(Vec::new()));
    let gw_url = spawn_standalone_mock_gateway(Arc::clone(&captured_orders)).await;
    let dir = tempfile::tempdir().unwrap();

    let mut cfg = AgentConfig {
        agent_id: "standalone-local-bot".into(),
        template_slug: "system-short-term-alpha".into(),
        api_base_url: platform_url.clone(),
        mcp_base_url: platform_url,
        upload_policy: UploadPolicy::LocalOnly,
        broker: Some(BrokerKind::TradeGateway),
        trade_gateway_url: Some(gw_url.clone()),
        symbols: vec!["NVDA".into()],
        push_telemetry: true,
        commit_intents: true,
        approval_queue_path: Some(dir.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(dir.path().join("velocity.json").to_string_lossy().into()),
        ..Default::default()
    };
    cfg.risk_overrides.max_single_position_pct = Some(0.25);

    // Pure standalone user: NO QUANTVIBE_API_KEY (`None`)!
    let client =
        QuantVibeClient::new_with_policy(&cfg.api_base_url, None, UploadPolicy::LocalOnly, &[])
            .unwrap();
    let broker = TradeGatewayBroker::new(
        gw_url,
        Some("standalone_gw_token_1234567890".into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &StandaloneBracketAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .expect("standalone cycle without QUANTVIBE_API_KEY must succeed");

    assert_eq!(
        platform_hits.load(Ordering::SeqCst),
        0,
        "standalone mode without QUANTVIBE_API_KEY must make ZERO platform HTTP calls"
    );
    assert!(!summary.telemetry_pushed);
    assert!(summary.dexter_report.passed, "Dexter must pass against broker quote ground truth");
    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    let sent = captured_orders.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].symbol, "NVDA");
    assert_eq!(sent[0].order_class, pb::OrderClass::Bracket as i32);
    assert_eq!(sent[0].time_in_force, pb::TimeInForce::Gtc as i32);
}

#[tokio::test]
async fn offline_platform_with_api_key_degrades_gracefully_and_executes_via_broker_quotes() {
    // Bind and immediately drop a TCP listener to obtain an unreachable/offline local port.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let offline_url = format!("http://{dead_addr}");

    let captured_orders = Arc::new(Mutex::new(Vec::new()));
    let gw_url = spawn_standalone_mock_gateway(Arc::clone(&captured_orders)).await;
    let dir = tempfile::tempdir().unwrap();

    let mut cfg = AgentConfig {
        agent_id: "offline-resilient-bot".into(),
        template_slug: "system-short-term-alpha".into(),
        api_base_url: offline_url.clone(),
        mcp_base_url: offline_url,
        upload_policy: UploadPolicy::LocalOnly,
        broker: Some(BrokerKind::TradeGateway),
        trade_gateway_url: Some(gw_url.clone()),
        symbols: vec!["NVDA".into()],
        push_telemetry: true,
        commit_intents: true,
        approval_queue_path: Some(dir.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(dir.path().join("velocity.json").to_string_lossy().into()),
        ..Default::default()
    };
    cfg.risk_overrides.max_single_position_pct = Some(0.25);

    // User HAS QUANTVIBE_API_KEY configured, but QuantVibe Platform is completely offline!
    let client = QuantVibeClient::new_with_policy(
        &cfg.api_base_url,
        Some("qv_test_offline_platform_key_12345".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();
    let broker = TradeGatewayBroker::new(
        gw_url,
        Some("standalone_gw_token_1234567890".into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &StandaloneBracketAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .expect("unreachable platform must degrade gracefully and never abort trading");

    assert!(summary.dexter_report.passed, "Dexter must pass against live broker quotes when platform is offline");
    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert!(
        !summary.telemetry_errors.is_empty(),
        "best-effort telemetry failures should be recorded as non-fatal warnings"
    );
    let sent = captured_orders.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].symbol, "NVDA");
    assert_eq!(sent[0].order_class, pb::OrderClass::Bracket as i32);
}
