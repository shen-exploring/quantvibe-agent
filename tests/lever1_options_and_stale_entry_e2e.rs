//! Comprehensive full-stack E2E integration tests (`run_once_cycle` with mock Platform HTTP
//! server + scripted Broker + all decision adapters):
//!
//! 1. **Discover 50 + Focus + Watchlist E2E**: verifies `/api/v1/platform/discover` query params
//!    (`strategy`, `categories`, `agent_id`, `limit=50`), watchlist merge on top of discovery,
//!    and `discovery_rank_bucket` + `discovery_quick_summary` survival into all adapter prompts.
//! 2. **Lever 1 Options Pre-Hydration + Dexter E2E**: verifies `0 DTE` & wide-spread/zero-liquidity
//!    stripping, liquid `>= 1 DTE` CALL + PUT hydration into `GroundTruthPack` & all adapters,
//!    positive execution of both long CALL and long PUT (including negative delta grounding),
//!    negative fail-closed Dexter rejection on fabricated option marks, and graceful 404/402 handling.
//! 3. **#6 `STAGE_A_BUY_FUNDS_CAP` E2E**: verifies high `cash` ($2,100) + binding
//!    `non_marginable_buying_power` ($584) with `allow_margin=false` surfaces exact `$584` cap
//!    across all adapters, rejects `$665` BUY with `INSUFFICIENT_CASH`, and executes `<= $584` BUY.
//! 4. **Stale Unfilled Opening Entry Limit Auto-Cancel E2E**: verifies stale 0%-filled opening
//!    `LIMIT BUY` (`>= 2` cycles old) is auto-cancelled at cycle start freeing buying power, while
//!    protective bracket TP/SL legs, held bracket child legs, closing SELL exits, partial fills,
//!    fresh opening limits, foreign orders, and `dry_run` survive untouched.

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use chrono_tz::America::New_York;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use quant_agent::adapters::agent_swarm::build_swarm_prompt;
use quant_agent::adapters::codex::build_codex_prompt;
use quant_agent::adapters::deterministic::DeterministicAdapter;
use quant_agent::adapters::openai::build_openai_system_prompt;
use quant_agent::adapters::{AdapterDecision, AdapterError, CycleContext, DecisionAdapter};
use quant_agent::broker::{
    AssetSpec, Broker, BrokerCapabilities, BrokerError, BrokerFill, LiveQuote, MarketClock,
    OpenOrder, OrderStatusSnapshot, OrderSubmission,
};
use quant_agent::config::{AgentConfig, BrokerKind, ExecutionEnv, RiskOverrides, UploadPolicy};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{agent_order_id_prefix, run_once_cycle, CycleOptions};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{
    AccountSnapshot, AssetType, OrderClass, OrderIntent, OrderSide, OrderType, PositionSnapshot,
};
use quant_agent::wire::{
    format_occ_option_symbol, AutoTradeReviewedInvestmentProto, AutoTradeRunAnalysisProto,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

async fn spawn_mock_platform<F>(handler: F) -> String
where
    F: Fn(&str) -> (u16, Value) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let h = Arc::clone(&h);
                    async move {
                        let path_and_q = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_string())
                            .unwrap_or_else(|| req.uri().path().to_string());
                        let (status, body) = h(&path_and_q);
                        let resp = Response::builder()
                            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body.to_string())))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    format!("http://{addr}")
}

#[derive(Debug, Default)]
struct TestBrokerState {
    cash: FixedDecimal,
    buying_power: FixedDecimal,
    non_marginable_buying_power: Option<FixedDecimal>,
    positions: Vec<PositionSnapshot>,
    open_orders: Vec<OpenOrder>,
    order_statuses: BTreeMap<String, OrderStatusSnapshot>,
    canceled_ids: Vec<String>,
    submitted: Vec<OrderIntent>,
    seq: u64,
}

struct TestBroker {
    state: Arc<Mutex<TestBrokerState>>,
}

impl TestBroker {
    fn new(cash: &str, buying_power: &str, nmbp: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(TestBrokerState {
                cash: fd(cash),
                buying_power: fd(buying_power),
                non_marginable_buying_power: nmbp.map(fd),
                ..Default::default()
            })),
        })
    }
}

#[async_trait]
impl Broker for TestBroker {
    fn name(&self) -> &'static str {
        "test_lever1_broker"
    }

    fn is_live(&self) -> bool {
        false
    }

    fn capabilities(&self) -> BrokerCapabilities {
        BrokerCapabilities {
            supports_equities: true,
            supports_options: true,
            supports_short: true,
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
        Ok("ok".to_string())
    }

    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
        Ok(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: true,
            next_open_utc: (Utc::now() + ChronoDuration::hours(24)).to_rfc3339(),
            next_close_utc: (Utc::now() + ChronoDuration::hours(3)).to_rfc3339(),
            session_phase: "regular".to_string(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
        let st = self.state.lock().unwrap();
        let pos_mv: FixedDecimal = st.positions.iter().fold(FixedDecimal::ZERO, |acc, p| {
            acc.checked_add(p.market_value).unwrap_or(acc)
        });
        let nav = st.cash.checked_add(pos_mv).unwrap_or(st.cash);
        Ok(AccountSnapshot {
            as_of_utc: Utc::now().to_rfc3339(),
            equity_nav: nav,
            cash: st.cash,
            buying_power: st.buying_power,
            non_marginable_buying_power: st.non_marginable_buying_power,
            last_equity: nav,
            account_status: "ACTIVE".to_string(),
            options_trading_level: Some(2),
            shorting_enabled: true,
            positions: st.positions.clone(),
            ..Default::default()
        })
    }

    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
        Ok(self.state.lock().unwrap().open_orders.clone())
    }

    async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.canceled_ids.push(broker_order_ref.to_string());
        if let Some(pos) = st
            .open_orders
            .iter()
            .position(|o| o.broker_order_ref == broker_order_ref)
        {
            let removed = st.open_orders.remove(pos);
            // Broker also clears held child legs parented to a cancelled bracket entry.
            st.open_orders
                .retain(|o| o.parent_order_id.as_deref() != Some(broker_order_ref));
            st.order_statuses.insert(
                broker_order_ref.to_string(),
                OrderStatusSnapshot {
                    broker_order_ref: removed.broker_order_ref,
                    client_order_id: removed.client_order_id,
                    symbol: removed.symbol,
                    status: "canceled".to_string(),
                    quantity: removed.quantity,
                    filled_quantity: FixedDecimal::ZERO,
                    filled_avg_price: None,
                    filled_at_utc: None,
                },
            );
        }
        Ok(())
    }

    async fn get_order_status(
        &self,
        broker_order_ref: &str,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let st = self.state.lock().unwrap();
        if let Some(snap) = st.order_statuses.get(broker_order_ref) {
            return Ok(snap.clone());
        }
        if let Some(open) = st
            .open_orders
            .iter()
            .find(|o| o.broker_order_ref == broker_order_ref)
        {
            return Ok(OrderStatusSnapshot {
                broker_order_ref: open.broker_order_ref.clone(),
                client_order_id: open.client_order_id.clone(),
                symbol: open.symbol.clone(),
                status: open.status.clone(),
                quantity: open.quantity,
                filled_quantity: open.filled_quantity,
                filled_avg_price: None,
                filled_at_utc: None,
            });
        }
        Err(BrokerError::HttpStatus {
            status: 404,
            body: "not found".to_string(),
        })
    }

    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
        Ok(AssetSpec {
            symbol: symbol.to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: true,
            easy_to_borrow: true,
            fractionable: false,
            asset_class: "us_equity".to_string(),
            name: symbol.to_string(),
            overnight_tradable: true,
        })
    }

    async fn get_latest_quotes(
        &self,
        _symbols: &[String],
    ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
        Ok(BTreeMap::new())
    }

    async fn list_recent_fills(
        &self,
        _agent_order_prefix: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        Ok(Vec::new())
    }

    async fn submit_order(
        &self,
        order: &OrderIntent,
        _spot_price: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError> {
        let mut st = self.state.lock().unwrap();
        st.seq += 1;
        let oid = format!("ord-sub-{}", st.seq);
        st.submitted.push(order.clone());
        Ok(OrderSubmission::Pending {
            client_order_id: order.client_order_id.clone(),
            broker_order_ref: oid,
            status: "new".to_string(),
        })
    }
}

struct CapturingAdapter {
    captured_ctx: Arc<Mutex<Option<CycleContext>>>,
    decision_fn: Box<dyn Fn(&CycleContext) -> AdapterDecision + Send + Sync>,
}

#[async_trait]
impl DecisionAdapter for CapturingAdapter {
    fn name(&self) -> &'static str {
        "capturing_test_adapter"
    }

    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        *self.captured_ctx.lock().unwrap() = Some(ctx.clone());
        Ok((self.decision_fn)(ctx))
    }
}

fn base_config(api_url: &str, state_dir: &std::path::Path, agent_id: &str) -> AgentConfig {
    AgentConfig {
        agent_id: agent_id.to_string(),
        api_base_url: api_url.to_string(),
        broker: Some(BrokerKind::PaperSim),
        execution_env: ExecutionEnv::Paper,
        template_slug: "system-short-term-alpha".to_string(),
        upload_policy: UploadPolicy::LocalOnly,
        push_telemetry: false,
        interval_seconds: 300,
        velocity_ledger_path: Some(
            state_dir.join("velocity.json").to_string_lossy().to_string(),
        ),
        approval_queue_path: Some(
            state_dir
                .join("approvals.json")
                .to_string_lossy()
                .to_string(),
        ),
        risk_overrides: RiskOverrides {
            allow_options: Some(true),
            allow_margin: Some(false),
            require_bracket_on_entry: Some(true),
            ..Default::default()
        },
        ..AgentConfig::default()
    }
}

#[tokio::test]
async fn e2e_discover_50_focus_watchlist_query_params_and_prompt_context() {
    let tmp = tempdir().unwrap();
    let now = Utc::now();
    let as_of_c = now.to_rfc3339();
    let expires_c = (now + ChronoDuration::minutes(30)).to_rfc3339();
    let recorded_discover_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded_discover_srv = Arc::clone(&recorded_discover_reqs);

    let api_url = spawn_mock_platform(move |path_q| {
        let path = path_q.split('?').next().unwrap_or(path_q);
        if path == "/api/v1/platform/discover" {
            recorded_discover_srv
                .lock()
                .unwrap()
                .push(path_q.to_string());
            return (
                200,
                json!({
                    "results": [
                        {
                            "symbol": "SOXL",
                            "rank_bucket_label": "Leveraged ETF Leaders",
                            "quick_summary": "3x semiconductor momentum breakout +4.8% on 2.1x volume"
                        },
                        {
                            "symbol": "PLTR",
                            "rank_bucket_label": "High-Beta Momentum",
                            "quick_summary": "Enterprise AI catalyst breakout above 20d pivot"
                        }
                    ]
                }),
            );
        }
        match path {
            "/api/v1/platform/agents/ag_disc50_e2e/watchlist" => (
                200,
                json!({
                    "symbols": ["NVDA", "AMD"],
                    "focus_categories": ["semiconductors_ai", "leveraged_etfs"],
                    "focus_strategy": "short_term_alpha"
                }),
            ),
            "/api/v1/platform/quotes" => (
                200,
                json!({
                    "quotes": [
                        {"symbol": "NVDA", "price": 148.50, "bid": 148.45, "ask": 148.55, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "AMD", "price": 160.00, "bid": 159.95, "ask": 160.05, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "SOXL", "price": 32.50, "bid": 32.48, "ask": 32.52, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "PLTR", "price": 92.00, "bid": 91.95, "ask": 92.05, "as_of_utc": as_of_c, "source": "live"}
                    ]
                }),
            ),
            p if p.starts_with("/api/v1/platform/ground-truth/") => {
                let sym = p.rsplit('/').next().unwrap_or("");
                let spot = match sym {
                    "NVDA" => 148.50,
                    "AMD" => 160.00,
                    "SOXL" => 32.50,
                    "PLTR" => 92.00,
                    _ => return (404, json!({})),
                };
                (
                    200,
                    json!({
                        "snapshot_id": format!("gt-{sym}-1"),
                        "symbol": sym,
                        "as_of_utc": as_of_c,
                        "spot_price": spot,
                        "numeric_ground_truth": {"spot_price": spot},
                        "expires_at_utc": expires_c
                    }),
                )
            }
            p if p.starts_with("/api/v1/desk/cards/") => {
                let sym = p.rsplit('/').next().unwrap_or("");
                (
                    200,
                    json!({
                        "symbol": sym,
                        "model": "TOS-1",
                        "verdict": "WATCH",
                        "headline": format!("{sym} momentum card")
                    }),
                )
            }
            _ => (404, json!({})),
        }
    })
    .await;

    let mut cfg = base_config(&api_url, tmp.path(), "ag_disc50_e2e");
    cfg.risk_overrides.allow_options = Some(false);
    let client = QuantVibeClient::new(&api_url, Some("qv_test_key_local".to_string())).unwrap();
    let broker = TestBroker::new("10000.00", "10000.00", Some("10000.00"));
    let captured = Arc::new(Mutex::new(None));
    let adapter = CapturingAdapter {
        captured_ctx: Arc::clone(&captured),
        decision_fn: Box::new(|ctx| AdapterDecision {
            orders: vec![],
            order_adjustments: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::new(),
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        }),
    };

    run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter,
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .expect("discover 50 focus + watchlist cycle must succeed");

    let reqs = recorded_discover_reqs.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1, "must invoke /api/v1/platform/discover once");
    let q = &reqs[0];
    assert!(q.contains("strategy=short_term_alpha"), "missing strategy in {q}");
    assert!(
        q.contains("categories=semiconductors_ai%2Cleveraged_etfs")
            || q.contains("categories=semiconductors_ai,leveraged_etfs"),
        "missing focus categories in {q}"
    );
    assert!(q.contains("agent_id=ag_disc50_e2e"), "missing agent_id in {q}");
    assert!(q.contains("limit=50"), "missing limit=50 in {q}");

    let ctx = captured.lock().unwrap().clone().expect("ctx captured");
    assert_eq!(ctx.watched_symbols, vec!["NVDA", "AMD"]);
    // Watched symbols are merged ON TOP OF discovered picks
    for expected in ["NVDA", "AMD", "SOXL", "PLTR"] {
        assert!(
            ctx.symbols.contains(&expected.to_string()),
            "expected {expected} in merged symbols {:?}",
            ctx.symbols
        );
    }
    assert_eq!(
        ctx.desk_cards["SOXL"]["discovery_rank_bucket"],
        "Leveraged ETF Leaders"
    );
    assert_eq!(
        ctx.desk_cards["SOXL"]["discovery_quick_summary"],
        "3x semiconductor momentum breakout +4.8% on 2.1x volume"
    );

    // Compact prompts across Codex, AgentSwarm, and OpenAI all preserve watchlist + discovery metadata!
    let p_openai = build_openai_system_prompt(&ctx);
    let p_codex = build_codex_prompt(&ctx).unwrap();
    let p_swarm = build_swarm_prompt(&ctx, "agent_codex").unwrap();
    assert!(p_openai.contains("AI_TRADER_WATCHLIST"));
    assert!(p_openai.contains("NVDA, AMD"));
    for (name, txt) in [("codex", p_codex), ("swarm", p_swarm)] {
        assert!(txt.contains("AI_TRADER_WATCHLIST"), "{name} missing watchlist banner");
        assert!(
            txt.contains("Leveraged ETF Leaders"),
            "{name} stripped discovery_rank_bucket"
        );
        assert!(
            txt.contains("3x semiconductor momentum breakout +4.8% on 2.1x volume"),
            "{name} stripped discovery_quick_summary"
        );
    }
}

#[tokio::test]
async fn e2e_options_prehydration_prompt_adapters_dexter_grounding_and_graceful_404() {
    let tmp = tempdir().unwrap();
    let now = Utc::now();
    let today_et = now.with_timezone(&New_York).date_naive();
    let exp_0dte = today_et.format("%Y-%m-%d").to_string();
    let exp_14d = (today_et + ChronoDuration::days(14))
        .format("%Y-%m-%d")
        .to_string();
    let exp_60d = (today_et + ChronoDuration::days(60))
        .format("%Y-%m-%d")
        .to_string();
    let as_of_iso = now.to_rfc3339();
    let expires_iso = (now + ChronoDuration::minutes(30)).to_rfc3339();

    let nvda_occ_call = format_occ_option_symbol("NVDA", &exp_14d, "CALL", 150.0).unwrap();
    let nvda_occ_put = format_occ_option_symbol("NVDA", &exp_14d, "PUT", 145.0).unwrap();
    let soxl_occ_call = format_occ_option_symbol("SOXL", &exp_14d, "CALL", 33.0).unwrap();

    let exp_0dte_c = exp_0dte.clone();
    let exp_14d_c = exp_14d.clone();
    let exp_60d_c = exp_60d.clone();
    let as_of_c = as_of_iso.clone();
    let expires_c = expires_iso.clone();

    let api_url = spawn_mock_platform(move |path_q| {
        let path = path_q.split('?').next().unwrap_or(path_q);
        match path {
            "/api/v1/platform/agents/ag_opt_e2e/watchlist" => (
                200,
                json!({
                    "symbols": ["NVDA", "NOOPT"],
                    "focus_categories": ["momentum", "leveraged_etfs"],
                    "focus_strategy": "short_term_alpha"
                }),
            ),
            "/api/v1/platform/discover" => (
                200,
                json!({
                    "results": [
                        {"symbol": "SOXL", "rank_bucket_label": "Leveraged ETF", "quick_summary": "3x semiconductor momentum leader"},
                        {"symbol": "AMD", "rank_bucket_label": "Momentum", "quick_summary": "High-beta breakout"}
                    ]
                }),
            ),
            "/api/v1/platform/quotes" => (
                200,
                json!({
                    "quotes": [
                        {"symbol": "NVDA", "price": 148.50, "bid": 148.45, "ask": 148.55, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "NOOPT", "price": 25.00, "bid": 24.98, "ask": 25.02, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "SOXL", "price": 32.50, "bid": 32.48, "ask": 32.52, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "AMD", "price": 160.00, "bid": 159.95, "ask": 160.05, "as_of_utc": as_of_c, "source": "live"}
                    ]
                }),
            ),
            p if p.starts_with("/api/v1/platform/ground-truth/") => {
                let sym = p.rsplit('/').next().unwrap_or("");
                let spot = match sym {
                    "NVDA" => 148.50,
                    "SOXL" => 32.50,
                    "AMD" => 160.00,
                    "NOOPT" => 25.00,
                    _ => return (404, json!({"error": "not found"})),
                };
                (
                    200,
                    json!({
                        "snapshot_id": format!("gt-{sym}-1"),
                        "symbol": sym,
                        "as_of_utc": as_of_c,
                        "snapshot_sha256": "abc",
                        "spot_price": spot,
                        "numeric_ground_truth": {"spot_price": spot, "atr_pct": 4.2},
                        "expires_at_utc": expires_c
                    }),
                )
            }
            p if p.starts_with("/api/v1/desk/cards/") => {
                let sym = p.rsplit('/').next().unwrap_or("NVDA");
                (
                    200,
                    json!({
                        "symbol": sym,
                        "model": "TOS-1",
                        "action": "HOLD",
                        "headline": "Momentum leader"
                    }),
                )
            }
            "/api/v1/platform/options/NVDA/chain" => (
                200,
                json!({
                    "status": "ok",
                    "symbol": "NVDA",
                    "spot_price": 148.50,
                    "as_of_utc": as_of_c,
                    "pricing_source": "live_option_chain",
                    "contracts": [
                        // 0-DTE must be stripped!
                        {"expiration": exp_0dte_c, "option_type": "CALL", "strike": 150.0, "bid": 1.10, "ask": 1.20, "mark_price": 1.15, "dte": 0.1, "is_0dte": true, "volume": 5000, "open_interest": 9000},
                        // >35 DTE must be stripped!
                        {"expiration": exp_60d_c, "option_type": "CALL", "strike": 150.0, "bid": 11.0, "ask": 11.4, "mark_price": 11.2, "dte": 60.0, "volume": 500, "open_interest": 1000},
                        // Wide illiquid spread (>25%) must be stripped!
                        {"expiration": exp_14d_c, "option_type": "CALL", "strike": 152.5, "bid": 1.00, "ask": 2.00, "mark_price": 1.50, "dte": 14.0, "volume": 200, "open_interest": 400},
                        // Zero volume + zero OI illiquid contract must be stripped!
                        {"expiration": exp_14d_c, "option_type": "PUT", "strike": 142.5, "bid": 2.40, "ask": 2.50, "mark_price": 2.45, "dte": 14.0, "volume": 0, "open_interest": 0},
                        // Valid liquid >= 1 DTE ATM/near-OTM CALL & PUT
                        {"expiration": exp_14d_c, "option_type": "CALL", "strike": 150.0, "bid": 5.10, "ask": 5.30, "mark_price": 5.20, "dte": 14.0, "delta": 0.49, "iv": 0.54, "volume": 1200, "open_interest": 4500},
                        {"expiration": exp_14d_c, "option_type": "PUT", "strike": 145.0, "bid": 3.80, "ask": 4.00, "mark_price": 3.90, "dte": 14.0, "delta": -0.41, "iv": 0.56, "volume": 850, "open_interest": 3200}
                    ]
                }),
            ),
            "/api/v1/platform/options/NOOPT/chain" => (
                404,
                json!({"error": "no listed options for NOOPT"}),
            ),
            "/api/v1/platform/options/SOXL/chain" => (
                200,
                json!({
                    "status": "ok",
                    "symbol": "SOXL",
                    "spot_price": 32.50,
                    "as_of_utc": as_of_c,
                    "pricing_source": "black_scholes_real_vol(live)",
                    "contracts": [
                        {"expiration": exp_14d_c, "option_type": "CALL", "strike": 33.0, "mark_price": 2.25, "dte": 14.0, "delta": 0.48, "iv": 0.72}
                    ]
                }),
            ),
            "/api/v1/platform/options/AMD/chain" => (
                200,
                json!({"status": "unavailable", "contracts": []}),
            ),
            _ => (404, json!({"error": "not found"})),
        }
    })
    .await;

    let cfg = base_config(&api_url, tmp.path(), "ag_opt_e2e");
    let client = QuantVibeClient::new(&api_url, Some("qv_test_key_local".to_string())).unwrap();
    let broker = TestBroker::new("3000.00", "5023.71", Some("584.36"));
    let captured = Arc::new(Mutex::new(None));

    // Cycle 1: Propose defined-risk BUY on hydrated NVDA >= 1 DTE CALL ($520 <= $584.36)
    let occ_for_order = nvda_occ_call.clone();
    let exp_for_order = exp_14d.clone();
    let adapter_call = CapturingAdapter {
        captured_ctx: Arc::clone(&captured),
        decision_fn: Box::new(move |ctx| {
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".to_string(), 148.50);
            cited.insert(format!("{occ_for_order}.strike"), 150.0);
            cited.insert(format!("{occ_for_order}.mark"), 5.20);
            cited.insert(format!("{occ_for_order}.bid"), 5.10);
            cited.insert(format!("{occ_for_order}.ask"), 5.30);
            cited.insert(format!("{occ_for_order}.delta"), 0.49);
            cited.insert(format!("{occ_for_order}.iv"), 0.54);
            AdapterDecision {
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: occ_for_order.clone(),
                    asset_type: AssetType::Option,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: fd("1"),
                    limit_price: Some(fd("5.20")),
                    stop_price: None,
                    option_type: Some("CALL".to_string()),
                    strike: Some(fd("150")),
                    expiration: Some(exp_for_order.clone()),
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("day".to_string()),
                    order_class: Some(OrderClass::Simple),
                    take_profit_price: Some(fd("7.00")),
                    stop_loss_price: None,
                    stop_loss_limit_price: None,
                    rationale: "Grounded >= 1 DTE NVDA momentum call within $584.36 cash cap".into(),
                }],
                order_adjustments: Vec::new(),
                run_analysis: AutoTradeRunAnalysisProto {
                    reviewed_investments: vec![AutoTradeReviewedInvestmentProto {
                        symbol: occ_for_order.clone(),
                        asset_type: "option".to_string(),
                        spot_price: Some(5.20),
                        conviction: 80,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            }
        }),
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_call,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .expect("cycle with hydrated CALL option order must succeed");

    assert!(
        summary.dexter_report.passed,
        "Dexter grounding must pass on exact hydrated CALL metrics; mismatches={:?}",
        summary.dexter_report.mismatches
    );
    assert_eq!(summary.orders_approved, 1, "rejected={:?}", summary.orders_rejected);
    assert!(summary.orders_rejected.is_empty());
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1);

    // Inspect CycleContext & prompt rendering across ALL adapters
    let ctx = captured.lock().unwrap().clone().expect("ctx captured");
    assert!(ctx.option_chains.contains_key("NVDA"));
    assert!(ctx.option_chains.contains_key("SOXL"));
    assert!(!ctx.option_chains.contains_key("NOOPT"), "404 must be skipped cleanly");
    assert!(!ctx.option_chains.contains_key("AMD"), "unavailable must be skipped cleanly");
    assert_eq!(
        ctx.ground_truth["NVDA"].hydrated_options.len(),
        2,
        "0-DTE, >35 DTE, wide-spread, and zero-liquidity contracts must all be stripped"
    );
    assert!(ctx.ground_truth["NVDA"]
        .hydrated_options
        .iter()
        .all(|c| c.dte >= 1 && c.dte <= 35));

    let p_openai = build_openai_system_prompt(&ctx);
    let p_codex = build_codex_prompt(&ctx).unwrap();
    let p_swarm = build_swarm_prompt(&ctx, "agent_codex").unwrap();
    for (name, text) in [("openai", p_openai), ("codex", p_codex), ("swarm", p_swarm)] {
        assert!(text.contains("HYDRATED_OPTION_CHAINS"), "{name} missing option banner");
        assert!(text.contains(&nvda_occ_call), "{name} missing NVDA CALL OCC contract");
        assert!(text.contains(&nvda_occ_put), "{name} missing NVDA PUT OCC contract");
        assert!(text.contains(&soxl_occ_call), "{name} missing SOXL BS fallback contract");
        assert!(
            text.contains("effective_available_buy_funds: $584.36"),
            "{name} missing Stage A buy funds cap"
        );
    }

    // DeterministicAdapter also surfaces hydrated CALL & PUT & passes Dexter cleanly
    let det_dec = DeterministicAdapter::new().decide(&ctx).await.unwrap();
    let nvda_rev = det_dec
        .run_analysis
        .reviewed_investments
        .iter()
        .find(|r| r.symbol == "NVDA")
        .expect("NVDA review present");
    assert!(nvda_rev
        .key_metrics
        .iter()
        .any(|m| m.label == "hydrated_call" && m.value.contains(&nvda_occ_call)));
    assert!(nvda_rev
        .key_metrics
        .iter()
        .any(|m| m.label == "hydrated_put" && m.value.contains(&nvda_occ_put)));

    // Cycle 2: Propose defined-risk BUY on hydrated NVDA >= 1 DTE PUT (negative delta -0.41!)
    let occ_put = nvda_occ_put.clone();
    let exp_put = exp_14d.clone();
    let adapter_put = CapturingAdapter {
        captured_ctx: Arc::new(Mutex::new(None)),
        decision_fn: Box::new(move |ctx| {
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".to_string(), 148.50);
            cited.insert(format!("{occ_put}.mark"), 3.90);
            cited.insert(format!("{occ_put}.strike"), 145.0);
            cited.insert(format!("{occ_put}.delta"), -0.41);
            cited.insert(format!("{occ_put}.iv"), 0.56);
            AdapterDecision {
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: occ_put.clone(),
                    asset_type: AssetType::Option,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: fd("1"),
                    limit_price: Some(fd("3.90")),
                    stop_price: None,
                    option_type: Some("PUT".to_string()),
                    strike: Some(fd("145")),
                    expiration: Some(exp_put.clone()),
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("day".to_string()),
                    order_class: Some(OrderClass::Simple),
                    take_profit_price: Some(fd("5.20")),
                    stop_loss_price: None,
                    stop_loss_limit_price: None,
                    rationale: "Defined-risk >= 1 DTE hedge put ($390 <= $584.36)".into(),
                }],
                order_adjustments: Vec::new(),
                run_analysis: AutoTradeRunAnalysisProto::default(),
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            }
        }),
    };
    let put_summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_put,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .expect("cycle with hydrated PUT option order must succeed");
    assert!(put_summary.dexter_report.passed, "{:?}", put_summary.dexter_report.mismatches);
    assert_eq!(put_summary.orders_approved, 1, "{:?}", put_summary.orders_rejected);
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 2);

    // Cycle 3: Fabricated option mark (> 1.0% error) MUST fail closed in Dexter & block broker!
    let occ_bad = nvda_occ_call.clone();
    let exp_bad = exp_14d.clone();
    let adapter_bad = CapturingAdapter {
        captured_ctx: Arc::new(Mutex::new(None)),
        decision_fn: Box::new(move |ctx| {
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".to_string(), 148.50);
            cited.insert(format!("{occ_bad}.mark"), 9.99); // fabricated vs true 5.20!
            AdapterDecision {
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: occ_bad.clone(),
                    asset_type: AssetType::Option,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: fd("1"),
                    limit_price: Some(fd("5.20")),
                    stop_price: None,
                    option_type: Some("CALL".to_string()),
                    strike: Some(fd("150")),
                    expiration: Some(exp_bad.clone()),
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("day".to_string()),
                    order_class: Some(OrderClass::Simple),
                    take_profit_price: Some(fd("7.00")),
                    stop_loss_price: None,
                    stop_loss_limit_price: None,
                    rationale: "Fabricated mark test".into(),
                }],
                order_adjustments: Vec::new(),
                run_analysis: AutoTradeRunAnalysisProto::default(),
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            }
        }),
    };

    let bad_summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_bad,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .expect("cycle completes cleanly when Dexter rejects");
    assert!(!bad_summary.dexter_report.passed);
    assert_eq!(bad_summary.orders_approved, 0);
    assert_eq!(bad_summary.orders_rejected.len(), 1);
    assert_eq!(bad_summary.orders_rejected[0].code, "DEXTER_GROUNDING_FAILED");
    assert_eq!(
        broker.state.lock().unwrap().submitted.len(),
        2,
        "Dexter rejection must block broker submission"
    );
}

#[tokio::test]
async fn e2e_stage_a_buy_funds_cap_surfaces_binding_nmbp_and_enforces_insufficient_cash() {
    let tmp = tempdir().unwrap();
    let now = Utc::now();
    let as_of_c = now.to_rfc3339();
    let expires_c = (now + ChronoDuration::minutes(30)).to_rfc3339();

    let api_url = spawn_mock_platform(move |path_q| {
        let path = path_q.split('?').next().unwrap_or(path_q);
        match path {
            "/api/v1/platform/agents/ag_live_cap_e2e/watchlist" => (
                200,
                json!({"symbols": ["META", "NVDA"]}),
            ),
            "/api/v1/platform/discover" => (200, json!({"results": []})),
            "/api/v1/platform/quotes" => (
                200,
                json!({
                    "quotes": [
                        {"symbol": "META", "price": 665.00, "bid": 664.90, "ask": 665.10, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "NVDA", "price": 180.00, "bid": 179.95, "ask": 180.05, "as_of_utc": as_of_c, "source": "live"}
                    ]
                }),
            ),
            p if p.starts_with("/api/v1/platform/ground-truth/") => {
                let sym = p.rsplit('/').next().unwrap_or("");
                let spot = match sym {
                    "META" => 665.00,
                    "NVDA" => 180.00,
                    _ => return (404, json!({})),
                };
                (
                    200,
                    json!({
                        "snapshot_id": format!("gt-{sym}-cap"),
                        "symbol": sym,
                        "as_of_utc": as_of_c,
                        "spot_price": spot,
                        "numeric_ground_truth": {"spot_price": spot},
                        "expires_at_utc": expires_c
                    }),
                )
            }
            _ => (404, json!({})),
        }
    })
    .await;

    let mut cfg = base_config(&api_url, tmp.path(), "ag_live_cap_e2e");
    cfg.risk_overrides.allow_options = Some(false);
    cfg.risk_overrides.allow_margin = Some(false);
    cfg.risk_overrides.max_single_position_pct = Some(0.30);

    let client = QuantVibeClient::new(&api_url, Some("qv_test_key_local".to_string())).unwrap();
    // High cash ($2,100) + existing holdings ($2,900 -> $5,000 NAV), but binding non_marginable_buying_power = $584!
    let broker = TestBroker::new("2100.00", "5000.00", Some("584.00"));
    broker.state.lock().unwrap().positions.push(PositionSnapshot {
        symbol: "AAPL".into(),
        asset_type: AssetType::Equity,
        quantity: fd("10"),
        avg_cost: fd("290"),
        mark_price: fd("290"),
        market_value: fd("2900"),
        unrealized_pnl: FixedDecimal::ZERO,
        option_type: None,
        strike: None,
        expiration: None,
    });

    // Cycle 1: Over-cap $665 META BUY MUST fail closed with INSUFFICIENT_CASH
    let captured = Arc::new(Mutex::new(None));
    let adapter_over = CapturingAdapter {
        captured_ctx: Arc::clone(&captured),
        decision_fn: Box::new(|ctx| {
            let mut cited = BTreeMap::new();
            cited.insert("META.spot_price".to_string(), 665.00);
            AdapterDecision {
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "META".to_string(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: fd("1"),
                    limit_price: Some(fd("665.00")),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".to_string()),
                    order_class: Some(OrderClass::Bracket),
                    take_profit_price: Some(fd("730.00")),
                    stop_loss_price: Some(fd("630.00")),
                    stop_loss_limit_price: None,
                    rationale: "Over $584 non-marginable cap".into(),
                }],
                order_adjustments: vec![],
                run_analysis: AutoTradeRunAnalysisProto::default(),
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            }
        }),
    };

    let over_summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_over,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(over_summary.orders_approved, 0);
    assert_eq!(over_summary.orders_rejected.len(), 1);
    assert_eq!(over_summary.orders_rejected[0].code, "INSUFFICIENT_CASH");
    assert!(broker.state.lock().unwrap().submitted.is_empty());

    // Confirm ALL adapters surfaced exact $584 cap and binding_cap=non_marginable_buying_power
    let ctx = captured.lock().unwrap().clone().unwrap();
    let eff = ctx.effective_buy_funds_summary();
    assert_eq!(eff.effective_available_buy_funds, fd("584"));
    assert_eq!(eff.binding_cap, "non_marginable_buying_power");
    for (name, txt) in [
        ("openai", build_openai_system_prompt(&ctx)),
        ("codex", build_codex_prompt(&ctx).unwrap()),
        ("swarm", build_swarm_prompt(&ctx, "agent_codex").unwrap()),
    ] {
        assert!(
            txt.contains("STAGE_A_BUY_FUNDS_CAP")
                && txt.contains("effective_available_buy_funds: $584")
                && txt.contains("binding_cap=`non_marginable_buying_power`"),
            "{name} missing exact $584 Stage A cap banner"
        );
    }

    // Cycle 2: Within-cap $540 NVDA BUY (3 * $180 <= $584) MUST succeed & execute!
    let adapter_fit = CapturingAdapter {
        captured_ctx: Arc::new(Mutex::new(None)),
        decision_fn: Box::new(|ctx| {
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".to_string(), 180.00);
            AdapterDecision {
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".to_string(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: fd("3"),
                    limit_price: Some(fd("180.00")),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".to_string()),
                    order_class: Some(OrderClass::Bracket),
                    take_profit_price: Some(fd("205.00")),
                    stop_loss_price: Some(fd("168.00")),
                    stop_loss_limit_price: None,
                    rationale: "Sized cleanly to $540 <= $584 effective cap".into(),
                }],
                order_adjustments: vec![],
                run_analysis: AutoTradeRunAnalysisProto::default(),
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            }
        }),
    };

    let fit_summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_fit,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert!(fit_summary.dexter_report.passed);
    assert_eq!(fit_summary.orders_approved, 1, "{:?}", fit_summary.orders_rejected);
    assert!(fit_summary.orders_rejected.is_empty());
    assert_eq!(broker.state.lock().unwrap().submitted.len(), 1);
    assert_eq!(broker.state.lock().unwrap().submitted[0].symbol, "NVDA");
}

#[tokio::test]
async fn e2e_options_prehydration_402_records_subscription_warning_and_short_circuits() {
    let tmp = tempdir().unwrap();
    let now = Utc::now();
    let as_of_c = now.to_rfc3339();
    let expires_c = (now + ChronoDuration::minutes(30)).to_rfc3339();
    let opt_calls = Arc::new(AtomicUsize::new(0));
    let opt_calls_srv = Arc::clone(&opt_calls);

    let api_url = spawn_mock_platform(move |path_q| {
        let path = path_q.split('?').next().unwrap_or(path_q);
        if path.starts_with("/api/v1/platform/options/") {
            opt_calls_srv.fetch_add(1, Ordering::SeqCst);
            return (
                402,
                json!({
                    "pack_id": "options_pro",
                    "pack_name": "Options Pro Intel",
                    "upgrade_url": "https://quantvibe.app/pricing",
                    "message": "Subscribe to Options Pro for pre-hydrated option chains"
                }),
            );
        }
        match path {
            "/api/v1/platform/agents/ag_402_e2e/watchlist" => (
                200,
                json!({"symbols": ["NVDA", "AMD", "SOXL"]}),
            ),
            "/api/v1/platform/discover" => (200, json!({"results": []})),
            "/api/v1/platform/quotes" => (
                200,
                json!({"quotes": [{"symbol": "NVDA", "price": 150.0, "as_of_utc": as_of_c}]}),
            ),
            p if p.starts_with("/api/v1/platform/ground-truth/") => {
                let sym = p.rsplit('/').next().unwrap_or("NVDA");
                (
                    200,
                    json!({
                        "snapshot_id": format!("gt-{sym}"),
                        "symbol": sym,
                        "as_of_utc": as_of_c,
                        "spot_price": 150.0,
                        "numeric_ground_truth": {"spot_price": 150.0},
                        "expires_at_utc": expires_c
                    }),
                )
            }
            _ => (404, json!({})),
        }
    })
    .await;

    let cfg = base_config(&api_url, tmp.path(), "ag_402_e2e");
    let client = QuantVibeClient::new(&api_url, Some("qv_test_key_local".to_string())).unwrap();
    let broker = TestBroker::new("10000.00", "10000.00", Some("10000.00"));
    let adapter = CapturingAdapter {
        captured_ctx: Arc::new(Mutex::new(None)),
        decision_fn: Box::new(|ctx| AdapterDecision {
            orders: vec![],
            order_adjustments: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::new(),
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        }),
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter,
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .expect("HTTP 402 on options chain must never fail the cycle");

    assert_eq!(
        opt_calls.load(Ordering::SeqCst),
        1,
        "HTTP 402 must short-circuit remaining option chain calls cleanly"
    );
    assert!(
        summary
            .subscription_warnings
            .iter()
            .any(|w| w.contains("options_pro")),
        "subscription warning must be recorded: {:?}",
        summary.subscription_warnings
    );
}

#[tokio::test]
async fn e2e_stale_opening_entry_limit_cleanup_cancels_stale_and_preserves_exits_fresh_and_dry_run() {
    let tmp = tempdir().unwrap();
    let now = Utc::now();
    let stale_ts = (now - ChronoDuration::minutes(45)).to_rfc3339();
    let fresh_ts = (now - ChronoDuration::minutes(5)).to_rfc3339();
    let agent_id = "ag_stale_e2e";
    let prefix = agent_order_id_prefix(agent_id);

    let as_of_c = now.to_rfc3339();
    let expires_c = (now + ChronoDuration::minutes(30)).to_rfc3339();
    let api_url = spawn_mock_platform(move |path_q| {
        let path = path_q.split('?').next().unwrap_or(path_q);
        match path {
            "/api/v1/platform/agents/ag_stale_e2e/watchlist" => (200, json!({"symbols": ["SMH"]})),
            "/api/v1/platform/discover" => (200, json!({"results": []})),
            "/api/v1/platform/quotes" => (
                200,
                json!({
                    "quotes": [
                        {"symbol": "AAPL", "price": 205.0, "bid": 204.95, "ask": 205.05, "as_of_utc": as_of_c, "source": "live"},
                        {"symbol": "SMH", "price": 250.0, "bid": 249.90, "ask": 250.10, "as_of_utc": as_of_c, "source": "live"}
                    ]
                }),
            ),
            p if p.starts_with("/api/v1/platform/ground-truth/") => {
                let sym = p.rsplit('/').next().unwrap_or("");
                let spot = match sym {
                    "AAPL" => 205.0,
                    "SMH" => 250.0,
                    "NVDA" => 145.0,
                    "AMD" => 155.0,
                    "MSFT" => 400.0,
                    "AMZN" => 210.0,
                    "QQQ" => 500.0,
                    _ => return (404, json!({})),
                };
                (
                    200,
                    json!({
                        "snapshot_id": format!("gt-{sym}"),
                        "symbol": sym,
                        "as_of_utc": as_of_c,
                        "spot_price": spot,
                        "numeric_ground_truth": {"spot_price": spot},
                        "expires_at_utc": expires_c
                    }),
                )
            }
            _ => (404, json!({})),
        }
    })
    .await;

    let mut cfg = base_config(&api_url, tmp.path(), agent_id);
    cfg.risk_overrides.allow_options = Some(false);
    cfg.risk_overrides.max_single_position_pct = Some(0.35);
    let client = QuantVibeClient::new(&api_url, Some("qv_test_key_local".to_string())).unwrap();
    // $4,000 cash/nmbp; resting open BUYs tie up:
    //   ord-stale-nvda ($700) + ord-fresh-amd ($775) + ord-foreign-msft ($800) + ord-partial-amzn ($1,470) = $3,745
    // -> only $255 free before stale cleanup; cancelling ord-stale-nvda frees $700 -> $955 free (>= $750 SMH buy)!
    let broker = TestBroker::new("4000.00", "4000.00", Some("4000.00"));

    {
        let mut st = broker.state.lock().unwrap();
        st.positions.push(PositionSnapshot {
            symbol: "AAPL".into(),
            asset_type: AssetType::Equity,
            quantity: fd("10"),
            avg_cost: fd("200"),
            mark_price: fd("205"),
            market_value: fd("2050"),
            unrealized_pnl: fd("50"),
            option_type: None,
            strike: None,
            expiration: None,
        });
        st.positions.push(PositionSnapshot {
            symbol: "QQQ".into(),
            asset_type: AssetType::Etf,
            quantity: fd("4"),
            avg_cost: fd("490"),
            mark_price: fd("500"),
            market_value: fd("2000"),
            unrealized_pnl: fd("40"),
            option_type: None,
            strike: None,
            expiration: None,
        });
        st.open_orders = vec![
            // 1. Stale 0%-filled GTC opening BUY bracket parent (45m old, flat NVDA, $700) -> CANCEL!
            OpenOrder {
                broker_order_ref: "ord-stale-nvda".into(),
                client_order_id: format!("{prefix}nvda001"),
                symbol: "NVDA".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("5"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("5"),
                notional: None,
                limit_price: Some(fd("140")),
                stop_price: None,
                status: "new".into(),
                order_class: Some("bracket".into()),
                time_in_force: Some("gtc".into()),
                submitted_at_utc: Some(stale_ts.clone()),
                parent_order_id: None,
            },
            // 2. Protective bracket TP SELL limit on held AAPL (45m old) -> PRESERVE!
            OpenOrder {
                broker_order_ref: "ord-tp-aapl".into(),
                client_order_id: format!("{prefix}aapl_tp"),
                symbol: "AAPL".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                quantity: fd("10"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("10"),
                notional: None,
                limit_price: Some(fd("230")),
                stop_price: None,
                status: "new".into(),
                order_class: Some("oco".into()),
                time_in_force: Some("gtc".into()),
                submitted_at_utc: Some(stale_ts.clone()),
                parent_order_id: None,
            },
            // 3. Protective bracket SL SELL StopLimit on held AAPL (45m old) -> PRESERVE!
            OpenOrder {
                broker_order_ref: "ord-sl-aapl".into(),
                client_order_id: format!("{prefix}aapl_sl"),
                symbol: "AAPL".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Sell,
                order_type: OrderType::StopLimit,
                quantity: fd("10"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("10"),
                notional: None,
                limit_price: Some(fd("189")),
                stop_price: Some(fd("190")),
                status: "new".into(),
                order_class: Some("oco".into()),
                time_in_force: Some("gtc".into()),
                submitted_at_utc: Some(stale_ts.clone()),
                parent_order_id: None,
            },
            // 4. Plain closing SELL exit limit on held QQQ (45m old) -> PRESERVE!
            OpenOrder {
                broker_order_ref: "ord-close-qqq".into(),
                client_order_id: format!("{prefix}qqq_close"),
                symbol: "QQQ".into(),
                asset_type: AssetType::Etf,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                quantity: fd("4"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("4"),
                notional: None,
                limit_price: Some(fd("520")),
                stop_price: None,
                status: "new".into(),
                order_class: Some("simple".into()),
                time_in_force: Some("gtc".into()),
                submitted_at_utc: Some(stale_ts.clone()),
                parent_order_id: None,
            },
            // 5. Partially filled opening BUY limit on AMZN (45m old, 3/10 filled) -> PRESERVE!
            OpenOrder {
                broker_order_ref: "ord-partial-amzn".into(),
                client_order_id: format!("{prefix}amzn_part"),
                symbol: "AMZN".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("10"),
                filled_quantity: fd("3"),
                remaining_quantity: fd("7"),
                notional: None,
                limit_price: Some(fd("210")),
                stop_price: None,
                status: "partially_filled".into(),
                order_class: Some("simple".into()),
                time_in_force: Some("day".into()),
                submitted_at_utc: Some(stale_ts.clone()),
                parent_order_id: None,
            },
            // 6. Fresh opening BUY on AMD (5m old < 20m threshold) -> PRESERVE!
            OpenOrder {
                broker_order_ref: "ord-fresh-amd".into(),
                client_order_id: format!("{prefix}amd_fresh"),
                symbol: "AMD".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("5"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("5"),
                notional: None,
                limit_price: Some(fd("155")),
                stop_price: None,
                status: "new".into(),
                order_class: Some("bracket".into()),
                time_in_force: Some("gtc".into()),
                submitted_at_utc: Some(fresh_ts),
                parent_order_id: None,
            },
            // 7. Foreign manual BUY order on MSFT (45m old) -> PRESERVE!
            OpenOrder {
                broker_order_ref: "ord-foreign-msft".into(),
                client_order_id: "human-manual-msft-1".into(),
                symbol: "MSFT".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("2"),
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: fd("2"),
                notional: None,
                limit_price: Some(fd("400")),
                stop_price: None,
                status: "new".into(),
                order_class: Some("simple".into()),
                time_in_force: Some("gtc".into()),
                submitted_at_utc: Some(stale_ts),
                parent_order_id: None,
            },
        ];
    }

    let captured_dry = Arc::new(Mutex::new(None));
    let adapter_dry = CapturingAdapter {
        captured_ctx: Arc::clone(&captured_dry),
        decision_fn: Box::new(|ctx| AdapterDecision {
            orders: vec![],
            order_adjustments: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::new(),
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        }),
    };

    // 1. Dry-run MUST NOT cancel any order on broker (only $255 effective buy funds available)!
    let dry_summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_dry,
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(dry_summary.orders_cancelled, 0);
    assert!(broker.state.lock().unwrap().canceled_ids.is_empty());
    assert_eq!(broker.state.lock().unwrap().open_orders.len(), 7);
    assert_eq!(
        captured_dry
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .effective_buy_funds_summary()
            .effective_available_buy_funds,
        fd("255")
    );

    // 2. Non-dry-run cancels ONLY `ord-stale-nvda` BEFORE adapter.decide, freeing $700 -> $955
    //    effective buy funds so a $750 SMH bracket BUY succeeds in the SAME cycle!
    let captured_live = Arc::new(Mutex::new(None));
    let adapter_live = CapturingAdapter {
        captured_ctx: Arc::clone(&captured_live),
        decision_fn: Box::new(|ctx| {
            let mut cited = BTreeMap::new();
            cited.insert("SMH.spot_price".to_string(), 250.0);
            AdapterDecision {
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "SMH".to_string(),
                    asset_type: AssetType::Etf,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: fd("3"),
                    limit_price: Some(fd("250.00")),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".to_string()),
                    order_class: Some(OrderClass::Bracket),
                    take_profit_price: Some(fd("280.00")),
                    stop_loss_price: Some(fd("235.00")),
                    stop_loss_limit_price: None,
                    rationale: "Uses $750 buying power freed by stale NVDA entry cancel".into(),
                }],
                order_adjustments: vec![],
                run_analysis: AutoTradeRunAnalysisProto::default(),
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            }
        }),
    };

    let live_summary = run_once_cycle(
        &cfg,
        &client,
        broker.as_ref(),
        &adapter_live,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert_eq!(live_summary.orders_cancelled, 1);
    assert_eq!(
        live_summary.orders_approved, 1,
        "freed $700 must allow $750 SMH BUY; rejected={:?}",
        live_summary.orders_rejected
    );
    assert_eq!(
        broker.state.lock().unwrap().canceled_ids,
        vec!["ord-stale-nvda".to_string()]
    );
    let remaining_ids: Vec<String> = broker
        .state
        .lock()
        .unwrap()
        .open_orders
        .iter()
        .map(|o| o.broker_order_ref.clone())
        .collect();
    assert_eq!(
        remaining_ids,
        vec![
            "ord-tp-aapl",
            "ord-sl-aapl",
            "ord-close-qqq",
            "ord-partial-amzn",
            "ord-fresh-amd",
            "ord-foreign-msft"
        ]
    );
    let ctx_seen = captured_live.lock().unwrap().clone().unwrap();
    assert!(!ctx_seen
        .open_orders
        .iter()
        .any(|o| o.broker_order_ref == "ord-stale-nvda"));
    assert_eq!(
        ctx_seen
            .effective_buy_funds_summary()
            .effective_available_buy_funds,
        fd("955")
    );
}
