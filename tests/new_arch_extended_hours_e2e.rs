use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use prost::Message;
use quant_agent::adapters::agent_swarm::{
    pb as swarm_pb, AgentSwarmAdapter, SwarmAdapterMode, SwarmHarness, SwarmIsolationPolicy,
};
use quant_agent::adapters::deterministic::DeterministicAdapter;
use quant_agent::broker::gateway::{pb as gw_pb, TradeGatewayBroker};
use quant_agent::config::{AdapterKind, AgentConfig, BrokerKind, ExecutionEnv, UploadPolicy};
use quant_agent::engine::{run_once_cycle, CycleOptions};
use quant_agent::permission::{infer_us_market_session_with_mode, MarketSession, ScheduleMode};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::secrets::SecretStore;
use quant_agent::ui::{spawn_ui_server, UiControlState};
use quant_agent::ui_config::{UiHistoryStore, UiOverridesStore};
use quant_agent::approvals::ApprovalQueue;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockHttpServer {
    base_url: String,
    recorded: Arc<Mutex<Vec<RecordedReq>>>,
    shutdown_tx: Option<watch::Sender<bool>>,
}

impl MockHttpServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedReq) -> (u16, String, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);
        let handler = Arc::new(handler);
        let (tx, mut rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let rec = Arc::clone(&rec_clone);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let rec = Arc::clone(&rec);
                                let h = Arc::clone(&h);
                                async move {
                                    let method = req.method().as_str().to_string();
                                    let path = req
                                        .uri()
                                        .path_and_query()
                                        .map(|pq| pq.as_str().to_string())
                                        .unwrap_or_else(|| "/".to_string());
                                    let mut headers = BTreeMap::new();
                                    for (k, v) in req.headers() {
                                        if let Ok(s) = v.to_str() {
                                            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                                        }
                                    }
                                    let body = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|c| c.to_bytes().to_vec())
                                        .unwrap_or_default();
                                    let rec_req = RecordedReq {
                                        method,
                                        path,
                                        headers,
                                        body,
                                    };
                                    rec.lock().unwrap().push(rec_req.clone());
                                    let (status, ct, resp_body) = h(&rec_req);
                                    let resp = Response::builder()
                                        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                                        .header("content-type", ct)
                                        .body(Full::new(Bytes::from(resp_body)))
                                        .unwrap();
                                    Ok::<_, std::convert::Infallible>(resp)
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            recorded,
            shutdown_tx: Some(tx),
        }
    }

    fn base_url(&self) -> String {
        self.base_url.clone()
    }

    fn recorded(&self) -> Vec<RecordedReq> {
        self.recorded.lock().unwrap().clone()
    }

    fn clear_recorded(&self) {
        self.recorded.lock().unwrap().clear();
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

fn pb_dec(units: i64, nanos: i32) -> Option<gw_pb::DecimalValue> {
    Some(gw_pb::DecimalValue { units, nanos })
}

#[derive(Clone)]
struct GatewayScenario {
    clock: gw_pb::MarketClockProto,
    submitted_orders: Arc<Mutex<Vec<gw_pb::SubmitOrderRequest>>>,
}

fn make_clock_proto(
    timestamp_utc: &str,
    session: MarketSession,
    mode: ScheduleMode,
) -> gw_pb::MarketClockProto {
    gw_pb::MarketClockProto {
        timestamp_utc: timestamp_utc.to_string(),
        is_open: session == MarketSession::Regular,
        next_open_utc: "2026-12-07T14:30:00Z".to_string(),
        next_close_utc: "2026-12-07T21:00:00Z".to_string(),
        session_phase: session.as_phase_str().to_string(),
        can_trade_equities: session.can_trade_equities(),
        can_trade_options: session.can_trade_options(),
        is_extended_hours: session.is_extended_hours(),
        schedule_mode: mode.as_str().to_string(),
    }
}

async fn start_mock_trade_gateway(
    scenario: Arc<Mutex<GatewayScenario>>,
    expected_gw_token: String,
) -> MockHttpServer {
    MockHttpServer::start(move |req| {
        // Verify gateway bearer auth token and confirm AI key NEVER leaks into gateway!
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(format!("Bearer {expected_gw_token}").as_str()),
            "TradeGatewayBroker must send TRADE_GATEWAY_TOKEN bearer header"
        );
        assert!(
            !req.headers.contains_key("x-agent-ai-api-key"),
            "X-Agent-AI-API-Key must NEVER leak to quantvibe-trade-gateway"
        );
        assert!(
            !req.headers.contains_key("apca-api-key-id")
                && !req.headers.contains_key("apca-api-secret-key"),
            "Broker API keys must NEVER appear in quant-agent -> gateway requests"
        );

        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now_rfc = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/v1/health") => {
                let msg = gw_pb::HealthStatus {
                    ok: true,
                    plugin_id: "alpaca_gw".into(),
                    environment: gw_pb::ExecutionEnvironment::Paper as i32,
                    message: "healthy".into(),
                    latency_ms: Some(3),
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/account") => {
                let msg = gw_pb::Account {
                    plugin_id: "alpaca_gw".into(),
                    environment: gw_pb::ExecutionEnvironment::Paper as i32,
                    account_id: "GW-23-5-E2E".into(),
                    account_label: "Paper 23/5 Gateway".into(),
                    status: "ACTIVE".into(),
                    currency: "USD".into(),
                    cash: pb_dec(100_000, 0),
                    buying_power: pb_dec(100_000, 0),
                    equity: pb_dec(100_000, 0),
                    non_marginable_buying_power: pb_dec(100_000, 0),
                    last_equity: pb_dec(100_000, 0),
                    options_trading_level: 2,
                    shorting_enabled: true,
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/positions") => (
                200,
                "application/x-protobuf".into(),
                gw_pb::ListPositionsResponse { positions: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/orders") => (
                200,
                "application/x-protobuf".into(),
                gw_pb::ListOrdersResponse { orders: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/fills") => (
                200,
                "application/x-protobuf".into(),
                gw_pb::ListFillsResponse { fills: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/clock") => {
                let clock = scenario.lock().unwrap().clock.clone();
                (200, "application/x-protobuf".into(), clock.encode_to_vec())
            }
            ("GET", p) if p.starts_with("/v1/assets/") => {
                let sym = p.trim_start_matches("/v1/assets/").to_ascii_uppercase();
                let (overnight_tradable, name) = match sym.as_str() {
                    "BRK.B" => (true, "Berkshire Hathaway Inc. Class B"),
                    "NVDA" => (true, "NVIDIA Corporation"),
                    "MSFT" => (true, "Microsoft Corporation"),
                    "AAPL" => (true, "Apple Inc."),
                    "ILLIQ" => (false, "Illiquid Small Cap Corp"),
                    _ => (true, "Equity"),
                };
                let msg = gw_pb::Asset {
                    symbol: sym.clone(),
                    broker_symbol: sym,
                    asset_class: gw_pb::AssetClass::UsEquity as i32,
                    asset_class_other: String::new(),
                    name: name.into(),
                    exchange: "NYSE".into(),
                    status: "active".into(),
                    tradable: true,
                    marginable: true,
                    shortable: true,
                    easy_to_borrow: true,
                    fractionable: true,
                    overnight_tradable,
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/quotes/latest") => {
                let quotes = vec![
                    gw_pb::QuoteProto {
                        symbol: "BRK.B".into(),
                        bid_price: pb_dec(484, 800_000_000),
                        ask_price: pb_dec(485, 200_000_000),
                        last_price: pb_dec(485, 0),
                        timestamp_utc: now_rfc.clone(),
                    },
                    gw_pb::QuoteProto {
                        symbol: "NVDA".into(),
                        bid_price: pb_dec(124, 900_000_000),
                        ask_price: pb_dec(125, 100_000_000),
                        last_price: pb_dec(125, 0),
                        timestamp_utc: now_rfc.clone(),
                    },
                    gw_pb::QuoteProto {
                        symbol: "MSFT".into(),
                        bid_price: pb_dec(419, 800_000_000),
                        ask_price: pb_dec(420, 200_000_000),
                        last_price: pb_dec(420, 0),
                        timestamp_utc: now_rfc.clone(),
                    },
                    gw_pb::QuoteProto {
                        symbol: "ILLIQ".into(),
                        bid_price: pb_dec(49, 900_000_000),
                        ask_price: pb_dec(50, 100_000_000),
                        last_price: pb_dec(50, 0),
                        timestamp_utc: now_rfc.clone(),
                    },
                    gw_pb::QuoteProto {
                        symbol: "AAPL270115C00200000".into(),
                        bid_price: pb_dec(4, 950_000_000),
                        ask_price: pb_dec(5, 50_000_000),
                        last_price: pb_dec(5, 0),
                        timestamp_utc: now_rfc.clone(),
                    },
                ];
                (
                    200,
                    "application/x-protobuf".into(),
                    gw_pb::QuotesResponse { quotes }.encode_to_vec(),
                )
            }
            ("POST", "/v1/orders") => {
                assert!(
                    req.headers
                        .get("content-type")
                        .is_some_and(|v| v.contains("application/x-protobuf")),
                    "POST /v1/orders must be binary application/x-protobuf"
                );
                let decoded = gw_pb::SubmitOrderRequest::decode(req.body.as_slice()).unwrap();
                scenario
                    .lock()
                    .unwrap()
                    .submitted_orders
                    .lock()
                    .unwrap()
                    .push(decoded.clone());

                let fill_px = decoded.limit_price.or(decoded.reference_price).or(pb_dec(100, 0));
                let ord_resp = gw_pb::Order {
                    id: format!("gw-ord-{}", decoded.symbol.replace('.', "-")),
                    client_order_id: decoded.client_order_id,
                    plugin_id: "alpaca_gw".into(),
                    symbol: decoded.symbol.clone(),
                    broker_symbol: decoded.symbol,
                    asset_class: decoded.asset_class,
                    asset_class_other: String::new(),
                    side: decoded.side,
                    order_type: decoded.order_type,
                    order_class: decoded.order_class,
                    time_in_force: decoded.time_in_force,
                    qty: decoded.qty,
                    notional: None,
                    filled_qty: decoded.qty,
                    filled_avg_price: fill_px,
                    limit_price: decoded.limit_price,
                    stop_price: decoded.stop_price,
                    extended_hours: decoded.extended_hours,
                    status: gw_pb::OrderStatus::Filled as i32,
                    raw_status: "filled".into(),
                    position_intent: decoded.position_intent,
                    submitted_at_utc: now_rfc.clone(),
                    filled_at_utc: now_rfc,
                    parent_order_id: String::new(),
                    legs: Vec::new(),
                };
                (200, "application/x-protobuf".into(), ord_resp.encode_to_vec())
            }
            _ => (404, "application/x-protobuf".into(), vec![]),
        }
    })
    .await
}

async fn start_mock_quantvibe_platform(
    fills_pushed: Arc<Mutex<Vec<Value>>>,
    runs_pushed: Arc<Mutex<Vec<Value>>>,
) -> MockHttpServer {
    MockHttpServer::start(move |req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        let exp = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();

        // Zero broker creds & zero AI keys may ever hit QuantVibe Platform!
        for forbidden_hdr in [
            "apca-api-key-id",
            "apca-api-secret-key",
            "x-agent-ai-api-key",
        ] {
            assert!(
                !req.headers.contains_key(forbidden_hdr),
                "forbidden header `{forbidden_hdr}` leaked to QuantVibe Platform"
            );
        }

        if req.method == "GET" && path_only.starts_with("/api/v1/platform/ground-truth/") {
            let raw_sym = path_only
                .trim_start_matches("/api/v1/platform/ground-truth/")
                .to_ascii_uppercase();
            let (units, px_f64) = match raw_sym.as_str() {
                "BRK.B" | "BRK-B" => ("485", 485.0),
                "NVDA" => ("125", 125.0),
                "MSFT" => ("420", 420.0),
                "ILLIQ" => ("50", 50.0),
                "AAPL270115C00200000" => ("5", 5.0),
                _ => ("100", 100.0),
            };
            let body = json!({
                "snapshot_id": format!("gt-{raw_sym}-23-5"),
                "symbol": raw_sym,
                "as_of_utc": now,
                "expires_at_utc": exp,
                "spot_price": { "units": units, "nanos": 0 },
                "numeric_ground_truth": {
                    "spot_price": px_f64,
                    "roic_5y_median": 22.5
                }
            });
            return (200, "application/json".into(), body.to_string().into_bytes());
        }
        if req.method == "GET" && path_only.contains("/desk/cards/") {
            let sym = path_only
                .rsplit('/')
                .next()
                .unwrap_or("BRK.B")
                .to_ascii_uppercase();
            let px = match sym.as_str() {
                "BRK.B" | "BRK-B" => 485.0,
                "ILLIQ" => 50.0,
                _ => 125.0,
            };
            let body = json!({
                "model": "VOS-1",
                "action": "BUY",
                "target_weight_pct": 0.05,
                "limit_price": px,
                "target_price": px * 1.25,
                "stop_price": px * 0.90,
                "conviction": "GRADE_A",
                "rationale": format!("Deterministic VOS-1 Grade A thesis on {sym} at spot {px}.")
            });
            return (200, "application/json".into(), body.to_string().into_bytes());
        }
        if req.method == "GET" && path_only.ends_with("/quotes") {
            let body = json!({
                "quotes": {
                    "BRK.B": { "spot_price": 485.0, "timestamp_utc": now },
                    "NVDA": { "spot_price": 125.0, "timestamp_utc": now },
                    "MSFT": { "spot_price": 420.0, "timestamp_utc": now },
                    "ILLIQ": { "spot_price": 50.0, "timestamp_utc": now },
                    "AAPL270115C00200000": { "spot_price": 5.0, "timestamp_utc": now }
                }
            });
            return (200, "application/json".into(), body.to_string().into_bytes());
        }
        if req.method == "POST" && path_only.ends_with("/telemetry/intents/commit") {
            return (
                200,
                "application/json".into(),
                json!({ "commit_id": "commit-23-5-001" })
                    .to_string()
                    .into_bytes(),
            );
        }
        if req.method == "POST" && path_only.ends_with("/telemetry/fills") {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let count = v["fills"].as_array().map_or(0, Vec::len);
            fills_pushed.lock().unwrap().push(v);
            return (
                200,
                "application/json".into(),
                json!({ "accepted_count": count, "rejected_count": 0, "receipts": [] })
                    .to_string()
                    .into_bytes(),
            );
        }
        if req.method == "POST" && path_only.ends_with("/telemetry/runs") {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            runs_pushed.lock().unwrap().push(v);
            return (
                200,
                "application/json".into(),
                json!({ "ok": true }).to_string().into_bytes(),
            );
        }
        if req.method == "POST" && path_only.ends_with("/telemetry/snapshot") {
            return (
                200,
                "application/json".into(),
                json!({ "ok": true }).to_string().into_bytes(),
            );
        }
        (404, "application/json".into(), b"{}".to_vec())
    })
    .await
}

async fn start_mock_agent_swarm(
    scripted_output: Arc<Mutex<String>>,
    captured_tasks: Arc<Mutex<Vec<swarm_pb::TaskRequest>>>,
    expected_ai_key: String,
    expected_swarm_token: String,
) -> MockHttpServer {
    MockHttpServer::start(move |req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        // Zero broker credentials and zero gateway tokens may ever reach agent-swarm!
        for forbidden in ["apca-api-key-id", "apca-api-secret-key"] {
            assert!(
                !req.headers.contains_key(forbidden),
                "broker header `{forbidden}` leaked into agent-swarm!"
            );
        }
        match (req.method.as_str(), path_only) {
            ("POST", "/agent_swarm.v1.AgentSwarmService/SubmitTask") => {
                assert_eq!(
                    req.headers.get("x-agent-ai-api-key").map(String::as_str),
                    Some(expected_ai_key.as_str()),
                    "agent-swarm must receive X-Agent-AI-API-Key header"
                );
                assert_eq!(
                    req.headers.get("authorization").map(String::as_str),
                    Some(format!("Bearer {expected_swarm_token}").as_str()),
                    "agent-swarm must receive swarm bearer token"
                );
                let decoded = swarm_pb::SubmitTaskRequest::decode(req.body.as_slice()).unwrap();
                let task = decoded.task.expect("task present");
                for k in task.env.keys() {
                    let up = k.to_ascii_uppercase();
                    assert!(
                        !up.contains("ALPACA") && !up.contains("APCA") && !up.contains("BROKER") && !up.contains("GATEWAY"),
                        "broker/gateway env var `{k}` leaked into agent-swarm TaskRequest.env!"
                    );
                }
                captured_tasks.lock().unwrap().push(task);

                let out = scripted_output.lock().unwrap().clone();
                let resp = swarm_pb::SubmitTaskResponse {
                    task_id: "tsk-23-5-e2e".into(),
                    events_url: String::new(),
                    status_url: String::new(),
                    result: Some(swarm_pb::TaskResult {
                        task_id: "tsk-23-5-e2e".into(),
                        session_id: "sess-23-5-e2e".into(),
                        slot_id: "slot-microvm-1".into(),
                        harness: Some(swarm_pb::Harness {
                            kind: swarm_pb::HarnessKind::AcpV1 as i32,
                            custom_name: String::new(),
                        }),
                        tier: swarm_pb::SandboxTier::MicroVm as i32,
                        status: swarm_pb::TaskStatus::Completed as i32,
                        output: out,
                        error: None,
                        fence: 1,
                        usage: None,
                        auth_slot: None,
                        loss_report: None,
                        last_event_seq: 1,
                    }),
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            ("POST", "/agent_swarm.v1.AgentSwarmService/CloseSession") => {
                let resp = swarm_pb::CloseSessionResponse { closed: true };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            _ => (404, "application/x-protobuf".into(), vec![]),
        }
    })
    .await
}

fn base_e2e_config(qv_url: String, gw_url: String, swarm_url: String, symbols: Vec<String>) -> AgentConfig {
    let mut cfg = AgentConfig {
        agent_id: "agent-3tier-23-5-e2e".into(),
        template_slug: "system-value-core-quant".into(),
        adapter: AdapterKind::AgentAcp,
        execution_env: ExecutionEnv::Paper,
        alpaca_paper: true,
        api_base_url: qv_url.clone(),
        mcp_base_url: qv_url,
        broker: Some(BrokerKind::TradeGateway),
        trade_gateway_url: Some(gw_url),
        swarm_endpoint: Some(swarm_url),
        swarm_harness: Some("acp".into()),
        symbols,
        push_telemetry: true,
        commit_intents: true,
        upload_policy: UploadPolicy::LocalOnly,
        ..Default::default()
    };
    cfg.risk_overrides.max_single_position_pct = Some(0.25);
    cfg.risk_overrides.max_orders_per_cycle = Some(8);
    cfg.risk_overrides.allow_options = Some(true);
    cfg.risk_overrides.max_options_allocation_pct = Some(0.20);
    cfg.risk_overrides.allow_market_orders = Some(true);
    cfg
}

#[tokio::test]
async fn three_container_architecture_extended_hours_23_5_all_session_phases_e2e() {
    let ai_key_canary = "sk-proj-AgentAiCanarySecretValue235E2E";
    let gw_token_canary = "gw_tok_SecretGatewayTokenValue235E2E";
    let swarm_token_canary = "swarm_tok_SecretSwarmTokenValue235E2E";
    let broker_secret_canary = "ALPACA_SUPER_SECRET_CANARY_NEVER_LEAK";

    // Confirm Sunday 21:41 ET (2026-12-07T02:41:50Z) resolves to Overnight (NOT Closed!)
    let sun_2141_utc = chrono::DateTime::parse_from_rfc3339("2026-12-07T02:41:50Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        infer_us_market_session_with_mode(sun_2141_utc, None, ScheduleMode::Hours23_5),
        MarketSession::Overnight
    );

    let submitted_orders = Arc::new(Mutex::new(Vec::<gw_pb::SubmitOrderRequest>::new()));
    let scenario = Arc::new(Mutex::new(GatewayScenario {
        clock: make_clock_proto("2026-12-07T02:41:50Z", MarketSession::Overnight, ScheduleMode::Hours23_5),
        submitted_orders: Arc::clone(&submitted_orders),
    }));
    let gw = start_mock_trade_gateway(Arc::clone(&scenario), gw_token_canary.into()).await;

    let fills_pushed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let runs_pushed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let qv = start_mock_quantvibe_platform(Arc::clone(&fills_pushed), Arc::clone(&runs_pushed)).await;

    let scripted_output = Arc::new(Mutex::new(String::new()));
    let captured_tasks = Arc::new(Mutex::new(Vec::<swarm_pb::TaskRequest>::new()));
    let swarm = start_mock_agent_swarm(
        Arc::clone(&scripted_output),
        Arc::clone(&captured_tasks),
        ai_key_canary.into(),
        swarm_token_canary.into(),
    )
    .await;

    let broker = TradeGatewayBroker::new(
        gw.base_url(),
        Some(gw_token_canary.into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap()
    .with_schedule_mode(ScheduleMode::Hours23_5);

    let client = QuantVibeClient::new_with_policy(
        qv.base_url(),
        Some("qv_test_platform_key_123456".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();

    let mut cfg = base_e2e_config(
        qv.base_url(),
        gw.base_url(),
        swarm.base_url(),
        vec!["BRK.B".into(), "ILLIQ".into(), "NVDA".into(), "MSFT".into()],
    );
    // Explicit opt-out so this E2E test exercises 23/5 Overnight/PreMarket/AfterHours opening buys.
    cfg.risk_overrides.require_bracket_on_entry = Some(false);

    // =========================================================================
    // PHASE 1: Sunday 21:41 ET (2026-12-07T02:41:50Z) — 23/5 OVERNIGHT
    //   Uses `per_session_microvm` isolation policy + `X-Agent-AI-API-Key`
    // =========================================================================
    let ai_rationale = "Overnight 23/5 Berkshire Hathaway B entry at $485.00 supported by 22.5% 5Y ROIC.";
    *scripted_output.lock().unwrap() = json!({
        "orders": [
            {
                "symbol": "BRK-B",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 2,
                "limit_price": 485.0,
                "rationale": ai_rationale
            },
            {
                "symbol": "ILLIQ",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 2,
                "limit_price": 50.0,
                "extended_hours": true,
                "time_in_force": "day",
                "rationale": "Illiquid test order that must be rejected overnight."
            },
            {
                "symbol": "AAPL270115C00200000",
                "asset_type": "OPTION",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 1,
                "limit_price": 5.0,
                "take_profit_price": 7.5,
                "option_type": "CALL",
                "strike": 200.0,
                "expiration": "2027-01-15",
                "rationale": "Option order must be rejected outside RTH."
            },
            {
                "symbol": "NVDA",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "MARKET",
                "quantity": 2,
                "rationale": "Market order must be rejected overnight."
            },
            {
                "symbol": "MSFT",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 1.5,
                "limit_price": 420.0,
                "extended_hours": true,
                "time_in_force": "day",
                "rationale": "Fractional order must be rejected overnight."
            }
        ],
        "run_analysis": {
            "schema_version": 1,
            "decision_mode": "agent_acp",
            "reviewed_investments": [
                {
                    "symbol": "BRK.B",
                    "asset_type": "equity",
                    "outcome": "ORDER_PROPOSED",
                    "verdict": "BUY",
                    "sentiment": "bullish",
                    "conviction": 88,
                    "spot_price": 485.0,
                    "decision_reason": ai_rationale,
                    "key_metrics": [{ "label": "spot_price", "value": "485.00" }]
                }
            ],
            "thinking_process": [
                {
                    "step": 1,
                    "phase": "overnight_session",
                    "title": "Verify 23/5 Overnight Session",
                    "reasoning": "Sunday 21:41 ET is active US 23/5 Overnight.",
                    "conclusion": "Submit whole-share LIMIT DAY on BRK.B."
                }
            ]
        },
        "cited_metrics": {
            "BRK.B.spot_price": 485.0,
            "BRK.B.roic_5y_median": 22.5
        },
        "ground_truth_snapshot_id": "gt-BRK.B-23-5"
    })
    .to_string();

    let microvm_adapter = AgentSwarmAdapter::new(
        SwarmAdapterMode::Acp,
        swarm.base_url(),
        SwarmHarness::Acp,
        None,
        Some(swarm_token_canary.into()),
    )
    .unwrap()
    .with_agent_ai_api_key(Some(ai_key_canary.into()))
    .with_isolation_policy(SwarmIsolationPolicy::PerSessionMicroVm);

    let ov_summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &microvm_adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    // Verify per_session_microvm wire policy + live market_session prompt context!
    {
        let tasks = captured_tasks.lock().unwrap();
        assert_eq!(tasks.len(), 1);
        let t = &tasks[0];
        assert_eq!(t.min_tier, Some(swarm_pb::SandboxTier::MicroVm as i32));
        assert_eq!(
            t.metadata.get("isolation_policy").map(String::as_str),
            Some("per_session_microvm")
        );
        assert_eq!(
            t.metadata.get("market_session").map(String::as_str),
            Some("overnight")
        );
        assert!(matches!(
            t.policy.as_ref().and_then(|p| p.mode.as_ref()),
            Some(swarm_pb::session_policy::Mode::FreshSandbox(fs))
                if fs.min_tier == swarm_pb::SandboxTier::MicroVm as i32 && fs.teardown_on_complete == Some(true)
        ));
        assert!(
            t.prompt.contains("phase=`overnight`") && t.prompt.contains("BRK.B"),
            "AI prompt must contain active overnight market_session guidance & symbols"
        );
    }

    // Only BRK.B succeeds (auto-normalized to extended_hours=true + DAY!); all 4 invalid orders rejected!
    assert_eq!(ov_summary.orders_approved, 1);
    assert_eq!(ov_summary.fills_executed.len(), 1);
    assert_eq!(ov_summary.fills_executed[0].symbol, "BRK.B");
    assert!(ov_summary.dexter_report.passed, "Dexter <= 1.0% grounding must PASS");
    let ov_rej: BTreeMap<String, String> = ov_summary
        .orders_rejected
        .iter()
        .map(|r| (r.order.symbol.clone(), r.code.clone()))
        .collect();
    assert_eq!(ov_rej.get("ILLIQ").map(String::as_str), Some("ASSET_NOT_OVERNIGHT_TRADABLE"));
    assert_eq!(
        ov_rej.get("AAPL270115C00200000").map(String::as_str),
        Some("OPTIONS_MARKET_CLOSED")
    );
    assert_eq!(ov_rej.get("NVDA").map(String::as_str), Some("EXTENDED_HOURS_ORDER_INVALID"));
    assert_eq!(ov_rej.get("MSFT").map(String::as_str), Some("EXTENDED_HOURS_ORDER_INVALID"));

    // Verify Binary Protobuf order sent to TradeGatewayBroker carried extended_hours=true, LIMIT, DAY, whole-share!
    {
        let subs = submitted_orders.lock().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].symbol, "BRK.B");
        assert!(subs[0].extended_hours, "BRK.B overnight order must carry extended_hours=true");
        assert_eq!(subs[0].order_type, gw_pb::OrderType::Limit as i32);
        assert_eq!(subs[0].time_in_force, gw_pb::TimeInForce::Day as i32);
        assert_eq!(subs[0].qty, pb_dec(2, 0));
    }

    // Verify fill telemetry pushed to QuantVibe Platform carries full AI reasoning!
    {
        let pushes = fills_pushed.lock().unwrap();
        assert_eq!(pushes.len(), 1);
        let fill_json = &pushes[0]["fills"][0];
        assert_eq!(fill_json["symbol"], "BRK.B");
        assert_eq!(fill_json["rationale"], ai_rationale);
    }

    // Also verify explicit `time_in_force: "gtc"` during Overnight is NOT mutated by engine.rs
    // auto-normalization and fails Stage A cleanly with `EXTENDED_HOURS_ORDER_INVALID`!
    submitted_orders.lock().unwrap().clear();
    *scripted_output.lock().unwrap() = json!({
        "orders": [{
            "symbol": "BRK.B",
            "asset_type": "EQUITY",
            "side": "BUY",
            "order_type": "LIMIT",
            "quantity": 1,
            "limit_price": 485.0,
            "extended_hours": true,
            "time_in_force": "gtc",
            "rationale": "Explicit GTC during Overnight must be rejected."
        }],
        "run_analysis": { "schema_version": 1, "decision_mode": "agent_acp" },
        "cited_metrics": { "BRK.B.spot_price": 485.0 },
        "ground_truth_snapshot_id": "gt-BRK.B-23-5"
    })
    .to_string();
    let gtc_ov = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &microvm_adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(gtc_ov.orders_approved, 0);
    assert_eq!(gtc_ov.orders_rejected[0].code, "EXTENDED_HOURS_ORDER_INVALID");
    assert!(submitted_orders.lock().unwrap().is_empty());

    // Also verify `schedule_mode: "legacy_16h"` on AgentConfig strictly blocks trading during
    // a 23/5 Overnight gateway clock (fail-closed clamping) and DeterministicAdapter stands pat!
    let mut legacy_cfg = base_e2e_config(
        qv.base_url(),
        gw.base_url(),
        swarm.base_url(),
        vec!["BRK.B".into()],
    );
    legacy_cfg.schedule_mode = "legacy_16h".into();
    let legacy_det = run_once_cycle(
        &legacy_cfg,
        &client,
        &broker,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        legacy_det.orders_proposed, 0,
        "Legacy16h must clamp 23_5 Overnight clock to Closed so DeterministicAdapter stands pat"
    );

    // Also verify DeterministicAdapter in Overnight: proposes BRK.B (LIMIT + DAY + extended_hours=true) & skips ILLIQ!
    submitted_orders.lock().unwrap().clear();
    let mut det_cfg = base_e2e_config(
        qv.base_url(),
        gw.base_url(),
        swarm.base_url(),
        vec!["BRK.B".into(), "ILLIQ".into()],
    );
    det_cfg.risk_overrides.require_bracket_on_entry = Some(false);
    let det_ov = run_once_cycle(
        &det_cfg,
        &client,
        &broker,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(det_ov.orders_proposed, 1, "DeterministicAdapter must filter out non-overnight ILLIQ");
    assert_eq!(det_ov.fills_executed.len(), 1);
    assert_eq!(det_ov.fills_executed[0].symbol, "BRK.B");
    assert!(submitted_orders.lock().unwrap()[0].extended_hours);

    // =========================================================================
    // PHASE 2: Pre-Market (07:30 ET) & After-Hours (18:00 ET)
    //   Uses `shared_sandbox` isolation policy on `agent_swarm`!
    // =========================================================================
    let shared_adapter = AgentSwarmAdapter::new(
        SwarmAdapterMode::Acp,
        swarm.base_url(),
        SwarmHarness::Acp,
        None,
        Some(swarm_token_canary.into()),
    )
    .unwrap()
    .with_agent_ai_api_key(Some(ai_key_canary.into()))
    .with_isolation_policy(SwarmIsolationPolicy::SharedSandbox);

    for (phase_ts, sess) in [
        ("2026-12-07T12:30:00Z", MarketSession::PreMarket),  // Mon 07:30 ET
        ("2026-12-07T23:00:00Z", MarketSession::AfterHours), // Mon 18:00 ET
    ] {
        scenario.lock().unwrap().clock = make_clock_proto(phase_ts, sess, ScheduleMode::Hours23_5);
        submitted_orders.lock().unwrap().clear();
        captured_tasks.lock().unwrap().clear();

        *scripted_output.lock().unwrap() = json!({
            "orders": [{
                "symbol": "BRK.B",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 1,
                "limit_price": 485.0,
                "extended_hours": true,
                "time_in_force": "day",
                "rationale": format!("{} extended-hours whole-share LIMIT DAY entry.", sess)
            }],
            "run_analysis": { "schema_version": 1, "decision_mode": "agent_acp" },
            "cited_metrics": { "BRK.B.spot_price": 485.0 },
            "ground_truth_snapshot_id": "gt-BRK.B-23-5"
        })
        .to_string();

        let s = run_once_cycle(
            &det_cfg,
            &client,
            &broker,
            &shared_adapter,
            CycleOptions {
                dry_run: false,
                no_telemetry: true,
                allow_live: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(s.fills_executed.len(), 1, "session {sess} must fill whole-share equity LIMIT+DAY");
        assert!(s.dexter_report.passed);
        {
            let tasks = captured_tasks.lock().unwrap();
            assert_eq!(
                tasks[0].metadata.get("isolation_policy").map(String::as_str),
                Some("shared_sandbox")
            );
            assert!(matches!(
                tasks[0].policy.as_ref().and_then(|p| p.mode.as_ref()),
                Some(swarm_pb::session_policy::Mode::FreshSession(_))
            ));
        }
        {
            let subs = submitted_orders.lock().unwrap();
            assert_eq!(subs.len(), 1);
            assert!(subs[0].extended_hours);
            assert_eq!(subs[0].time_in_force, gw_pb::TimeInForce::Day as i32);
        }
    }

    // =========================================================================
    // PHASE 3: Daily Maintenance Break (20:30 ET) & Saturday Closed
    //   Opening orders rejected (`MARKET_CLOSED`); Deterministic stands pat!
    // =========================================================================
    for (phase_ts, sess) in [
        ("2026-12-08T01:30:00Z", MarketSession::MaintenanceBreak), // Mon 20:30 ET
        ("2026-12-12T17:00:00Z", MarketSession::Closed),           // Sat 12:00 ET
    ] {
        scenario.lock().unwrap().clock = make_clock_proto(phase_ts, sess, ScheduleMode::Hours23_5);
        submitted_orders.lock().unwrap().clear();

        let s_ai = run_once_cycle(
            &det_cfg,
            &client,
            &broker,
            &shared_adapter,
            CycleOptions {
                dry_run: false,
                no_telemetry: true,
                allow_live: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(s_ai.orders_approved, 0, "{sess} must block opening orders");
        assert_eq!(s_ai.orders_rejected[0].code, "MARKET_CLOSED");
        assert!(submitted_orders.lock().unwrap().is_empty(), "ZERO orders may hit gateway during {sess}");

        let s_det = run_once_cycle(
            &det_cfg,
            &client,
            &broker,
            &DeterministicAdapter::new(),
            CycleOptions {
                dry_run: false,
                no_telemetry: true,
                allow_live: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(s_det.orders_proposed, 0, "DeterministicAdapter must stand pat during {sess}");
    }

    // =========================================================================
    // PHASE 4: Regular Trading Hours (11:00 ET) — Equities + Options succeed!
    // =========================================================================
    scenario.lock().unwrap().clock = make_clock_proto(
        "2026-12-07T16:00:00Z",
        MarketSession::Regular,
        ScheduleMode::Hours23_5,
    );
    submitted_orders.lock().unwrap().clear();
    *scripted_output.lock().unwrap() = json!({
        "orders": [
            {
                "symbol": "BRK.B",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 1,
                "limit_price": 485.0,
                "rationale": "RTH equity entry."
            },
            {
                "symbol": "AAPL270115C00200000",
                "asset_type": "OPTION",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 1,
                "limit_price": 5.0,
                "take_profit_price": 7.5,
                "option_type": "CALL",
                "strike": 200.0,
                "expiration": "2027-01-15",
                "rationale": "RTH defined-risk call entry."
            }
        ],
        "run_analysis": { "schema_version": 1, "decision_mode": "agent_acp" },
        "cited_metrics": {
            "BRK.B.spot_price": 485.0,
            "AAPL270115C00200000.spot_price": 5.0
        },
        "ground_truth_snapshot_id": "gt-BRK.B-23-5"
    })
    .to_string();

    let rth_summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &shared_adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        rth_summary.fills_executed.len(),
        2,
        "RTH must fill both equity & option; rejected={:?}",
        rth_summary.orders_rejected
    );

    // =========================================================================
    // PHASE 5: Strict 3-Tier Zero-Credential-Leak Audit Across ALL HTTP Traffic
    // =========================================================================
    for req in swarm.recorded() {
        let body_str = String::from_utf8_lossy(&req.body);
        assert!(!body_str.contains(gw_token_canary), "gateway token leaked into agent-swarm body");
        assert!(!body_str.contains(broker_secret_canary), "broker secret leaked into agent-swarm body");
    }
    for req in qv.recorded() {
        let body_str = String::from_utf8_lossy(&req.body);
        assert!(!body_str.contains(ai_key_canary), "AI key leaked into QuantVibe Platform body");
        assert!(!body_str.contains(gw_token_canary), "gateway token leaked into QuantVibe Platform body");
        assert!(!body_str.contains(broker_secret_canary), "broker secret leaked into QuantVibe Platform body");
    }
    for req in gw.recorded() {
        let body_str = String::from_utf8_lossy(&req.body);
        assert!(!body_str.contains(ai_key_canary), "AI key leaked into Trade Gateway body");
    }
    gw.clear_recorded();
}

#[tokio::test]
async fn embedded_web_ui_exposes_live_market_session_schedule_mode_and_extended_hours_default() {
    let dir = tempfile::tempdir().unwrap();
    let scenario = Arc::new(Mutex::new(GatewayScenario {
        clock: make_clock_proto(
            "2026-12-07T02:41:50Z",
            MarketSession::Overnight,
            ScheduleMode::Hours23_5,
        ),
        submitted_orders: Arc::new(Mutex::new(Vec::new())),
    }));
    let gw = start_mock_trade_gateway(Arc::clone(&scenario), "gw_ui_tok_1234567890".into()).await;

    let secret_store = SecretStore::new(dir.path().join("secrets.json"));
    secret_store
        .save_secret(
            quant_agent::secrets::SecretKeyName::TradeGatewayToken,
            "gw_ui_tok_1234567890",
        )
        .unwrap();

    let cfg = AgentConfig {
        agent_id: "ui-session-e2e".into(),
        broker: Some(BrokerKind::TradeGateway),
        trade_gateway_url: Some(gw.base_url()),
        adapter: AdapterKind::Deterministic,
        upload_policy: UploadPolicy::LocalOnly,
        api_base_url: "http://127.0.0.1:18501".into(),
        mcp_base_url: "http://127.0.0.1:18501".into(),
        ..Default::default()
    };
    let ctl = Arc::new(UiControlState::with_stores(
        cfg,
        "127.0.0.1:0".into(),
        false,
        true,
        false,
        secret_store,
        UiOverridesStore::new(dir.path().join("ui_overrides.json")),
        UiHistoryStore::new(dir.path().join("ui_history.json")),
        ApprovalQueue::new(dir.path().join("approvals.json")),
    ));
    let (tx, rx) = watch::channel(false);
    let server = spawn_ui_server("127.0.0.1:0", ctl, rx).await.unwrap();
    let base = format!("http://{}", server.local_addr);
    let http = reqwest::Client::new();

    // 1. GET /api/state exposes live Overnight 23/5 Market Session + default allow_extended_hours=true
    let state: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["market_session"]["session_phase"], "overnight");
    assert_eq!(state["market_session"]["schedule_mode"], "23_5");
    assert_eq!(state["market_session"]["can_trade_equities"], true);
    assert_eq!(state["market_session"]["can_trade_options"], false);
    assert_eq!(state["config"]["schedule_mode"], "23_5");
    assert_eq!(state["config"]["effective_allow_extended_hours"], true);

    // 2. POST /api/config updates schedule_mode to 24_5_ats & allow_extended_hours to false cleanly
    let update_resp = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .header("Content-Type", "application/json")
        .json(&json!({
            "schedule_mode": "24_5_ats",
            "risk_overrides": {
                "allow_extended_hours": false
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_resp.status(), 200);

    let updated: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["config"]["schedule_mode"], "24_5_ats");
    assert_eq!(updated["config"]["effective_allow_extended_hours"], false);

    // 2b. Switching schedule_mode to `legacy_16h` MUST clamp the gateway's 23/5 Overnight clock
    //     to `closed` + `schedule_mode: "legacy_16h"` + `can_trade_equities: false` in GET /api/state!
    let legacy_resp = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .header("Content-Type", "application/json")
        .json(&json!({
            "schedule_mode": "legacy_16h",
            "risk_overrides": {
                "allow_extended_hours": true
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), 200);
    let legacy_state: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(legacy_state["config"]["schedule_mode"], "legacy_16h");
    assert_eq!(legacy_state["market_session"]["schedule_mode"], "legacy_16h");
    assert_eq!(legacy_state["market_session"]["session_phase"], "closed");
    assert_eq!(legacy_state["market_session"]["can_trade_equities"], false);

    // 3. Invalid schedule_mode fails closed with 400 Bad Request
    let bad_resp = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .header("Content-Type", "application/json")
        .json(&json!({ "schedule_mode": "always_open_invalid" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), 400);

    // 4. Static HTML/JS check: live Market Session badge, schedule_mode select, zero innerHTML
    let html = http.get(format!("{base}/")).send().await.unwrap().text().await.unwrap();
    let js = http.get(format!("{base}/assets/app.js")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("market-session-badge"));
    assert!(html.contains("cfg-schedule-mode"));
    assert!(html.contains("kpi-market-session"));
    assert!(!js.contains("innerHTML"));
    assert!(js.contains("cfg-schedule-mode"));

    let _ = tx.send(true);
    let _ = server.join_handle.await;
}
