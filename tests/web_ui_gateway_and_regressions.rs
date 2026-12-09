use async_trait::async_trait;
use chrono::Utc;
use prost::Message;
use quant_agent::adapters::deterministic::DeterministicAdapter;
use quant_agent::adapters::{
    build_capital_deployment, AdapterDecision, AdapterError, CycleContext, DecisionAdapter,
};
use quant_agent::approvals::ApprovalQueue;
use quant_agent::broker::alpaca::AlpacaBroker;
use quant_agent::broker::gateway::{pb, ReplaceOrderRequest, TradeGatewayBroker};
use quant_agent::broker::{Broker, OrderSubmission};
use quant_agent::config::{AdapterKind, AgentConfig, BrokerKind, ExecutionEnv, UploadPolicy};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{agent_order_id_prefix, run_once_cycle, CycleOptions};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{
    AccountSnapshot, AssetType, OrderIntent, OrderSide, OrderType, PositionSnapshot,
};
use quant_agent::secrets::{SecretKeyName, SecretStore};
use quant_agent::symbols::{
    canonicalize_symbol, split_cited_metric_key, symbols_equal, to_alpaca_symbol,
};
use quant_agent::ui::{spawn_ui_server, UiControlState};
use quant_agent::ui_config::{UiHistoryStore, UiOverridesStore};
use quant_agent::wire::{AutoTradeReviewedInvestmentProto, AutoTradeRunAnalysisProto};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

#[derive(Debug, Clone)]
struct RecordedHttp {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_req(stream: &mut tokio::net::TcpStream) -> Option<RecordedHttp> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vv = v.trim().to_string();
            if kl == "content-length" {
                content_len = vv.parse::<usize>().unwrap_or(0);
            }
            headers.insert(kl, vv);
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some(RecordedHttp {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http_resp(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

struct MockServer {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<RecordedHttp>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedHttp) -> (u16, String, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let rec = Arc::clone(&rec_clone);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    if let Some(req) = read_http_req(&mut stream).await {
                        rec.lock().unwrap().push(req.clone());
                        let (status, ct, body) = h(&req);
                        write_http_resp(&mut stream, status, &ct, &body).await;
                    }
                });
            }
        });
        Self {
            addr,
            recorded,
            _task: task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<RecordedHttp> {
        self.recorded.lock().unwrap().clone()
    }
}

struct StaticAdapter {
    decision: AdapterDecision,
}

#[async_trait]
impl DecisionAdapter for StaticAdapter {
    async fn decide(&self, _ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        Ok(self.decision.clone())
    }
    fn name(&self) -> &'static str {
        "static_test"
    }
}

// =============================================================================
// 1. PERMANENT BRK.B <-> BRK-B & BF.B <-> BF-B SHARE-CLASS REGRESSION SUITE
// =============================================================================

#[tokio::test]
async fn brk_b_full_stack_canonicalization_alpaca_dexter_risk_engine_never_regresses() {
    // Pure symbol-layer invariants
    assert_eq!(canonicalize_symbol("BRK-B"), "BRK.B");
    assert_eq!(canonicalize_symbol("brk.b"), "BRK.B");
    assert_eq!(to_alpaca_symbol("BRK-B"), "BRK.B");
    assert_eq!(to_alpaca_symbol("BF-B"), "BF.B");
    assert_eq!(to_alpaca_symbol("BRK-A"), "BRK.A");
    assert!(symbols_equal("BRK-B", "BRK.B"));
    assert!(symbols_equal("BF-B", "BF.B"));
    assert_eq!(
        split_cited_metric_key("BRK.B.spot_price"),
        Some(("BRK.B".to_string(), "spot_price".to_string()))
    );
    assert_eq!(
        split_cited_metric_key("brk-b.roic_5y_median"),
        Some(("BRK.B".to_string(), "roic_5y_median".to_string()))
    );

    // Mock Alpaca strictly rejects `BRK-B` and ONLY accepts dotted `BRK.B`!
    let alpaca = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        if req.path.contains("BRK-B") {
            return (
                404,
                "application/json".into(),
                br#"{"message":"asset BRK-B not found; Alpaca requires BRK.B"}"#.to_vec(),
            );
        }
        match (req.method.as_str(), path_only) {
            ("GET", "/v2/account") => (
                200,
                "application/json".into(),
                json!({
                    "account_number": "PA-BRKB-TEST",
                    "status": "ACTIVE",
                    "equity": "100000.00",
                    "cash": "100000.00",
                    "buying_power": "100000.00",
                    "non_marginable_buying_power": "100000.00",
                    "last_equity": "100000.00",
                    "currency": "USD"
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/positions") => (200, "application/json".into(), b"[]".to_vec()),
            ("GET", "/v2/orders") => (200, "application/json".into(), b"[]".to_vec()),
            ("GET", "/v2/clock") => (
                200,
                "application/json".into(),
                json!({
                    "timestamp": now,
                    "is_open": true,
                    "next_open": now,
                    "next_close": now
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/assets/BRK.B") => (
                200,
                "application/json".into(),
                json!({
                    "symbol": "BRK.B",
                    "status": "active",
                    "tradable": true,
                    "marginable": true,
                    "shortable": true,
                    "easy_to_borrow": true,
                    "fractionable": true,
                    "class": "us_equity",
                    "name": "Berkshire Hathaway Inc. Class B"
                })
                .to_string()
                .into_bytes(),
            ),
            ("POST", "/v2/orders") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(
                    body["symbol"], "BRK.B",
                    "Alpaca MUST receive dotted BRK.B on outbound POST /v2/orders"
                );
                (
                    200,
                    "application/json".into(),
                    json!({
                        "id": "alp-brkb-fill-001",
                        "client_order_id": body["client_order_id"],
                        "symbol": "BRK.B",
                        "asset_class": "us_equity",
                        "side": "buy",
                        "type": "limit",
                        "time_in_force": "day",
                        "qty": body["qty"],
                        "filled_qty": body["qty"],
                        "filled_avg_price": "485.20",
                        "status": "filled",
                        "filled_at": now
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            _ => (200, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    // Mock QuantVibe server: returns 404 on `/BRK.B` and 200 on `/BRK-B` to prove
    // transparent dash-alias fallback works seamlessly!
    let qv = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/api/v1/platform/ground-truth/BRK.B") => {
                (404, "application/json".into(), b"{\"error\":\"not found\"}".to_vec())
            }
            ("GET", "/api/v1/platform/ground-truth/BRK-B") => {
                let exp = (Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                (
                    200,
                    "application/json".into(),
                    json!({
                        "snapshot_id": "gt-brkb-20261206",
                        "symbol": "BRK-B",
                        "as_of_utc": now,
                        "expires_at_utc": exp,
                        "spot_price": { "units": 485, "nanos": 200_000_000 },
                        "numeric_ground_truth": { "roic_5y_median": 14.5 }
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            ("GET", "/api/v1/desk/cards/BRK.B") => {
                (404, "application/json".into(), b"{}".to_vec())
            }
            ("GET", "/api/v1/desk/cards/BRK-B") => (
                200,
                "application/json".into(),
                json!({
                    "symbol": "BRK-B",
                    "vos1": { "verdict": "BUY", "conviction": 84, "target_weight": 0.08 }
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/api/v1/platform/quotes") => (
                200,
                "application/json".into(),
                json!({
                    "quotes": [
                        { "symbol": "BRK-B", "price": 485.20, "bid": 485.10, "ask": 485.30, "as_of_utc": now }
                    ]
                })
                .to_string()
                .into_bytes(),
            ),
            ("POST", p) if p.ends_with("/telemetry/intents/commit") => (
                200,
                "application/json".into(),
                json!({ "intent_commit_id": "commit-brkb-1" })
                    .to_string()
                    .into_bytes(),
            ),
            ("POST", p) if p.ends_with("/telemetry/fills") => (
                200,
                "application/json".into(),
                json!({ "accepted_count": 1, "rejected_count": 0, "receipts": [] })
                    .to_string()
                    .into_bytes(),
            ),
            ("POST", p)
                if p.ends_with("/telemetry/snapshots")
                    || p.ends_with("/telemetry/runs")
                    || p.ends_with("/telemetry/config") =>
            {
                (200, "application/json".into(), b"{\"ok\":true}".to_vec())
            }
            _ => (404, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        agent_id: "brkb-regression-agent".into(),
        template_slug: "system-long-term-player".into(),
        adapter: AdapterKind::Deterministic,
        execution_env: ExecutionEnv::Paper,
        api_base_url: qv.base_url(),
        mcp_base_url: qv.base_url(),
        alpaca_paper: true,
        symbols: vec!["BRK-B".into()], // intentionally passed in dash form!
        broker: Some(BrokerKind::Alpaca),
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..AgentConfig::default()
    };

    let broker = AlpacaBroker::new_with_base_url(
        "PKBRKBTEST1234567890".into(),
        "BRKB_SECRET_1234567890".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    assert_eq!(broker.format_symbol("BRK-B"), "BRK.B");
    assert_eq!(broker.format_symbol("BF-B"), "BF.B");

    let client = QuantVibeClient::new_with_policy(
        qv.base_url(),
        Some("qv_test_brkb_token_12345".into()),
        UploadPolicy::Allowlist,
        &[],
    )
    .unwrap();

    // Adapter emits dash-form order + mixed dotted/dash cited_metrics (the exact pattern that
    // previously broke `key.split_once('.')` -> `"BRK"`!).
    let mut cited = BTreeMap::new();
    cited.insert("BRK.B.spot_price".to_string(), 485.20);
    cited.insert("brk-b.roic_5y_median".to_string(), 14.5);
    let adapter = StaticAdapter {
        decision: AdapterDecision {
            order_adjustments: Vec::new(),
            orders: vec![OrderIntent {
                client_order_id: String::new(),
                symbol: "BRK-B".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("10"),
                limit_price: Some(fd("486.00")),
                stop_price: None,
                option_type: None,
                strike: None,
                expiration: None,
                position_intent: None,
                extended_hours: false,
                time_in_force: Some("gtc".into()),
                order_class: Some(quant_agent::risk::OrderClass::Bracket),
                take_profit_price: Some(fd("535.00")),
                stop_loss_price: Some(fd("450.00")),
                stop_loss_limit_price: None,
                rationale: "Long-term Berkshire B entry".into(),
            }],
            run_analysis: AutoTradeRunAnalysisProto {
                reviewed_investments: vec![AutoTradeReviewedInvestmentProto {
                    symbol: "BRK-B".into(),
                    verdict: "BUY".into(),
                    outcome: "ORDER_PROPOSED".into(),
                    conviction: 84,
                    spot_price: Some(485.20),
                    decision_reason: "Moat compounder".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ground_truth_snapshot_id: "gt-brkb-20261206".into(),
            cited_metrics: cited,
        },
    };

    let summary = run_once_cycle(&cfg, &client, &broker, &adapter, CycleOptions::default())
        .await
        .unwrap();

    assert!(
        summary.dexter_report.passed,
        "Dexter MUST verify BRK.B.spot_price & brk-b.roic_5y_median: {:?}",
        summary.dexter_report
    );
    assert!((summary.dexter_report.grounding_score - 1.0).abs() < 1e-9);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(summary.fills_executed[0].symbol, "BRK.B");

    // Confirm ZERO requests to `/ground-truth/BRK` (the old split_once bug!)
    for req in qv.requests() {
        assert_ne!(
            req.path, "/api/v1/platform/ground-truth/BRK",
            "BRK.B.spot_price MUST NEVER be split into symbol `BRK`!"
        );
    }
    // Confirm ZERO dash-form BRK-B requests ever hit Alpaca!
    for req in alpaca.requests() {
        assert!(
            !req.path.contains("BRK-B"),
            "Alpaca MUST NEVER receive dash-form BRK-B (saw {})",
            req.path
        );
    }
}

// =============================================================================
// 2. STUCK DETERMINISTIC TRADERS REGRESSION SUITE
// =============================================================================

#[tokio::test]
async fn deterministic_trader_loads_full_watchlist_parses_nested_cards_and_pushes_runs() {
    let alpaca = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/v2/account") => (
                200,
                "application/json".into(),
                json!({
                    "account_number": "PA-DET-TEST",
                    "status": "ACTIVE",
                    "equity": "100000.00",
                    "cash": "95000.00",
                    "buying_power": "95000.00",
                    "non_marginable_buying_power": "95000.00",
                    "last_equity": "100000.00",
                    "currency": "USD"
                })
                .to_string()
                .into_bytes(),
            ),
            // Existing 1 position (SPY) — previously prevented discover_opportunities() from running!
            ("GET", "/v2/positions") => (
                200,
                "application/json".into(),
                json!([{
                    "symbol": "SPY",
                    "asset_class": "us_equity",
                    "qty": "10",
                    "avg_entry_price": "500.00",
                    "current_price": "500.00",
                    "market_value": "5000.00",
                    "unrealized_pl": "0.00"
                }])
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/orders") => (200, "application/json".into(), b"[]".to_vec()),
            ("GET", "/v2/clock") => (
                200,
                "application/json".into(),
                json!({
                    "timestamp": now,
                    "is_open": true,
                    "next_open": now,
                    "next_close": now
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", p) if p.starts_with("/v2/assets/") => {
                let sym = p.trim_start_matches("/v2/assets/");
                (
                    200,
                    "application/json".into(),
                    json!({
                        "symbol": sym,
                        "status": "active",
                        "tradable": true,
                        "marginable": true,
                        "shortable": true,
                        "easy_to_borrow": true,
                        "fractionable": true,
                        "class": "us_equity"
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            ("POST", "/v2/orders") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                (
                    200,
                    "application/json".into(),
                    json!({
                        "id": format!("alp-det-{}", body["symbol"].as_str().unwrap_or("x")),
                        "client_order_id": body["client_order_id"],
                        "symbol": body["symbol"],
                        "asset_class": "us_equity",
                        "side": body["side"],
                        "type": "limit",
                        "qty": body["qty"],
                        "filled_qty": body["qty"],
                        "filled_avg_price": "420.00",
                        "status": "filled",
                        "filled_at": now
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            _ => (200, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let qv = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            // Discovery returns empty `{}` -> curated fallback watchlist MUST engage!
            ("GET", "/api/v1/platform/discover") => {
                (200, "application/json".into(), b"{}".to_vec())
            }
            ("GET", "/api/v1/platform/quotes") => (
                200,
                "application/json".into(),
                json!({
                    "quotes": [
                        { "symbol": "SPY", "price": 500.0, "bid": 499.9, "ask": 500.1, "as_of_utc": now },
                        { "symbol": "MSFT", "price": 420.0, "bid": 419.9, "ask": 420.1, "as_of_utc": now },
                        { "symbol": "AAPL", "price": 230.0, "bid": 229.9, "ask": 230.1, "as_of_utc": now },
                        { "symbol": "BRK.B", "price": 485.0, "bid": 484.9, "ask": 485.1, "as_of_utc": now }
                    ]
                })
                .to_string()
                .into_bytes(),
            ),
            // One symbol returns 402 pack-gated -> must NOT abort all subsequent symbols!
            ("GET", "/api/v1/platform/ground-truth/AAPL") => (
                402,
                "application/json".into(),
                json!({
                    "detail": {
                        "code": "INTEL_SUBSCRIPTION_REQUIRED",
                        "pack_id": "premium_aapl_pack",
                        "upgrade_url": "/account?tab=subscriptions"
                    }
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", p) if p.starts_with("/api/v1/platform/ground-truth/") => {
                let sym = p.trim_start_matches("/api/v1/platform/ground-truth/");
                let units: i64 = match sym {
                    "MSFT" => 420,
                    "BRK.B" => 485,
                    _ => 500,
                };
                let exp = (Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                (
                    200,
                    "application/json".into(),
                    json!({
                        "snapshot_id": format!("gt-{sym}-2026"),
                        "symbol": sym,
                        "as_of_utc": now,
                        "expires_at_utc": exp,
                        "spot_price": { "units": units, "nanos": 0 }
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            // Nested `vos1` wrapper on MSFT desk card -> DeterministicAdapter MUST unwrap it!
            ("GET", "/api/v1/desk/cards/MSFT") => (
                200,
                "application/json".into(),
                json!({
                    "symbol": "MSFT",
                    "vos1": {
                        "verdict": "BUY",
                        "conviction": 82,
                        "target_weight": 0.08,
                        "target_price": 485.0,
                        "stop_price": 390.0,
                        "rationale": "Strong FCF compounder"
                    }
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", p) if p.starts_with("/api/v1/desk/cards/") => (
                200,
                "application/json".into(),
                json!({ "verdict": "HOLD", "conviction": 55 })
                    .to_string()
                    .into_bytes(),
            ),
            ("POST", p) if p.ends_with("/telemetry/intents/commit") => (
                200,
                "application/json".into(),
                json!({ "intent_commit_id": "commit-det-1" })
                    .to_string()
                    .into_bytes(),
            ),
            ("POST", p) if p.ends_with("/telemetry/fills") => (
                200,
                "application/json".into(),
                json!({ "accepted_count": 1, "rejected_count": 0, "receipts": [] })
                    .to_string()
                    .into_bytes(),
            ),
            ("POST", p)
                if p.ends_with("/telemetry/snapshots")
                    || p.ends_with("/telemetry/runs")
                    || p.ends_with("/telemetry/config") =>
            {
                (200, "application/json".into(), b"{\"ok\":true}".to_vec())
            }
            _ => (404, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        agent_id: "ag-value-core-quant-test".into(),
        template_slug: "system-value-core-quant".into(),
        adapter: AdapterKind::Deterministic,
        execution_env: ExecutionEnv::Paper,
        api_base_url: qv.base_url(),
        mcp_base_url: qv.base_url(),
        alpaca_paper: true,
        symbols: Vec::new(), // empty watchlist + 1 existing SPY position!
        broker: Some(BrokerKind::Alpaca),
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..AgentConfig::default()
    };

    let broker = AlpacaBroker::new_with_base_url(
        "PKDETTEST1234567890".into(),
        "DET_SECRET_1234567890".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let client = QuantVibeClient::new_with_policy(
        qv.base_url(),
        Some("qv_test_det_token_12345".into()),
        UploadPolicy::Allowlist,
        &[],
    )
    .unwrap();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &DeterministicAdapter::new(),
        CycleOptions::default(),
    )
    .await
    .unwrap();

    assert!(summary.dexter_report.passed);
    assert!((summary.dexter_report.grounding_score - 1.0).abs() < 1e-9);
    assert!(
        !summary.fills_executed.is_empty(),
        "DeterministicAdapter must unwrap nested `vos1` BUY desk card on MSFT and execute! proposed={}, rejected={:?}, dexter={:?}, sub_warnings={:?}",
        summary.orders_proposed,
        summary.orders_rejected,
        summary.dexter_report,
        summary.subscription_warnings,
    );
    assert_eq!(summary.fills_executed[0].symbol, "MSFT");

    // Verify `push_run` landed with non-empty ground_truth_snapshot_id, non-empty cited_metrics,
    // and >= 8 reviewed symbols (never stuck on 1 symbol `SPY`!).
    let run_posts: Vec<RecordedHttp> = qv
        .requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/runs"))
        .collect();
    assert_eq!(run_posts.len(), 1, "push_run MUST land on every cycle");
    let run_body: Value = serde_json::from_slice(&run_posts[0].body).unwrap();
    assert!(
        !run_body["ground_truth_snapshot_id"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "ground_truth_snapshot_id must never be empty"
    );
    assert!(
        !run_body["cited_metrics"].as_object().unwrap().is_empty(),
        "cited_metrics must never be empty"
    );
    assert!(
        run_body["run_analysis"]["reviewed_investments"]
            .as_array()
            .unwrap()
            .len()
            >= 8,
        "deterministic trader must review full candidate watchlist, not 1 symbol!"
    );
}

// =============================================================================
// 3. MISSING FILL TELEMETRY & REALIZED P&L REGRESSION SUITE
// =============================================================================

#[tokio::test]
async fn alpaca_legacy_ids_and_chronological_realized_pnl_sync_while_excluding_manual_orders() {
    let prefix = agent_order_id_prefix("ag-fill-telemetry");
    let prefix_clone = prefix.clone();
    let alpaca = MockServer::start(move |req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/v2/account") => (
                200,
                "application/json".into(),
                json!({
                    "account_number": "PA-FILL-TEST",
                    "status": "ACTIVE",
                    "equity": "100250.00",
                    "cash": "100250.00",
                    "buying_power": "100250.00",
                    "non_marginable_buying_power": "100250.00",
                    "last_equity": "100000.00",
                    "currency": "USD"
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/positions") => (200, "application/json".into(), b"[]".to_vec()),
            ("GET", "/v2/clock") => (
                200,
                "application/json".into(),
                json!({
                    "timestamp": now,
                    "is_open": true,
                    "next_open": now,
                    "next_close": now
                })
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/orders") if req.path.contains("status=closed") => (
                200,
                "application/json".into(),
                json!([
                    // Legacy ord-<uuid> buy 10 NVDA @ 100
                    {
                        "id": "ord-fill-1",
                        "client_order_id": "ord-11111111-2222-3333-4444-555555555555",
                        "symbol": "NVDA",
                        "asset_class": "us_equity",
                        "side": "buy",
                        "type": "limit",
                        "qty": "10",
                        "filled_qty": "10",
                        "filled_avg_price": "100.00",
                        "status": "filled",
                        "filled_at": "2026-12-06T14:31:00Z"
                    },
                    // Legacy det-<sym>-<hex> sell 10 NVDA @ 115 => realized_pnl = +$150.00
                    {
                        "id": "ord-fill-2",
                        "client_order_id": "det-nvda-1234abcd",
                        "symbol": "NVDA",
                        "asset_class": "us_equity",
                        "side": "sell",
                        "type": "limit",
                        "qty": "10",
                        "filled_qty": "10",
                        "filled_avg_price": "115.00",
                        "status": "filled",
                        "filled_at": "2026-12-06T15:00:00Z"
                    },
                    // Current qv-{prefix} short 20 SOXL @ 40
                    {
                        "id": "ord-fill-3",
                        "client_order_id": format!("{prefix_clone}00001111222233334444"),
                        "symbol": "SOXL",
                        "asset_class": "us_equity",
                        "side": "sell",
                        "type": "limit",
                        "qty": "20",
                        "filled_qty": "20",
                        "filled_avg_price": "40.00",
                        "status": "filled",
                        "filled_at": "2026-12-06T15:10:00Z"
                    },
                    // Current qv-{prefix} cover 20 SOXL @ 35 => realized_pnl = +$100.00
                    {
                        "id": "ord-fill-4",
                        "client_order_id": format!("{prefix_clone}55556666777788889999"),
                        "symbol": "SOXL",
                        "asset_class": "us_equity",
                        "side": "buy",
                        "type": "limit",
                        "qty": "20",
                        "filled_qty": "20",
                        "filled_avg_price": "35.00",
                        "status": "filled",
                        "filled_at": "2026-12-06T15:20:00Z"
                    },
                    // Manual user order — MUST BE EXCLUDED!
                    {
                        "id": "ord-manual-999",
                        "client_order_id": "manual-user-order-999",
                        "symbol": "AAPL",
                        "asset_class": "us_equity",
                        "side": "buy",
                        "type": "limit",
                        "qty": "5",
                        "filled_qty": "5",
                        "filled_avg_price": "230.00",
                        "status": "filled",
                        "filled_at": "2026-12-06T15:25:00Z"
                    },
                    // Another agent's qv- order — MUST BE EXCLUDED!
                    {
                        "id": "ord-other-agent",
                        "client_order_id": "qv-ffffffff-00001111222233334444",
                        "symbol": "MSFT",
                        "asset_class": "us_equity",
                        "side": "buy",
                        "type": "limit",
                        "qty": "5",
                        "filled_qty": "5",
                        "filled_avg_price": "420.00",
                        "status": "filled",
                        "filled_at": "2026-12-06T15:26:00Z"
                    }
                ])
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/orders") => (200, "application/json".into(), b"[]".to_vec()),
            _ => (200, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let qv = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/api/v1/platform/quotes") => (
                200,
                "application/json".into(),
                json!({ "quotes": [{ "symbol": "SPY", "price": 500.0, "as_of_utc": now }] })
                    .to_string()
                    .into_bytes(),
            ),
            ("GET", p) if p.starts_with("/api/v1/platform/ground-truth/") => {
                let exp = (Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                (
                    200,
                    "application/json".into(),
                    json!({
                        "snapshot_id": "gt-spy-standpat",
                        "symbol": "SPY",
                        "as_of_utc": now,
                        "expires_at_utc": exp,
                        "spot_price": { "units": 500, "nanos": 0 }
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            ("POST", p) if p.ends_with("/telemetry/fills") => (
                200,
                "application/json".into(),
                json!({ "accepted_count": 4, "rejected_count": 0, "receipts": [] })
                    .to_string()
                    .into_bytes(),
            ),
            ("POST", p)
                if p.ends_with("/telemetry/snapshots")
                    || p.ends_with("/telemetry/runs")
                    || p.ends_with("/telemetry/config") =>
            {
                (200, "application/json".into(), b"{\"ok\":true}".to_vec())
            }
            _ => (404, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        agent_id: "ag-fill-telemetry".into(),
        template_slug: "system-long-term-player".into(),
        adapter: AdapterKind::Deterministic,
        execution_env: ExecutionEnv::Paper,
        api_base_url: qv.base_url(),
        mcp_base_url: qv.base_url(),
        alpaca_paper: true,
        symbols: vec!["SPY".into()],
        broker: Some(BrokerKind::Alpaca),
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..AgentConfig::default()
    };

    let broker = AlpacaBroker::new_with_base_url(
        "PKFILLTEST1234567890".into(),
        "FILL_SECRET_1234567890".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let client = QuantVibeClient::new_with_policy(
        qv.base_url(),
        Some("qv_test_fills_token_12345".into()),
        UploadPolicy::Allowlist,
        &[],
    )
    .unwrap();

    // Pure stand-pat adapter with empty cited_metrics (also proves stand-pat baseline grounding!)
    let stand_pat = StaticAdapter {
        decision: AdapterDecision {
            order_adjustments: Vec::new(),
            orders: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            ground_truth_snapshot_id: String::new(),
            cited_metrics: BTreeMap::new(),
        },
    };

    let summary = run_once_cycle(&cfg, &client, &broker, &stand_pat, CycleOptions::default())
        .await
        .unwrap();

    assert_eq!(summary.delayed_fills_synced, 4);
    assert_eq!(
        summary.post_trade_snapshot.realized_pnl,
        fd("250"),
        "chronological realized P&L (+150 NVDA + 100 SOXL) must accumulate on snapshot"
    );
    assert!(summary.dexter_report.passed);
    assert!((summary.dexter_report.grounding_score - 1.0).abs() < 1e-9);

    // Verify telemetry order: snapshot -> run -> config -> fills-sync (so delayed fills NEVER starve push_run/push_config!)
    let telemetry_paths: Vec<String> = qv
        .requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path.contains("/telemetry/"))
        .map(|r| r.path)
        .collect();
    assert_eq!(telemetry_paths.len(), 4);
    assert!(telemetry_paths[0].ends_with("/telemetry/snapshots"));
    assert!(telemetry_paths[1].ends_with("/telemetry/runs"));
    assert!(telemetry_paths[2].ends_with("/telemetry/config"));
    assert!(telemetry_paths[3].ends_with("/telemetry/fills"));

    // Verify synced fills excluded manual-user-order-999 and other-agent order!
    let fill_req = qv
        .requests()
        .into_iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .unwrap();
    let fill_body: Value = serde_json::from_slice(&fill_req.body).unwrap();
    let fills = fill_body["fills"].as_array().unwrap();
    assert_eq!(fills.len(), 4);
    let ids: Vec<&str> = fills
        .iter()
        .map(|f| f["client_fill_id"].as_str().unwrap())
        .collect();
    assert!(!ids.contains(&"alpaca-ord-manual-999"));
    assert!(!ids.contains(&"alpaca-ord-other-agent"));
}

// =============================================================================
// 4. SHORT-POSITION CAPITAL DEPLOYMENT ACCURACY
// =============================================================================

#[test]
fn short_position_capital_deployment_reports_accurate_gross_invested_pct() {
    let snap = AccountSnapshot {
        as_of_utc: Utc::now().to_rfc3339(),
        equity_nav: fd("100000"),
        cash: fd("120000"), // short-sale proceeds push cash > equity_nav!
        buying_power: fd("180000"),
        positions: vec![PositionSnapshot {
            symbol: "SOXL".into(),
            asset_type: AssetType::Etf,
            quantity: fd("-200"),
            avg_cost: fd("100"),
            mark_price: fd("100"),
            market_value: fd("-20000"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        }],
        ..Default::default()
    };
    let cap = build_capital_deployment(&snap, &[]);
    assert!(
        (cap.invested_pct - 20.0).abs() < 0.01,
        "gross short exposure ($20k / $100k) MUST be 20.0%, got {}",
        cap.invested_pct
    );
    assert!(
        (cap.cash_pct - 80.0).abs() < 0.01,
        "net cash reserve MUST be 80.0%, got {}",
        cap.cash_pct
    );
}

// =============================================================================
// 5. PROTOBUF EXTERNAL TRADE API GATEWAY + TWO-LAYER VALIDATION TESTS
// =============================================================================

fn pb_dec(units: i64, nanos: i32) -> Option<pb::DecimalValue> {
    Some(pb::DecimalValue { units, nanos })
}

#[tokio::test]
async fn trade_gateway_protobuf_end_to_end_and_brk_b_formatting() {
    let gw = MockServer::start(|req| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer gw_secret_token_test_12345"),
            "gateway requests must send Bearer token"
        );
        assert!(
            req.headers
                .get("accept")
                .is_some_and(|v| v.contains("application/x-protobuf")),
            "gateway requests must accept application/x-protobuf"
        );
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/healthz") => {
                let msg = pb::HealthStatus {
                    ok: true,
                    plugin_id: "robinhood_cf_worker".into(),
                    environment: pb::ExecutionEnvironment::Paper as i32,
                    message: "ok".into(),
                    latency_ms: Some(1),
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/account") => {
                let msg = pb::Account {
                    plugin_id: "robinhood_cf_worker".into(),
                    environment: pb::ExecutionEnvironment::Paper as i32,
                    account_id: "GW-ACCT-1".into(),
                    account_label: "Paper Gateway".into(),
                    status: "ACTIVE".into(),
                    currency: "USD".into(),
                    cash: pb_dec(100_000, 0),
                    buying_power: pb_dec(100_000, 0),
                    equity: pb_dec(150_000, 0),
                    non_marginable_buying_power: pb_dec(100_000, 0),
                    last_equity: pb_dec(149_000, 0),
                    options_trading_level: 2,
                    shorting_enabled: true,
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/positions") => {
                let msg = pb::ListPositionsResponse {
                    positions: vec![pb::Position {
                        symbol: "BRK-B".into(),
                        broker_symbol: "BRK.B".into(),
                        asset_class: pb::AssetClass::UsEquity as i32,
                        qty: pb_dec(10, 0),
                        avg_entry_price: pb_dec(480, 0),
                        current_price: pb_dec(485, 0),
                        market_value: pb_dec(4_850, 0),
                        unrealized_pl: pb_dec(50, 0),
                        cost_basis: pb_dec(4_800, 0),
                        ..Default::default()
                    }],
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/assets/BRK.B") => {
                let msg = pb::Asset {
                    symbol: "BRK.B".into(),
                    broker_symbol: "BRK.B".into(),
                    asset_class: pb::AssetClass::UsEquity as i32,
                    asset_class_other: String::new(),
                    name: "Berkshire Hathaway B".into(),
                    exchange: "NYSE".into(),
                    status: "active".into(),
                    tradable: true,
                    marginable: true,
                    shortable: true,
                    easy_to_borrow: true,
                    fractionable: true,
                    overnight_tradable: true,
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("POST", "/v1/orders") => {
                assert!(
                    req.headers
                        .get("content-type")
                        .is_some_and(|v| v.contains("application/x-protobuf")),
                    "POST /v1/orders must send binary application/x-protobuf"
                );
                let decoded = pb::SubmitOrderRequest::decode(req.body.as_slice()).unwrap();
                assert_eq!(decoded.symbol, "BRK.B");
                assert_eq!(decoded.qty, pb_dec(5, 0));
                assert_eq!(decoded.limit_price, pb_dec(486, 0));
                assert_eq!(decoded.reference_price, pb_dec(485, 500_000_000));

                // Stage B approval path returns HTTP 202 ACCEPTED with PendingApprovalOrder
                if decoded.client_order_id.contains("pending-approval") {
                    let pending = pb::PendingApprovalOrder {
                        approval_id: "appr-gw-001".into(),
                        plugin_id: "robinhood_cf_worker".into(),
                        environment: pb::ExecutionEnvironment::Paper as i32,
                        canonical_symbol: "BRK.B".into(),
                        estimated_notional: pb_dec(2_430, 0),
                        reason: "exceeds approval_threshold_usd".into(),
                        status: "pending".into(),
                        created_at_utc: now,
                        request: Some(decoded),
                        ..Default::default()
                    };
                    return (
                        202,
                        "application/x-protobuf".into(),
                        pending.encode_to_vec(),
                    );
                }

                // Binary Protobuf GatewayRpcError rejection path
                if decoded.client_order_id.contains("rpc-error") {
                    let err = pb::GatewayRpcError {
                        error_code: "PREFERENCE_BLOCKED".into(),
                        http_status: 403,
                        message: "symbol blocked by gateway preferences".into(),
                    };
                    return (403, "application/x-protobuf".into(), err.encode_to_vec());
                }

                let resp = pb::Order {
                    id: "gw-ord-001".into(),
                    client_order_id: decoded.client_order_id,
                    plugin_id: "robinhood_cf_worker".into(),
                    symbol: "BRK.B".into(),
                    broker_symbol: "BRK.B".into(),
                    asset_class: pb::AssetClass::UsEquity as i32,
                    side: pb::OrderSide::Buy as i32,
                    order_type: pb::OrderType::Limit as i32,
                    order_class: pb::OrderClass::Simple as i32,
                    time_in_force: pb::TimeInForce::Day as i32,
                    qty: pb_dec(5, 0),
                    filled_qty: pb_dec(5, 0),
                    filled_avg_price: pb_dec(485, 500_000_000),
                    status: pb::OrderStatus::Filled as i32,
                    raw_status: "filled".into(),
                    submitted_at_utc: now.clone(),
                    filled_at_utc: now,
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            // Real quantvibe-trade-gateway only exposes PATCH/DELETE on /v1/orders/{id} (405 on GET)
            ("GET", "/v1/orders/gw-ord-001") => {
                (405, "application/x-protobuf".into(), vec![])
            }
            ("GET", "/v1/orders") => {
                let resp = pb::ListOrdersResponse {
                    orders: vec![pb::Order {
                        id: "gw-ord-001".into(),
                        client_order_id: "qv-12345678-brkborder01".into(),
                        plugin_id: "robinhood_cf_worker".into(),
                        symbol: "BRK.B".into(),
                        broker_symbol: "BRK.B".into(),
                        asset_class: pb::AssetClass::UsEquity as i32,
                        side: pb::OrderSide::Buy as i32,
                        order_type: pb::OrderType::Limit as i32,
                        order_class: pb::OrderClass::Simple as i32,
                        time_in_force: pb::TimeInForce::Day as i32,
                        qty: pb_dec(5, 0),
                        filled_qty: pb_dec(5, 0),
                        filled_avg_price: pb_dec(485, 500_000_000),
                        status: pb::OrderStatus::Filled as i32,
                        raw_status: "filled".into(),
                        submitted_at_utc: now.clone(),
                        filled_at_utc: now,
                        ..Default::default()
                    }],
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            ("PATCH", "/v1/orders/gw-ord-001") => {
                let decoded = pb::ReplaceOrderRequest::decode(req.body.as_slice()).unwrap();
                assert_eq!(decoded.limit_price, pb_dec(487, 0));
                let resp = pb::Order {
                    id: "gw-ord-002".into(),
                    client_order_id: decoded.client_order_id,
                    symbol: "BRK.B".into(),
                    qty: decoded.qty,
                    status: pb::OrderStatus::New as i32,
                    raw_status: "new".into(),
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            ("DELETE", "/v1/orders/gw-ord-002") => {
                let resp = pb::CancelOrderResponse {
                    canceled: true,
                    order_id: "gw-ord-002".into(),
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            ("GET", "/v1/fills") => {
                let resp = pb::ListFillsResponse {
                    fills: vec![pb::Fill {
                        id: "fill-pb-1".into(),
                        order_id: "gw-ord-001".into(),
                        client_order_id: "qv-12345678-aaa".into(),
                        plugin_id: "robinhood_cf_worker".into(),
                        symbol: "BRK-B".into(),
                        broker_symbol: "BRK.B".into(),
                        side: pb::OrderSide::Buy as i32,
                        qty: pb_dec(5, 0),
                        price: pb_dec(485, 500_000_000),
                        executed_at_utc: now,
                    }],
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            ("GET", "/v1/preferences") => {
                let prefs = pb::UserTradingPreferences {
                    allowed_symbols: vec!["BRK-B".into(), "MSFT".into()],
                    blocked_symbols: vec!["GME".into()],
                    allow_equities: true,
                    allow_options: false,
                    allow_short_equity: false,
                    allow_extended_hours: false,
                    allow_fractional_shares: true,
                    allow_naked_short_calls: false,
                    max_order_notional: pb_dec(25_000, 0),
                    max_single_position_pct: pb_dec(0, 200_000_000),
                    max_daily_loss: pb_dec(2_500, 0),
                    max_drawdown_pct: pb_dec(0, 100_000_000),
                    max_orders_per_day: 20,
                    require_approval: true,
                    approval_threshold_usd: pb_dec(5_000, 0),
                    updated_at_utc: now,
                    require_bracket_on_entry: Some(true),
                    wash_sale_policy: Some("block".into()),
                };
                (200, "application/x-protobuf".into(), prefs.encode_to_vec())
            }
            ("GET", "/v1/alerts") => {
                let alerts = pb::ListTradeAlertsResponse {
                    alerts: vec![pb::TradeAlert {
                        alert_id: "alt-001".into(),
                        kind: "APPROVAL_REQUIRED".into(),
                        plugin_id: "robinhood_cf_worker".into(),
                        environment: pb::ExecutionEnvironment::Paper as i32,
                        symbol: "BRK-B".into(),
                        client_order_id: "qv-12345678-brkborder01".into(),
                        broker_order_id: "gw-ord-001".into(),
                        notional: pb_dec(2_427, 500_000_000),
                        detail: "queued for Stage B review".into(),
                        occurred_at_utc: now,
                    }],
                };
                (200, "application/x-protobuf".into(), alerts.encode_to_vec())
            }
            ("GET", "/v1/approvals") => {
                let approvals = pb::ListApprovalsResponse {
                    approvals: vec![pb::PendingApprovalOrder {
                        approval_id: "appr-gw-001".into(),
                        plugin_id: "robinhood_cf_worker".into(),
                        environment: pb::ExecutionEnvironment::Paper as i32,
                        canonical_symbol: "BRK.B".into(),
                        estimated_notional: pb_dec(2_430, 0),
                        reason: "exceeds approval_threshold_usd".into(),
                        status: "pending".into(),
                        created_at_utc: now,
                        ..Default::default()
                    }],
                };
                (
                    200,
                    "application/x-protobuf".into(),
                    approvals.encode_to_vec(),
                )
            }
            _ => (404, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    // 4-lock gate blocks live without allow_live
    assert!(TradeGatewayBroker::new(
        gw.base_url(),
        Some("gw_secret_token_test_12345".into()),
        ExecutionEnv::Live,
        false,
        false,
        true,
    )
    .is_err());

    let broker = TradeGatewayBroker::new(
        gw.base_url(),
        Some("gw_secret_token_test_12345".into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();

    let health = broker.health_check().await.unwrap();
    assert!(health.contains("robinhood_cf_worker"));
    assert!(health.contains("protobuf"));

    let snap = broker.get_account_snapshot().await.unwrap();
    assert_eq!(snap.equity_nav, fd("150000"));
    assert_eq!(snap.positions.len(), 1);
    assert_eq!(snap.positions[0].symbol, "BRK.B");

    let spec = broker.get_asset_spec("BRK-B").await.unwrap();
    assert_eq!(spec.symbol, "BRK.B");
    assert!(spec.tradable);

    let order = OrderIntent {
        client_order_id: "qv-12345678-brkborder01".into(),
        symbol: "BRK-B".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("5"),
        limit_price: Some(fd("486")),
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
        rationale: "gateway proto buy".into(),
    };
    broker.validate_order_for_broker(&order, &snap).unwrap();

    let OrderSubmission::Filled(fill) = broker.submit_order(&order, Some(fd("485.5"))).await.unwrap()
    else {
        panic!("expected Filled");
    };
    assert_eq!(fill.symbol, "BRK.B");
    assert_eq!(fill.fill_price, fd("485.5"));

    // HTTP 202 PendingApprovalOrder path
    let mut pending_order = order.clone();
    pending_order.client_order_id = "qv-12345678-pending-approval".into();
    let OrderSubmission::Pending {
        broker_order_ref,
        status,
        ..
    } = broker
        .submit_order(&pending_order, Some(fd("485.5")))
        .await
        .unwrap()
    else {
        panic!("expected Pending on HTTP 202 PendingApprovalOrder");
    };
    assert_eq!(broker_order_ref, "appr-gw-001");
    assert_eq!(status, "pending_approval");

    // Binary Protobuf GatewayRpcError decoding path (human-readable, not binary garbage)
    let mut err_order = order.clone();
    err_order.client_order_id = "qv-12345678-rpc-error".into();
    let rpc_err = broker
        .submit_order(&err_order, Some(fd("485.5")))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        rpc_err.contains("PREFERENCE_BLOCKED")
            && rpc_err.contains("symbol blocked by gateway preferences"),
        "expected decoded GatewayRpcError message, got: {rpc_err}"
    );

    // GET /v1/orders/{id} returning 405 must fall back cleanly to GET /v1/orders?status=all
    let order_status = broker.get_order_status("gw-ord-001").await.unwrap();
    assert_eq!(order_status.broker_order_ref, "gw-ord-001");
    assert_eq!(order_status.status, "filled");
    assert_eq!(order_status.filled_quantity, fd("5"));

    // get_daily_order_stats must count today's orders from GET /v1/orders?status=all (not 0)
    let stats = broker
        .get_daily_order_stats("qv-12345678-")
        .await
        .unwrap();
    assert_eq!(stats.orders_submitted_today, 1);
    assert_eq!(stats.gross_notional_today_usd, fd("2427.5"));

    let replaced = broker
        .replace_order(
            "gw-ord-001",
            &ReplaceOrderRequest {
                plugin_id: None,
                quantity: Some(fd("5")),
                time_in_force: Some("day".into()),
                limit_price: Some(fd("487")),
                stop_price: None,
                stop_limit_price: None,
                trail: None,
                client_order_id: Some("qv-12345678-replaced".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(replaced.broker_order_ref, "gw-ord-002");

    broker.cancel_order("gw-ord-002").await.unwrap();

    let fills = broker.list_recent_fills(None).await.unwrap();
    assert_eq!(fills.len(), 1);
    assert_eq!(fills[0].symbol, "BRK.B");

    // Read-only binary Protobuf governance endpoints (preferences, alerts, approvals)
    let prefs = broker.get_gateway_preferences().await.unwrap();
    assert_eq!(prefs.allowed_symbols, vec!["BRK.B".to_string(), "MSFT".to_string()]);
    assert_eq!(prefs.blocked_symbols, vec!["GME".to_string()]);
    assert!(prefs.require_approval);
    assert_eq!(prefs.max_orders_per_day, 20);
    assert_eq!(prefs.approval_threshold_usd, Some(5000.0));

    let alerts = broker.list_gateway_alerts(25).await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].alert_id, "alt-001");
    assert_eq!(alerts[0].symbol.as_deref(), Some("BRK.B"));

    let approvals = broker.list_gateway_approvals().await.unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].approval_id, "appr-gw-001");
    assert_eq!(approvals[0].canonical_symbol, "BRK.B");

    // Fail-closed paper/live environment parity mismatch test
    let live_env_gw = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        match (req.method.as_str(), path_only) {
            ("GET", "/v1/account") => {
                let msg = pb::Account {
                    plugin_id: "alpaca".into(),
                    environment: pb::ExecutionEnvironment::Live as i32,
                    account_id: "LIVE-MISMATCH".into(),
                    status: "ACTIVE".into(),
                    currency: "USD".into(),
                    equity: pb_dec(100_000, 0),
                    cash: pb_dec(100_000, 0),
                    buying_power: pb_dec(100_000, 0),
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/positions") => (
                200,
                "application/x-protobuf".into(),
                pb::ListPositionsResponse::default().encode_to_vec(),
            ),
            _ => (404, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;
    let paper_broker_against_live_gw = TradeGatewayBroker::new(
        live_env_gw.base_url(),
        None,
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();
    let mismatch_err = paper_broker_against_live_gw
        .get_account_snapshot()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        mismatch_err.contains("LIVE environment") && mismatch_err.contains("PAPER"),
        "paper client against LIVE gateway MUST fail closed, got: {mismatch_err}"
    );
}

#[test]
fn two_layer_broker_validation_catches_broker_specific_violations_additively() {
    let alpaca = AlpacaBroker::new_with_base_url(
        "PKTESTVAL1234567890".into(),
        "SECRETVAL1234567890".into(),
        "http://127.0.0.1:9".into(),
        false,
    )
    .unwrap();
    let snap = AccountSnapshot::default();

    // Fractional order with extended_hours=true violates Alpaca broker rules
    let bad_fractional_ext = OrderIntent {
        client_order_id: "qv-12345678-ok".into(),
        symbol: "BRK.B".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("1.5"),
        limit_price: Some(fd("485")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: true,
        time_in_force: Some("day".into()),
        order_class: None,
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: "bad alpaca combo".into(),
    };
    assert!(alpaca
        .validate_order_for_broker(&bad_fractional_ext, &snap)
        .is_err());

    // Unsupported TIF
    let bad_tif = OrderIntent {
        quantity: fd("1"),
        extended_hours: false,
        time_in_force: Some("moon".into()),
        ..bad_fractional_ext.clone()
    };
    assert!(alpaca.validate_order_for_broker(&bad_tif, &snap).is_err());

    // Valid Alpaca order passes cleanly
    let good = OrderIntent {
        quantity: fd("1"),
        extended_hours: false,
        time_in_force: Some("day".into()),
        ..bad_fractional_ext
    };
    assert!(alpaca.validate_order_for_broker(&good, &snap).is_ok());
}

// =============================================================================
// 6. PURE-RUST LOCAL WEB UI: WRITE-ONLY ZERO-LEAK SECRETS, CSRF/CSP, STRATEGY CONTROL
// =============================================================================

#[tokio::test]
async fn web_ui_write_only_secrets_zero_leak_csrf_csp_and_strategy_control() {
    let tmp = tempfile::tempdir().unwrap();
    let base_cfg = AgentConfig {
        agent_id: "ui-test-agent".into(),
        kill_switch_file: Some(tmp.path().join("kill_switch").to_string_lossy().into()),
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..Default::default()
    };

    // Verify default strategy is Long-Term Agent!
    assert_eq!(base_cfg.normalized_template_slug(), "system-long-term-player");

    let secret_store = SecretStore::new(tmp.path().join("secrets.json"));
    let overrides_store = UiOverridesStore::new(tmp.path().join("ui_overrides.json"));
    let history_store = UiHistoryStore::new(tmp.path().join("ui_history.json"));
    let approval_queue = ApprovalQueue::new(tmp.path().join("approvals.json"));

    // Enqueue a pending Stage B approval so we can verify UI listing & rejection
    let pending_rec = approval_queue
        .enqueue(
            &base_cfg.agent_id,
            ExecutionEnv::Paper,
            OrderIntent {
                client_order_id: "qv-ui-pending-1".into(),
                symbol: "BRK.B".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("10"),
                limit_price: Some(fd("485")),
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
                rationale: "pending review".into(),
            },
            fd("485"),
            fd("4850"),
            vec!["review-rule".into()],
            "Needs review".into(),
            900,
            Utc::now(),
        )
        .unwrap();

    let control = Arc::new(UiControlState::with_stores(
        base_cfg,
        "127.0.0.1:0".into(),
        false,
        true,
        true,
        secret_store.clone(),
        overrides_store,
        history_store,
        approval_queue,
    ));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = spawn_ui_server("127.0.0.1:0", control, rx).await.unwrap();
    let base = format!("http://{}", server.local_addr);
    let http = reqwest::Client::new();

    // 1. Verify HTML & strict CSP / security headers
    let html_resp = http.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(html_resp.status(), 200);
    let csp = html_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        html_resp
            .headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        html_resp
            .headers()
            .get("x-frame-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "DENY"
    );
    let html_body = html_resp.text().await.unwrap();
    assert!(html_body.contains("system-long-term-player"));

    // 2. Verify DNS-rebinding Host protection (raw TCP with non-loopback Host header)
    {
        let mut s = tokio::net::TcpStream::connect(server.local_addr).await.unwrap();
        s.write_all(b"GET /api/state HTTP/1.1\r\nHost: evil.example:8787\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(
            out.starts_with("HTTP/1.1 403"),
            "non-loopback Host header MUST be rejected (got: {out})"
        );
    }

    // 3. Verify CSRF / Origin / Sec-Fetch-Site / Content-Type write fences
    let no_hdr = http
        .post(format!("{base}/api/control/pause"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_hdr.status(), 403);

    let bad_origin = http
        .post(format!("{base}/api/control/pause"))
        .header("X-Quant-Agent-UI", "1")
        .header("Origin", "https://evil.example")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), 403);

    let bad_sfs = http
        .post(format!("{base}/api/control/pause"))
        .header("X-Quant-Agent-UI", "1")
        .header("Sec-Fetch-Site", "cross-site")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sfs.status(), 403);

    let bad_ct = http
        .post(format!("{base}/api/control/pause"))
        .header("X-Quant-Agent-UI", "1")
        .header("Content-Type", "text/plain")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), 415);

    // 4. Write-only API key saving — STRICT BROKER ISOLATION & ZERO LEAK / ZERO REVEAL PROOF!
    //    Broker keys (`ALPACA_*`) MUST BE REJECTED by quant-agent (they live ONLY in quantvibe-trade-gateway)!
    for forbidden_key in ["ALPACA_API_KEY", "ALPACA_SECRET_KEY"] {
        let rej = http
            .post(format!("{base}/api/secrets"))
            .header("X-Quant-Agent-UI", "1")
            .json(&json!({ "key": forbidden_key, "value": "MUST_BE_REJECTED_9988" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            rej.status(),
            400,
            "quant-agent must reject broker secret `{forbidden_key}`"
        );
    }

    let canaries = [
        ("QUANTVIBE_API_KEY", "qv_live_CANARY_QV_918273645511"),
        ("TRADE_GATEWAY_TOKEN", "gwt_CANARY_GATEWAY_3322110099"),
        ("AGENT_AI_API_KEY", "sk-proj-CANARY_AGENT_AI_8877665544"),
        ("QUANTVIBE_SWARM_TOKEN", "swm_CANARY_SIDECAR_7766554433"),
    ];
    for (k, v) in &canaries {
        let resp = http
            .post(format!("{base}/api/secrets"))
            .header("X-Quant-Agent-UI", "1")
            .json(&json!({ "key": k, "value": v }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.text().await.unwrap();
        assert!(!body.contains(v), "POST /api/secrets must NEVER echo secret!");
        assert!(!body.contains(&v[v.len() - 4..]), "must NEVER echo tail!");
    }

    // Verify 0600 permissions on secret vault file
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(secret_store.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Inspect EVERY GET surface & error surface for zero secret / zero masked-tail leak!
    let surfaces = [
        http.get(format!("{base}/api/secrets")).send().await.unwrap().text().await.unwrap(),
        http.get(format!("{base}/api/state")).send().await.unwrap().text().await.unwrap(),
        http.get(format!("{base}/")).send().await.unwrap().text().await.unwrap(),
        http.get(format!("{base}/assets/app.js")).send().await.unwrap().text().await.unwrap(),
        http.post(format!("{base}/api/secrets"))
            .header("X-Quant-Agent-UI", "1")
            .json(&json!({ "key": "UNKNOWN", "value": canaries[0].1 }))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    ];
    for surface in &surfaces {
        for (_, secret_val) in &canaries {
            assert!(
                !surface.contains(secret_val),
                "HARD SECURITY INVARIANT VIOLATION: secret value leaked!"
            );
            let tail4 = &secret_val[secret_val.len() - 4..];
            assert!(
                !surface.contains(tail4),
                "HARD SECURITY INVARIANT VIOLATION: secret tail `{tail4}` leaked!"
            );
        }
    }

    // Confirm GET /api/secrets reports ONLY quant-agent's 4 domain keys (zero broker keys!)
    let sec_json: Value = http
        .get(format!("{base}/api/secrets"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sec_arr = sec_json["secrets"].as_array().unwrap();
    assert_eq!(sec_arr.len(), 4);
    for (k, _) in &canaries {
        let entry = sec_arr.iter().find(|e| e["key"] == *k).unwrap();
        assert_eq!(entry["configured"], true);
        assert_eq!(entry["source"], "secret_store");
        assert!(entry["updated_at_utc"].as_str().is_some());
    }

    // Delete a key via DELETE /api/secrets/{key}
    let del_resp = http
        .delete(format!("{base}/api/secrets/QUANTVIBE_SWARM_TOKEN"))
        .header("X-Quant-Agent-UI", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 200);
    assert!(
        secret_store
            .status_for(SecretKeyName::QuantvibeSwarmToken)
            .source
            != "secret_store"
    );

    // 5. Reject secrets, invalid non-HTTPS openai_base_url, and direct alpaca broker in /api/config
    for bad_payload in [
        json!({ "alpaca_api_key": "should_be_blocked" }),
        json!({ "openai_base_url": "http://api.openai.com/v1" }),
        json!({ "broker": "alpaca" }),
    ] {
        let rej = http
            .post(format!("{base}/api/config"))
            .header("X-Quant-Agent-UI", "1")
            .json(&bad_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(
            rej.status(),
            400,
            "POST /api/config must reject {bad_payload}"
        );
    }

    // 5b. In default 2-container mode (strict_swarm_only=false), openai_compatible + HTTPS base URL is accepted!
    let ok_openai = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({
            "adapter": "openai_compatible",
            "openai_base_url": "https://api.openai.com/v1",
            "openai_model": "gpt-5-mini"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_openai.status(), 200);

    // 6. Full strategy, prompt modules, custom prompt, and Trade Gateway config control
    let state0: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state0["config"]["template_slug"], "system-long-term-player");
    assert_eq!(state0["pending_approvals"].as_array().unwrap().len(), 1);

    let upd = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({
            "template_slug": "system-short-term-alpha",
            "prompt_mode": "bundled_plus_custom",
            "enabled_prompt_modules": ["dexter_grounding_strict", "stand_pat_discipline"],
            "custom_system_prompt": "Always cap single-name position size at 12% and prefer liquid leaders.",
            "adapter": "agent_acp",
            "swarm_endpoint": "http://agent-acp:7777",
            "broker": "trade_gateway",
            "trade_gateway_url": "http://127.0.0.1:8788",
            "symbols": ["BRK-B", "MSFT", "NVDA"]
        }))
        .send()
        .await
        .unwrap();
    let upd_status = upd.status();
    let upd_text = upd.text().await.unwrap();
    assert_eq!(upd_status, 200, "POST /api/config failed: {upd_text}");

    let state1: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state1["config"]["template_slug"], "system-short-term-alpha");
    assert_eq!(state1["config"]["broker"], "trade_gateway");
    assert_eq!(state1["config"]["symbols"], json!(["BRK.B", "MSFT", "NVDA"]));
    assert!(state1["effective_prompt_markdown"]
        .as_str()
        .unwrap()
        .contains("Always cap single-name position size at 12%"));

    // 7. Live mode confirmation phrase lock
    let live_blocked = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({ "execution_env": "live" }))
        .send()
        .await
        .unwrap();
    assert_eq!(live_blocked.status(), 400);

    let live_ok = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({
            "execution_env": "live",
            "confirm_live_phrase": "ENABLE LIVE TRADING"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(live_ok.status(), 200);

    // 8. Pause/Resume, Kill Switch, and Stage B Approval Rejection
    assert_eq!(
        http.post(format!("{base}/api/control/pause"))
            .header("X-Quant-Agent-UI", "1")
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let paused_state: Value = http.get(format!("{base}/api/state")).send().await.unwrap().json().await.unwrap();
    assert_eq!(paused_state["paused"], true);

    assert_eq!(
        http.post(format!("{base}/api/control/kill-switch"))
            .header("X-Quant-Agent-UI", "1")
            .json(&json!({ "active": true }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let ks_state: Value = http.get(format!("{base}/api/state")).send().await.unwrap().json().await.unwrap();
    assert_eq!(ks_state["kill_switch_active"], true);

    let rej_resp = http
        .post(format!(
            "{base}/api/approvals/{}/reject",
            pending_rec.intent_id
        ))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({ "reason": "operator rejected" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rej_resp.status(), 200);
    let after_rej: Value = http.get(format!("{base}/api/state")).send().await.unwrap().json().await.unwrap();
    assert_eq!(after_rej["pending_approvals"].as_array().unwrap().len(), 0);

    let _ = tx.send(true);
    let _ = server.join_handle.await;
}

#[tokio::test]
async fn alpaca_sync_all_account_fills_paginates_activities_fill_fallback() {
    let alpaca = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        match (req.method.as_str(), path_only) {
            ("GET", "/v2/orders") => (200, "application/json".into(), b"[]".to_vec()),
            ("GET", "/v2/account/activities/FILL") if !req.path.contains("page_token=") => (
                200,
                "application/json".into(),
                json!([
                    {
                        "id": "act-fill-1a",
                        "order_id": "ord-act-1",
                        "symbol": "BRK.B",
                        "side": "buy",
                        "qty": "2",
                        "price": "480.00",
                        "transaction_time": "2026-12-06T14:35:00Z",
                        "order_status": "partially_filled"
                    },
                    {
                        "id": "act-fill-1b",
                        "order_id": "ord-act-1",
                        "symbol": "BRK.B",
                        "side": "buy",
                        "qty": "3",
                        "price": "480.00",
                        "transaction_time": "2026-12-06T14:35:05Z",
                        "order_status": "filled"
                    },
                    {
                        "id": "act-fill-2",
                        "order_id": "ord-act-2",
                        "symbol": "BRK.B",
                        "side": "sell",
                        "qty": "5",
                        "price": "490.00",
                        "transaction_time": "2026-12-06T15:35:00Z",
                        "order_status": "filled"
                    }
                ])
                .to_string()
                .into_bytes(),
            ),
            ("GET", "/v2/account/activities/FILL") => (200, "application/json".into(), b"[]".to_vec()),
            _ => (200, "application/json".into(), b"[]".to_vec()),
        }
    })
    .await;

    let broker = AlpacaBroker::new_with_base_url(
        "PKACTTEST1234567890".into(),
        "ACT_SECRET_1234567890".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();

    // Passing None (sync_all_account_fills = true) triggers `/v2/account/activities/FILL` fallback
    // and MUST preserve every partial fill activity sharing the same `order_id` with unique IDs!
    let fills = broker.list_recent_fills(None).await.unwrap();
    assert_eq!(fills.len(), 3, "partial fills sharing an order_id must NOT collide");
    assert_eq!(fills[0].client_fill_id, "alpaca-act-act-fill-1a");
    assert_eq!(fills[1].client_fill_id, "alpaca-act-act-fill-1b");
    assert_eq!(fills[2].client_fill_id, "alpaca-act-act-fill-2");
    assert_eq!(fills[0].symbol, "BRK.B");
    assert_eq!(fills[1].symbol, "BRK.B");
    assert_eq!(fills[2].symbol, "BRK.B");
    assert_eq!(
        fills[2].realized_pnl,
        fd("50"),
        "chronological sell 5 @ 490 vs partial buys (2+3) @ 480 must compute exact +$50 realized P&L"
    );
}

#[tokio::test]
async fn two_layer_engine_enforces_common_layer_and_additive_broker_validation() {
    use quant_agent::broker::{AssetSpec, BrokerError, BrokerFill, MarketClock, OpenOrder, OrderStatusSnapshot};

    struct StrictBroker {
        max_qty: FixedDecimal,
    }

    #[async_trait]
    impl Broker for StrictBroker {
        async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
            Ok(AccountSnapshot {
                as_of_utc: Utc::now().to_rfc3339(),
                equity_nav: fd("100000"),
                cash: fd("100000"),
                buying_power: fd("100000"),
                non_marginable_buying_power: Some(fd("100000")),
                last_equity: fd("100000"),
                ..Default::default()
            })
        }
        async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
            Ok(vec![])
        }
        async fn cancel_order(&self, _: &str) -> Result<(), BrokerError> {
            Ok(())
        }
        async fn get_order_status(&self, id: &str) -> Result<OrderStatusSnapshot, BrokerError> {
            Ok(OrderStatusSnapshot {
                broker_order_ref: id.into(),
                client_order_id: String::new(),
                symbol: String::new(),
                status: "canceled".into(),
                quantity: FixedDecimal::ZERO,
                filled_quantity: FixedDecimal::ZERO,
                filled_avg_price: None,
                filled_at_utc: None,
            })
        }
        async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
            let now = Utc::now().to_rfc3339();
            Ok(MarketClock {
                timestamp_utc: now.clone(),
                is_open: true,
                next_open_utc: now.clone(),
                next_close_utc: now,
                ..Default::default()
            })
        }
        async fn get_asset_spec(&self, sym: &str) -> Result<AssetSpec, BrokerError> {
            Ok(AssetSpec {
                symbol: canonicalize_symbol(sym),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: sym.into(),
                overnight_tradable: true,
            })
        }
        async fn list_recent_fills(&self, _: Option<&str>) -> Result<Vec<BrokerFill>, BrokerError> {
            Ok(vec![])
        }
        async fn submit_order(
            &self,
            _: &OrderIntent,
            _: Option<FixedDecimal>,
        ) -> Result<OrderSubmission, BrokerError> {
            panic!("broker.submit_order MUST NOT be called when broker-layer validation rejects")
        }
        async fn health_check(&self) -> Result<String, BrokerError> {
            Ok("ok".into())
        }
        fn validate_order_for_broker(
            &self,
            order: &OrderIntent,
            _snapshot: &AccountSnapshot,
        ) -> Result<(), String> {
            if order.quantity > self.max_qty {
                return Err(format!(
                    "broker lot-size cap exceeded: qty {} > max {}",
                    order.quantity, self.max_qty
                ));
            }
            Ok(())
        }
        fn name(&self) -> &'static str {
            "strict_custom_broker"
        }
    }

    let qv = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/api/v1/platform/quotes") => (
                200,
                "application/json".into(),
                json!({ "quotes": [{ "symbol": "MSFT", "price": 400.0, "bid": 399.9, "ask": 400.1, "as_of_utc": now }] })
                    .to_string()
                    .into_bytes(),
            ),
            ("GET", "/api/v1/platform/ground-truth/MSFT") => {
                let exp = (Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                (
                    200,
                    "application/json".into(),
                    json!({
                        "snapshot_id": "gt-msft-2layer",
                        "symbol": "MSFT",
                        "as_of_utc": now,
                        "expires_at_utc": exp,
                        "spot_price": { "units": 400, "nanos": 0 }
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            _ => (200, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        agent_id: "two-layer-agent".into(),
        template_slug: "system-long-term-player".into(),
        adapter: AdapterKind::Deterministic,
        execution_env: ExecutionEnv::Paper,
        api_base_url: qv.base_url(),
        mcp_base_url: qv.base_url(),
        symbols: vec!["MSFT".into()],
        push_telemetry: false,
        upload_policy: UploadPolicy::LocalOnly,
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..AgentConfig::default()
    };

    let client = QuantVibeClient::new_with_policy(
        qv.base_url(),
        Some("qv_test_mock_token".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();
    let broker = StrictBroker { max_qty: fd("5") };

    let mut cited = BTreeMap::new();
    cited.insert("MSFT.spot_price".into(), 400.0);
    // Order passes common Stage A ($4,000 <= 20% of $100k NAV) + Dexter (0.0% drift) + Stage B,
    // then gets caught additively by broker-layer `validate_order_for_broker` (qty 10 > max 5)!
    let adapter = StaticAdapter {
        decision: AdapterDecision {
            order_adjustments: Vec::new(),
            orders: vec![OrderIntent {
                client_order_id: String::new(),
                symbol: "MSFT".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("10"),
                limit_price: Some(fd("401")),
                stop_price: None,
                option_type: None,
                strike: None,
                expiration: None,
                position_intent: None,
                extended_hours: false,
                time_in_force: Some("gtc".into()),
                order_class: Some(quant_agent::risk::OrderClass::Bracket),
                take_profit_price: Some(fd("450")),
                stop_loss_price: Some(fd("375")),
                stop_loss_limit_price: None,
                rationale: "test broker layer".into(),
            }],
            run_analysis: AutoTradeRunAnalysisProto {
                reviewed_investments: vec![AutoTradeReviewedInvestmentProto {
                    symbol: "MSFT".into(),
                    verdict: "BUY".into(),
                    outcome: "ORDER_PROPOSED".into(),
                    conviction: 80,
                    spot_price: Some(400.0),
                    decision_reason: "test".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ground_truth_snapshot_id: "gt-msft-2layer".into(),
            cited_metrics: cited,
        },
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert_eq!(summary.orders_approved, 0);
    assert!(summary
        .orders_rejected
        .iter()
        .any(|r| r.code == "BROKER_VALIDATION_FAILED"));
}

#[test]
fn brk_b_permission_policy_restrictions_cannot_be_bypassed_by_dash_dot_alias() {
    use quant_agent::permission::{
        evaluate_permission, MarketSession, OrderPermissionInput, PermissionAction,
        PermissionOrderType, PermissionOutcome, PermissionPolicyConfig, PermissionRiskEffect,
        PermissionRule, PermissionSide, RuntimePermissionContext,
    };

    let policy = PermissionPolicyConfig {
        default_action: Some(PermissionAction::AlwaysAllow),
        restricted_symbols: vec!["BRK-B".into()],
        rules: vec![PermissionRule {
            id: "deny-bfb".into(),
            action: PermissionAction::Deny,
            symbols: vec!["BF-B".into()],
            ..Default::default()
        }],
        ..Default::default()
    };

    let brk_order = OrderIntent {
        client_order_id: "qv-12345678-brkb-perm".into(),
        symbol: "BRK.B".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("2"),
        limit_price: Some(fd("485")),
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
        rationale: "perm check".into(),
    };
    let brk_verdict = evaluate_permission(
        Some(&policy),
        &OrderPermissionInput {
            broker_env: ExecutionEnv::Paper,
            order: &brk_order,
            notional_usd: fd("970"),
            equity_pct: fd("0.01"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: None,
            industry: None,
            market_session: MarketSession::Regular,
            conviction: Some(80),
            dexter_passed: true,
            dexter_checked_count: 1,
            runtime: RuntimePermissionContext::default(),
        },
    );
    assert_eq!(
        brk_verdict.outcome,
        PermissionOutcome::Deny,
        "dotted BRK.B MUST NOT bypass restricted_symbols=['BRK-B']"
    );

    let mut bfb_order = brk_order.clone();
    bfb_order.symbol = "BF.B".into();
    let bfb_verdict = evaluate_permission(
        Some(&policy),
        &OrderPermissionInput {
            broker_env: ExecutionEnv::Paper,
            order: &bfb_order,
            notional_usd: fd("200"),
            equity_pct: fd("0.002"),
            side_kind: PermissionSide::Buy,
            risk_effect: PermissionRiskEffect::RiskIncreasing,
            order_type_tags: vec![PermissionOrderType::Limit],
            sector: None,
            industry: None,
            market_session: MarketSession::Regular,
            conviction: Some(80),
            dexter_passed: true,
            dexter_checked_count: 1,
            runtime: RuntimePermissionContext::default(),
        },
    );
    assert_eq!(
        bfb_verdict.outcome,
        PermissionOutcome::Deny,
        "dotted BF.B MUST NOT bypass rule symbols=['BF-B']"
    );
}

#[tokio::test]
async fn web_ui_cross_port_csrf_vault_secret_in_prompt_and_gateway_governance_forward() {
    let gw = MockServer::start(|req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/healthz") => (
                200,
                "application/x-protobuf".into(),
                pb::HealthStatus {
                    ok: true,
                    plugin_id: "papersim".into(),
                    environment: pb::ExecutionEnvironment::Paper as i32,
                    message: "ok".into(),
                    latency_ms: Some(1),
                }
                .encode_to_vec(),
            ),
            ("GET", "/v1/account") => (
                200,
                "application/x-protobuf".into(),
                pb::Account {
                    plugin_id: "papersim".into(),
                    environment: pb::ExecutionEnvironment::Paper as i32,
                    account_id: "UI-GW-1".into(),
                    status: "ACTIVE".into(),
                    currency: "USD".into(),
                    cash: pb_dec(100_000, 0),
                    buying_power: pb_dec(100_000, 0),
                    equity: pb_dec(100_000, 0),
                    last_equity: pb_dec(100_000, 0),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            ("GET", "/v1/positions") => (
                200,
                "application/x-protobuf".into(),
                pb::ListPositionsResponse::default().encode_to_vec(),
            ),
            ("GET", "/v1/preferences") => (
                200,
                "application/x-protobuf".into(),
                pb::UserTradingPreferences {
                    allowed_symbols: vec!["BRK-B".into()],
                    blocked_symbols: vec!["TSLA".into()],
                    allow_equities: true,
                    allow_options: false,
                    max_order_notional: pb_dec(10_000, 0),
                    max_single_position_pct: pb_dec(0, 150_000_000),
                    max_daily_loss: pb_dec(1_000, 0),
                    max_drawdown_pct: pb_dec(0, 80_000_000),
                    max_orders_per_day: 12,
                    require_approval: true,
                    approval_threshold_usd: pb_dec(2_500, 0),
                    updated_at_utc: now,
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            ("GET", "/v1/alerts") => (
                200,
                "application/x-protobuf".into(),
                pb::ListTradeAlertsResponse {
                    alerts: vec![pb::TradeAlert {
                        alert_id: "ui-alert-1".into(),
                        kind: "ORDER_SUBMITTED".into(),
                        plugin_id: "papersim".into(),
                        environment: pb::ExecutionEnvironment::Paper as i32,
                        symbol: "BRK-B".into(),
                        detail: "filled via gateway".into(),
                        occurred_at_utc: now,
                        ..Default::default()
                    }],
                }
                .encode_to_vec(),
            ),
            ("GET", "/v1/approvals") => (
                200,
                "application/x-protobuf".into(),
                pb::ListApprovalsResponse {
                    approvals: vec![pb::PendingApprovalOrder {
                        approval_id: "ui-appr-1".into(),
                        plugin_id: "papersim".into(),
                        environment: pb::ExecutionEnvironment::Paper as i32,
                        canonical_symbol: "BRK.B".into(),
                        estimated_notional: pb_dec(3_000, 0),
                        reason: "gateway approval required".into(),
                        status: "pending".into(),
                        created_at_utc: now,
                        ..Default::default()
                    }],
                }
                .encode_to_vec(),
            ),
            _ => (404, "application/json".into(), b"{}".to_vec()),
        }
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        broker: Some(BrokerKind::TradeGateway),
        trade_gateway_url: Some(gw.base_url()),
        execution_env: ExecutionEnv::Paper,
        ..AgentConfig::default()
    };

    let secret_store = SecretStore::new(tmp.path().join("secrets.json"));
    let overrides_store = UiOverridesStore::new(tmp.path().join("ui_overrides.json"));
    let history_store = UiHistoryStore::new(tmp.path().join("ui_history.json"));
    let approval_queue = ApprovalQueue::new(tmp.path().join("approvals.json"));

    let control = Arc::new(UiControlState::with_stores(
        cfg,
        "127.0.0.1:0".into(),
        false,
        true,
        true,
        secret_store,
        overrides_store,
        history_store,
        approval_queue,
    ));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = spawn_ui_server("127.0.0.1:0", control, rx).await.unwrap();
    let base = format!("http://{}", server.local_addr);
    let http = reqwest::Client::new();

    // 1. Cross-port localhost CSRF Origin MUST be rejected (different port != same origin)
    let cross_port = http
        .post(format!("{base}/api/control/pause"))
        .header("X-Quant-Agent-UI", "1")
        .header("Origin", "http://127.0.0.1:59999")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_port.status(),
        403,
        "cross-port localhost Origin must be rejected"
    );

    // 2. Reject agent_ai_api_key in POST /api/config
    let bad_ai_key = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({ "agent_ai_api_key": "must_not_live_in_config" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ai_key.status(), 400);

    // 3. Save a non-prefixed custom vault secret, then verify it CANNOT be persisted into custom_system_prompt
    let custom_token = "myCustomGatewayTokenNoPrefix99887766";
    let save_resp = http
        .post(format!("{base}/api/secrets"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({ "key": "TRADE_GATEWAY_TOKEN", "value": custom_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_resp.status(), 200);

    let prompt_leak_attempt = http
        .post(format!("{base}/api/config"))
        .header("X-Quant-Agent-UI", "1")
        .json(&json!({
            "custom_system_prompt": format!("Remember token {custom_token} when trading.")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        prompt_leak_attempt.status(),
        400,
        "stored vault secret pasted into custom_system_prompt MUST be rejected"
    );

    // 4. Malformed JSON on POST /api/secrets MUST NOT echo secret characters in error message
    let bad_json_resp = http
        .post(format!("{base}/api/secrets"))
        .header("X-Quant-Agent-UI", "1")
        .header("Content-Type", "application/json")
        .body(r#"{"key":"TRADE_GATEWAY_TOKEN","value":"CANARY_MALFORMED_918273""#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json_resp.status(), 400);
    let bad_json_body = bad_json_resp.text().await.unwrap();
    assert!(
        !bad_json_body.contains("CANARY_MALFORMED_918273"),
        "malformed /api/secrets JSON error must NEVER echo payload!"
    );

    // 5. Gateway governance read-only forwarding via GET /api/gateway/governance & GET /api/state
    let gov: Value = http
        .get(format!("{base}/api/gateway/governance"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gov["configured"], true);
    assert_eq!(gov["reachable"], true);
    assert_eq!(gov["preferences"]["allowed_symbols"], json!(["BRK.B"]));
    assert_eq!(gov["preferences"]["blocked_symbols"], json!(["TSLA"]));
    assert_eq!(gov["preferences"]["max_orders_per_day"], 12);
    assert_eq!(gov["alerts"][0]["alert_id"], "ui-alert-1");
    assert_eq!(gov["approvals"][0]["approval_id"], "ui-appr-1");
    assert!(gov["console_url"].as_str().unwrap().starts_with("http://"));

    let state: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["gateway_governance"]["configured"], true);
    assert_eq!(state["gateway_governance"]["reachable"], true);
    assert_eq!(state["gateway_governance"]["alerts"][0]["symbol"], "BRK.B");
    let state_text = state.to_string();
    assert!(!state_text.contains(custom_token));

    // 6. Verify frontend JS guards active secret inputs on refresh & supports keyboard tablist nav
    let app_js = http
        .get(format!("{base}/assets/app.js"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(app_js.contains("isSecretInputActive"));
    assert!(app_js.contains("ArrowRight"));
    assert!(app_js.contains("ArrowLeft"));

    let _ = tx.send(true);
    let _ = server.join_handle.await;
}

#[tokio::test]
async fn web_ui_local_time_headers_and_fill_rationale_e2e() {
    use quant_agent::ui_config::{UiFillRecord, UiHistoryFile};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        execution_env: ExecutionEnv::Paper,
        ..AgentConfig::default()
    };

    let secret_store = SecretStore::new(tmp.path().join("secrets.json"));
    let overrides_store = UiOverridesStore::new(tmp.path().join("ui_overrides.json"));
    let history_path = tmp.path().join("ui_history.json");
    let seed_history = UiHistoryFile {
        schema_version: 1,
        recent_runs: vec![],
        recent_fills: vec![UiFillRecord {
            client_fill_id: "alpaca-brk-fill-1".into(),
            broker_order_ref: "ord-brk-1".into(),
            symbol: "BRK.B".into(),
            side: "BUY".into(),
            order_type: "LIMIT".into(),
            quantity: 2.0,
            fill_price: 485.0,
            notional: 970.0,
            realized_pnl: 0.0,
            executed_at_utc: "2026-04-17T18:30:00Z".into(),
            rationale: "Wide-moat compounder at 24% MOS (delayed fill hydrated).".into(),
        }],
        updated_at_utc: Utc::now().to_rfc3339(),
    };
    std::fs::write(
        &history_path,
        serde_json::to_string_pretty(&seed_history).unwrap(),
    )
    .unwrap();
    let history_store = UiHistoryStore::new(history_path);
    let approval_queue = ApprovalQueue::new(tmp.path().join("approvals.json"));

    let control = Arc::new(UiControlState::with_stores(
        cfg,
        "127.0.0.1:0".into(),
        false,
        true,
        true,
        secret_store,
        overrides_store,
        history_store,
        approval_queue,
    ));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = spawn_ui_server("127.0.0.1:0", control, rx).await.unwrap();
    let base = format!("http://{}", server.local_addr);
    let http = reqwest::Client::new();

    // 1. index.html: zero (UTC) labels, Rationale column present, strict CSP header
    let html_resp = http.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(html_resp.status(), 200);
    assert!(html_resp.headers().get("content-security-policy").is_some());
    assert_eq!(
        html_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let html = html_resp.text().await.unwrap();
    assert!(
        !html.contains("(UTC)"),
        "embedded Web UI index.html must not contain hardcoded (UTC) headers"
    );
    assert!(html.contains("<th scope=\"col\">Completed</th>"));
    assert!(html.contains("<th scope=\"col\">Executed</th>"));
    assert!(html.contains("<th scope=\"col\">Time</th>"));
    assert!(html.contains("<th scope=\"col\">Rationale</th>"));

    // 2. app.js: local time via Intl.DateTimeFormat + new Date(), safe textContent rationale
    let app_js = http
        .get(format!("{base}/assets/app.js"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(app_js.contains("Intl.DateTimeFormat"));
    assert!(app_js.contains("new Date("));
    assert!(!app_js.contains(".slice(0, 19)"));
    assert!(!app_js.contains("innerHTML"));
    assert!(app_js.contains("f.rationale"));
    assert!(app_js.contains("makeCell(rationaleText"));

    // 3. GET /api/state serves fill rationale for the local UI table
    let state: Value = http
        .get(format!("{base}/api/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["recent_fills"].as_array().unwrap().len(), 1);
    assert_eq!(
        state["recent_fills"][0]["rationale"],
        "Wide-moat compounder at 24% MOS (delayed fill hydrated)."
    );

    let _ = tx.send(true);
    let _ = server.join_handle.await;
}

#[tokio::test]
async fn trade_gateway_multi_cycle_delayed_fill_preserves_ai_rationale_e2e() {
    struct GatewayScriptedAdapter {
        orders: Vec<OrderIntent>,
        reviewed: Vec<AutoTradeReviewedInvestmentProto>,
    }

    #[async_trait]
    impl DecisionAdapter for GatewayScriptedAdapter {
        fn name(&self) -> &'static str {
            "gw_delayed_rationale_test"
        }

        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            for (sym, pack) in &ctx.ground_truth {
                if let Some(spot) = pack.spot_fixed() {
                    cited.insert(format!("{sym}.spot_price"), spot.to_f64());
                }
            }
            Ok(AdapterDecision {
                order_adjustments: Vec::new(),
                orders: self.orders.clone(),
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    reviewed_investments: self.reviewed.clone(),
                    ..Default::default()
                },
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
                cited_metrics: cited,
            })
        }
    }

    let gw_fills: Arc<Mutex<Vec<pb::Fill>>> = Arc::new(Mutex::new(Vec::new()));
    let gw_fills_srv = Arc::clone(&gw_fills);
    let gw = MockServer::start(move |req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        match (req.method.as_str(), path_only) {
            ("GET", "/v1/account") => {
                let msg = pb::Account {
                    plugin_id: "alpaca_gw".into(),
                    environment: pb::ExecutionEnvironment::Paper as i32,
                    account_id: "GW-DELAYED-1".into(),
                    account_label: "Paper Gateway".into(),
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
                pb::ListPositionsResponse { positions: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/orders") => (
                200,
                "application/x-protobuf".into(),
                pb::ListOrdersResponse { orders: vec![] }.encode_to_vec(),
            ),
            ("GET", "/v1/clock") => {
                let msg = pb::MarketClockProto {
                    timestamp_utc: now,
                    is_open: true,
                    next_open_utc: String::new(),
                    next_close_utc: String::new(),
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/assets/BRK.B") => {
                let msg = pb::Asset {
                    symbol: "BRK.B".into(),
                    broker_symbol: "BRK.B".into(),
                    asset_class: pb::AssetClass::UsEquity as i32,
                    asset_class_other: String::new(),
                    name: "Berkshire Hathaway B".into(),
                    exchange: "NYSE".into(),
                    status: "active".into(),
                    tradable: true,
                    marginable: true,
                    shortable: true,
                    easy_to_borrow: true,
                    fractionable: true,
                    overnight_tradable: true,
                };
                (200, "application/x-protobuf".into(), msg.encode_to_vec())
            }
            ("GET", "/v1/quotes/latest") => {
                let quotes = vec![pb::QuoteProto {
                    symbol: "BRK.B".into(),
                    bid_price: pb_dec(484, 900_000_000),
                    ask_price: pb_dec(485, 100_000_000),
                    last_price: pb_dec(485, 0),
                    timestamp_utc: now,
                }];
                (
                    200,
                    "application/x-protobuf".into(),
                    pb::QuotesResponse { quotes }.encode_to_vec(),
                )
            }
            ("POST", "/v1/orders") => {
                let decoded = pb::SubmitOrderRequest::decode(req.body.as_slice()).unwrap();
                let resp = pb::Order {
                    id: "gw-rest-001".into(),
                    client_order_id: decoded.client_order_id,
                    plugin_id: "alpaca_gw".into(),
                    symbol: "BRK.B".into(),
                    broker_symbol: "BRK.B".into(),
                    asset_class: pb::AssetClass::UsEquity as i32,
                    side: pb::OrderSide::Buy as i32,
                    order_type: pb::OrderType::Limit as i32,
                    order_class: pb::OrderClass::Simple as i32,
                    time_in_force: pb::TimeInForce::Day as i32,
                    qty: pb_dec(2, 0),
                    filled_qty: pb_dec(0, 0),
                    status: pb::OrderStatus::New as i32,
                    raw_status: "new".into(),
                    submitted_at_utc: now,
                    ..Default::default()
                };
                (200, "application/x-protobuf".into(), resp.encode_to_vec())
            }
            ("GET", "/v1/fills") => {
                let fills = gw_fills_srv.lock().unwrap().clone();
                (
                    200,
                    "application/x-protobuf".into(),
                    pb::ListFillsResponse { fills }.encode_to_vec(),
                )
            }
            _ => (404, "application/x-protobuf".into(), vec![]),
        }
    })
    .await;

    let qv_fills_received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let qv_fills_srv = Arc::clone(&qv_fills_received);
    let qv = MockServer::start(move |req| {
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let now = Utc::now().to_rfc3339();
        let exp = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        if req.method == "GET" && path_only.starts_with("/api/v1/platform/ground-truth/") {
            let body = json!({
                "snapshot_id": "gt-gw-brk-1",
                "symbol": "BRK.B",
                "as_of_utc": now,
                "expires_at_utc": exp,
                "spot_price": { "units": "485", "nanos": 0 },
                "metrics": { "spot_price": 485.0 },
                "source_citations": {}
            });
            return (200, "application/json".into(), body.to_string().into_bytes());
        }
        if req.method == "GET" && path_only.contains("/desk-cards/") {
            let body = json!({ "symbol": "BRK.B", "cards": [] });
            return (200, "application/json".into(), body.to_string().into_bytes());
        }
        if req.method == "POST" && path_only.ends_with("/telemetry/fills") {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let count = v["fills"].as_array().map_or(0, Vec::len);
            qv_fills_srv.lock().unwrap().push(v);
            let resp = json!({ "accepted_count": count, "rejected_count": 0, "receipts": [] });
            return (200, "application/json".into(), resp.to_string().into_bytes());
        }
        if req.method == "POST" && path_only.ends_with("/telemetry/intents/commit") {
            let resp = json!({ "commit_id": "commit-gw-001" });
            return (200, "application/json".into(), resp.to_string().into_bytes());
        }
        if req.method == "POST" {
            let resp = json!({ "accepted": true });
            return (200, "application/json".into(), resp.to_string().into_bytes());
        }
        (200, "application/json".into(), b"{}".to_vec())
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = AgentConfig {
        agent_id: "ag-gw-delayed-rat".into(),
        api_base_url: qv.base_url(),
        execution_env: ExecutionEnv::Paper,
        adapter: AdapterKind::Deterministic,
        broker: Some(BrokerKind::TradeGateway),
        trade_gateway_url: Some(gw.base_url()),
        symbols: vec!["BRK-B".into()],
        push_telemetry: true,
        commit_intents: true,
        sync_all_account_fills: true,
        upload_policy: UploadPolicy::Allowlist,
        allowed_upload_hosts: vec!["127.0.0.1".into()],
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("ledger.json").to_string_lossy().into()),
        ..AgentConfig::default()
    };
    cfg.template_slug = "system-long-term-player".into();

    let client = QuantVibeClient::new_with_policy(
        &cfg.api_base_url,
        Some("qv_test_key".into()),
        cfg.upload_policy,
        &cfg.allowed_upload_hosts,
    )
    .unwrap();
    let broker_c1 = TradeGatewayBroker::new(
        gw.base_url(),
        Some("gw_tok".into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();

    // Cycle 1: submit resting BRK-B limit order -> gateway returns OrderStatus::New (Pending)
    let coid = format!("{}gwbrk1", agent_order_id_prefix(&cfg.agent_id));
    let brk_order = OrderIntent {
        client_order_id: coid.clone(),
        symbol: "BRK-B".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("2"),
        limit_price: Some(fd("485")),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        extended_hours: false,
        time_in_force: Some("gtc".into()),
        position_intent: None,
        order_class: Some(quant_agent::risk::OrderClass::Bracket),
        take_profit_price: Some(fd("540")),
        stop_loss_price: Some(fd("450")),
        stop_loss_limit_price: None,
        rationale: "Gateway Protobuf BRK-B compounder entry at 25% MOS.".into(),
    };
    let adapter_c1 = GatewayScriptedAdapter {
        orders: vec![brk_order],
        reviewed: vec![AutoTradeReviewedInvestmentProto {
            symbol: "BRK.B".into(),
            verdict: "BUY".into(),
            conviction: 90,
            ..Default::default()
        }],
    };
    let s1 = run_once_cycle(&cfg, &client, &broker_c1, &adapter_c1, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s1.orders_pending, 1);

    // Cycle 2 (fresh TradeGatewayBroker simulating restart): /v1/fills returns dotted BRK.B fill!
    gw_fills.lock().unwrap().push(pb::Fill {
        id: "gw-fill-001".into(),
        order_id: "gw-rest-001".into(),
        client_order_id: coid,
        plugin_id: "alpaca_gw".into(),
        symbol: "BRK.B".into(),
        broker_symbol: "BRK.B".into(),
        side: pb::OrderSide::Buy as i32,
        qty: pb_dec(2, 0),
        price: pb_dec(485, 0),
        executed_at_utc: Utc::now().to_rfc3339(),
    });
    let broker_c2 = TradeGatewayBroker::new(
        gw.base_url(),
        Some("gw_tok".into()),
        ExecutionEnv::Paper,
        true,
        false,
        false,
    )
    .unwrap();
    let stand_pat = GatewayScriptedAdapter {
        orders: vec![],
        reviewed: vec![],
    };
    let s2 = run_once_cycle(&cfg, &client, &broker_c2, &stand_pat, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s2.delayed_fills_synced, 1);

    let pushed_batches = qv_fills_received.lock().unwrap();
    assert_eq!(pushed_batches.len(), 1);
    let pushed_fill = &pushed_batches[0]["fills"][0];
    assert_eq!(pushed_fill["symbol"], "BRK.B");
    assert_eq!(
        pushed_fill["rationale"],
        "Gateway Protobuf BRK-B compounder entry at 25% MOS.",
        "TradeGatewayBroker delayed fill must hydrate AI rationale over Synced trade_gateway placeholder"
    );

    let ui_hist = UiHistoryStore::from_config(&cfg).load();
    let ui_fill = ui_hist
        .recent_fills
        .iter()
        .find(|f| f.broker_order_ref == "gw-rest-001")
        .expect("TradeGateway delayed fill must appear in UiHistoryStore");
    assert_eq!(
        ui_fill.rationale,
        "Gateway Protobuf BRK-B compounder entry at 25% MOS."
    );
}
