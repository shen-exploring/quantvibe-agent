//! Dedicated regression tests covering every P0, P1, and P2 real-money hardening fix.

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use quant_agent::adapters::{AdapterDecision, AdapterError, CycleContext, DecisionAdapter};
use quant_agent::approvals::{ApprovalError, ApprovalQueue, PendingApprovalStatus};
use quant_agent::broker::alpaca::AlpacaBroker;
use quant_agent::broker::Broker;
use quant_agent::config::{AdapterKind, AgentConfig, BrokerKind, ExecutionEnv};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{
    agent_order_id_prefix, resolve_template, resolve_velocity_ledger_path, run_once_cycle,
    CycleOptions,
};
use quant_agent::permission::{
    AutoDemoteTriggers, PermissionAction, PermissionPolicyConfig, PermissionRiskEffect,
    PermissionRule, PermissionSide, ProFormaBook, RiskReducingPolicy, RollingVelocityBudget,
    TurboModeConfig, TurboModeKind, VelocityLedger,
};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{AssetType, OrderIntent, OrderSide, OrderType, RiskPolicy};
use quant_agent::state::{resolve_approval_queue_path, RuntimeStateStore};
use quant_agent::templates::compute_template_content_sha256;
use quant_agent::wire::{AutoTradeReviewedInvestmentProto, AutoTradeRunAnalysisProto};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn test_artifact_dir() -> PathBuf {
    let base = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("quantvibe-agent-tests"));
    let dir = base.join("test-artifacts").join(Uuid::new_v4().to_string());
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Debug, Clone)]
struct Req {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn read_req(stream: &mut tokio::net::TcpStream) -> std::io::Result<Req> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let hdr_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = hdr_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..(header_end + content_len).min(buf.len())])
        .to_string();
    Ok(Req {
        method,
        path,
        headers,
        body,
    })
}

type CustomHandler = Arc<dyn Fn(&Req) -> Option<(u16, String, Vec<(String, String)>)> + Send + Sync>;

#[derive(Clone, Default)]
struct QvMockState {
    null_spot_symbols: BTreeSet<String>,
    spot_overrides: BTreeMap<String, FixedDecimal>,
    quotes_override: Option<Value>,
    desk_cards: BTreeMap<String, Value>,
    custom_templates: BTreeMap<String, Value>,
    discover_override: Option<Value>,
    unverifiable_fill_ids: BTreeSet<String>,
    fail_endpoints: BTreeMap<String, u16>,
    custom_handler: Option<CustomHandler>,
}

struct MockQvServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Req>>>,
    state: Arc<Mutex<QvMockState>>,
}

impl MockQvServer {
    async fn start(initial: QvMockState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::<Req>::new()));
        let state = Arc::new(Mutex::new(initial));
        let commit_seq = Arc::new(AtomicUsize::new(0));
        let reqs_c = Arc::clone(&requests);
        let st_c = Arc::clone(&state);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let reqs_r = Arc::clone(&reqs_c);
                let st_r = Arc::clone(&st_c);
                let cs_r = Arc::clone(&commit_seq);
                tokio::spawn(async move {
                    if let Ok(req) = read_req(&mut stream).await {
                        reqs_r.lock().unwrap().push(req.clone());
                        let (status, body, extra_hdrs) = {
                            let st = st_r.lock().unwrap();
                            route_qv(&req, &st, &cs_r)
                        };
                        let mut hdrs = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        for (k, v) in extra_hdrs {
                            hdrs.push_str(&format!("{k}: {v}\r\n"));
                        }
                        hdrs.push_str("\r\n");
                        let _ = stream.write_all(hdrs.as_bytes()).await;
                        let _ = stream.write_all(body.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        Self {
            addr,
            requests,
            state,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded(&self) -> Vec<Req> {
        self.requests.lock().unwrap().clone()
    }
}

fn route_qv(
    req: &Req,
    st: &QvMockState,
    commit_seq: &AtomicUsize,
) -> (u16, String, Vec<(String, String)>) {
    if let Some(ref handler) = st.custom_handler {
        if let Some(res) = handler(req) {
            return res;
        }
    }
    let path_only = req.path.split('?').next().unwrap_or(&req.path);

    for (suffix, &code) in &st.fail_endpoints {
        if path_only.ends_with(suffix) {
            return (
                code,
                json!({"error": "injected failure"}).to_string(),
                vec![],
            );
        }
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/platform/templates/") {
        let slug = path_only.trim_start_matches("/api/v1/platform/templates/");
        if let Some(custom) = st.custom_templates.get(slug) {
            return (200, custom.to_string(), vec![]);
        }
        let tpl = quant_agent::templates::get_bundled_template(slug)
            .or_else(|| quant_agent::templates::get_bundled_template("system-value-core-quant"))
            .unwrap();
        let risk_val = json!({});
        let tools_val = json!(tpl.required_mcp_tools);
        let params_val = json!({});
        let sha = compute_template_content_sha256(
            &tpl.raw_markdown,
            Some(&risk_val),
            Some(&tools_val),
            Some(&params_val),
        );
        let latest = json!({
            "template_id": tpl.slug,
            "version": tpl.version,
            "content_sha256": sha,
            "system_prompt_md": tpl.raw_markdown,
            "risk_profile": risk_val,
            "required_mcp_tools": tools_val,
            "params_schema": params_val,
            "created_at_utc": "2026-01-01T00:00:00Z"
        });
        let resp = json!({
            "template": {
                "template_id": tpl.slug,
                "slug": tpl.slug,
                "name": tpl.name,
                "summary": tpl.summary,
                "category": tpl.category,
                "latest_version": tpl.version,
                "latest_content_sha256": sha,
            },
            "versions": [latest.clone()],
            "latest": latest,
        });
        return (200, resp.to_string(), vec![]);
    }

    if req.method == "GET" && path_only == "/api/v1/platform/quotes" {
        if let Some(ref ov) = st.quotes_override {
            return (200, ov.to_string(), vec![]);
        }
        return (
            200,
            json!({
                "quotes": {
                    "NVDA": {"price": 125.0},
                    "MSFT": {"price": 400.0},
                    "MRNA": {"price": 60.0}
                }
            })
            .to_string(),
            vec![],
        );
    }

    if req.method == "GET" && path_only == "/api/v1/platform/discover" {
        if let Some(ref ov) = st.discover_override {
            return (200, ov.to_string(), vec![]);
        }
        return (200, json!({"results": ["NVDA"]}).to_string(), vec![]);
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/platform/ground-truth/") {
        let sym = path_only
            .trim_start_matches("/api/v1/platform/ground-truth/")
            .to_ascii_uppercase();
        let spot_val = if st.null_spot_symbols.contains(&sym) {
            Value::Null
        } else if let Some(px) = st.spot_overrides.get(&sym) {
            json!(px.to_string())
        } else if sym == "MSFT" {
            json!("400.00")
        } else if sym == "MRNA" {
            json!("60.00")
        } else {
            json!("125.00")
        };
        return (
            200,
            json!({
                "snapshot_id": format!("gt-{}", sym.to_lowercase()),
                "symbol": sym,
                "as_of_utc": Utc::now().to_rfc3339(),
                "snapshot_sha256": "deadbeef",
                "spot_price": spot_val,
                "numeric_ground_truth": {"roic_5y_median": 28.4},
                "expires_at_utc": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339(),
            })
            .to_string(),
            vec![],
        );
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/desk/cards/") {
        let sym = path_only
            .trim_start_matches("/api/v1/desk/cards/")
            .to_ascii_uppercase();
        if let Some(card) = st.desk_cards.get(&sym) {
            return (200, card.to_string(), vec![]);
        }
        let sector = if sym == "MRNA" { "Health Care" } else { "Technology" };
        let industry = if sym == "MRNA" { "Biotechnology" } else { "Semiconductors" };
        return (
            200,
            json!({
                "symbol": sym,
                "model": "VOS-1",
                "action": "BUY",
                "target_weight_pct": 0.08,
                "limit_price": 125.0,
                "sector": sector,
                "industry": industry,
                "rationale": "Test desk card"
            })
            .to_string(),
            vec![],
        );
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/intents/commit") {
        let n = commit_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        return (
            200,
            json!({
                "intent_commit_id": format!("commit-{n:03}"),
                "agent_id": parsed["agent_id"],
                "commit_sha256": parsed["commit_sha256"],
                "status": "COMMITTED"
            })
            .to_string(),
            vec![],
        );
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/fills") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let fills = parsed["fills"].as_array().cloned().unwrap_or_default();
        for f in &fills {
            if let Some(cid) = f["client_fill_id"].as_str() {
                if st.unverifiable_fill_ids.contains(cid) {
                    return (
                        422,
                        json!({"error": "price outside 10% reference band", "client_fill_id": cid})
                            .to_string(),
                        vec![],
                    );
                }
            }
        }
        return (
            200,
            json!({
                "accepted_count": fills.len(),
                "duplicate_count": 0,
                "rejected_count": 0,
                "receipts": []
            })
            .to_string(),
            vec![],
        );
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/snapshots") {
        return (200, json!({"snapshot_id": "snap-1"}).to_string(), vec![]);
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/runs") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        return (200, json!({"run_id": parsed["run_id"]}).to_string(), vec![]);
    }

    (404, json!({"error": "not found"}).to_string(), vec![])
}

#[derive(Clone, Default)]
struct AlpacaMockState {
    equity: String,
    cash: String,
    positions: Vec<Value>,
    open_orders: Vec<Value>,
    closed_orders: Vec<Value>,
    fill_activities: Vec<Value>,
    latest_quotes: Option<Value>,
    submit_as_pending: bool,
    reject_post_status: Option<u16>,
    post_delay_ms: u64,
    fill_price_override: Option<String>,
}

struct MockAlpaca {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Req>>>,
    state: Arc<Mutex<AlpacaMockState>>,
}

impl MockAlpaca {
    async fn start(mut initial: AlpacaMockState) -> Self {
        if initial.equity.is_empty() {
            initial.equity = "100000.00".into();
        }
        if initial.cash.is_empty() {
            initial.cash = "100000.00".into();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::<Req>::new()));
        let state = Arc::new(Mutex::new(initial));
        let seq = Arc::new(AtomicUsize::new(0));
        let reqs_c = Arc::clone(&requests);
        let st_c = Arc::clone(&state);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let reqs_r = Arc::clone(&reqs_c);
                let st_r = Arc::clone(&st_c);
                let seq_r = Arc::clone(&seq);
                tokio::spawn(async move {
                    if let Ok(req) = read_req(&mut stream).await {
                        reqs_r.lock().unwrap().push(req.clone());
                        let delay = { st_r.lock().unwrap().post_delay_ms };
                        if req.method == "POST" && req.path == "/v2/orders" && delay > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                        let (status, body) = {
                            let st = st_r.lock().unwrap();
                            route_alpaca(&req, &st, &seq_r)
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        Self {
            addr,
            requests,
            state,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded(&self) -> Vec<Req> {
        self.requests.lock().unwrap().clone()
    }

    fn order_posts(&self) -> Vec<Req> {
        self.recorded()
            .into_iter()
            .filter(|r| r.method == "POST" && r.path == "/v2/orders")
            .collect()
    }
}

fn route_alpaca(req: &Req, st: &AlpacaMockState, seq: &AtomicUsize) -> (u16, String) {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);
    let key = req.headers.get("apca-api-key-id").map(String::as_str).unwrap_or("");
    let is_live_acct = key.starts_with("AK");
    if req.method == "GET" && path_only == "/v2/account" {
        return (
            200,
            json!({
                "account_number": if is_live_acct { "123456789" } else { "PA123456" },
                "status": "ACTIVE",
                "equity": st.equity,
                "cash": st.cash,
                "buying_power": st.cash,
                "non_marginable_buying_power": st.cash,
                "last_equity": st.equity
            })
            .to_string(),
        );
    }
    if req.method == "GET" && path_only == "/v2/positions" {
        return (200, Value::Array(st.positions.clone()).to_string());
    }
    if req.method == "GET" && path_only == "/v2/clock" {
        return (200, json!({"is_open": true}).to_string());
    }
    if req.method == "GET" && path_only.starts_with("/v2/assets/") {
        let sym = path_only.trim_start_matches("/v2/assets/").to_ascii_uppercase();
        return (
            200,
            json!({
                "symbol": sym,
                "status": "active",
                "tradable": true,
                "marginable": true,
                "shortable": true,
                "easy_to_borrow": true,
                "fractionable": true,
                "class": "us_equity",
                "name": format!("{sym} Corp")
            })
            .to_string(),
        );
    }
    if req.method == "GET" && path_only == "/v2/stocks/quotes/latest" {
        if let Some(ref q) = st.latest_quotes {
            return (200, q.to_string());
        }
        return (404, json!({"message": "not found"}).to_string());
    }
    if req.method == "GET" && path_only == "/v2/orders" {
        if req.path.contains("status=closed") {
            return (200, Value::Array(st.closed_orders.clone()).to_string());
        }
        return (200, Value::Array(st.open_orders.clone()).to_string());
    }
    if req.method == "GET" && path_only == "/v2/account/activities/FILL" {
        return (200, Value::Array(st.fill_activities.clone()).to_string());
    }
    if req.method == "GET" && path_only.starts_with("/v2/orders/") {
        let id = path_only.trim_start_matches("/v2/orders/");
        return (
            200,
            json!({
                "id": id,
                "client_order_id": "",
                "symbol": "NVDA",
                "asset_class": "us_equity",
                "qty": "5",
                "filled_qty": st.fill_price_override.as_ref().map(|_| "5").unwrap_or("5"),
                "filled_avg_price": st.fill_price_override.as_deref().unwrap_or("125.00"),
                "side": "buy",
                "type": "limit",
                "limit_price": "125.00",
                "status": if st.submit_as_pending { "new" } else { "filled" },
                "filled_at": Utc::now().to_rfc3339()
            })
            .to_string(),
        );
    }
    if req.method == "POST" && path_only == "/v2/orders" {
        if let Some(code) = st.reject_post_status {
            return (code, json!({"message": "injected order failure"}).to_string());
        }
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
        let ord_id = format!("alp-ord-{n:04}");
        let status = if st.submit_as_pending { "new" } else { "filled" };
        let filled_qty = if st.submit_as_pending {
            "0"
        } else {
            parsed["qty"].as_str().unwrap_or("1")
        };
        let fill_px = st
            .fill_price_override
            .as_deref()
            .or_else(|| parsed["limit_price"].as_str())
            .unwrap_or("125.00");
        return (
            200,
            json!({
                "id": ord_id,
                "client_order_id": parsed["client_order_id"],
                "symbol": parsed["symbol"],
                "asset_class": "us_equity",
                "qty": parsed["qty"],
                "filled_qty": filled_qty,
                "filled_avg_price": if st.submit_as_pending { Value::Null } else { json!(fill_px) },
                "side": parsed["side"],
                "type": parsed["type"],
                "limit_price": parsed["limit_price"],
                "status": status,
                "filled_at": Utc::now().to_rfc3339()
            })
            .to_string(),
        );
    }
    (404, json!({"message": "not found"}).to_string())
}

fn base_config(qv_url: String, state_dir: &std::path::Path, agent_id: &str, env: ExecutionEnv) -> AgentConfig {
    AgentConfig {
        agent_id: agent_id.to_string(),
        template_slug: "value-core-quant".to_string(),
        adapter: AdapterKind::Deterministic,
        interval_seconds: 60,
        execution_env: env,
        api_base_url: qv_url.clone(),
        mcp_base_url: qv_url,
        alpaca_paper: env == ExecutionEnv::Paper,
        confirm_live_trading: env == ExecutionEnv::Live,
        symbols: vec!["NVDA".to_string()],
        benchmark_symbol: "SPY".to_string(),
        push_telemetry: false,
        commit_intents: true,
        upload_policy: quant_agent::config::UploadPolicy::LocalOnly,
        broker: Some(BrokerKind::Alpaca),
        approval_queue_path: Some(state_dir.join("approvals.json").to_string_lossy().to_string()),
        velocity_ledger_path: Some(state_dir.join("velocity.json").to_string_lossy().to_string()),
        ..AgentConfig::default()
    }
}

fn sample_order(sym: &str, side: OrderSide, qty: &str, limit: &str) -> OrderIntent {
    let lim = fd(limit);
    let (tif, order_class, tp, sl) = if side == OrderSide::Buy {
        let tp = quant_agent::risk::round_limit_price_passive(
            AssetType::Equity,
            sym,
            OrderSide::Sell,
            lim.checked_mul(fd("1.15")).unwrap(),
        )
        .unwrap();
        let sl = quant_agent::risk::round_limit_price_passive(
            AssetType::Equity,
            sym,
            OrderSide::Buy,
            lim.checked_mul(fd("0.90")).unwrap(),
        )
        .unwrap();
        (
            Some("gtc".into()),
            Some(quant_agent::risk::OrderClass::Bracket),
            Some(tp),
            Some(sl),
        )
    } else {
        (Some("day".into()), None, None, None)
    };
    OrderIntent {
        client_order_id: String::new(),
        symbol: sym.into(),
        asset_type: AssetType::Equity,
        side,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(lim),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: tif,
        order_class,
        take_profit_price: tp,
        stop_loss_price: sl,
        stop_loss_limit_price: None,
        rationale: "regression test order".into(),
    }
}

struct FixedOrdersAdapter {
    orders: Vec<OrderIntent>,
    conviction: i32,
    on_decide: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[async_trait]
impl DecisionAdapter for FixedOrdersAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        if let Some(ref cb) = self.on_decide {
            cb();
        }
        let mut cited = BTreeMap::new();
        let mut reviewed = Vec::new();
        for (sym, pack) in &ctx.ground_truth {
            if let Some(px) = pack.spot_fixed() {
                let f = px.to_f64();
                cited.insert(format!("{sym}.spot_price"), f);
                cited.insert(format!("{sym}.roic_5y_median"), 28.4);
                reviewed.push(AutoTradeReviewedInvestmentProto {
                    symbol: sym.clone(),
                    conviction: self.conviction,
                    spot_price: Some(f),
                    ..Default::default()
                });
            }
        }
        Ok(AdapterDecision {
            order_adjustments: Vec::new(),
            orders: self.orders.clone(),
            run_analysis: AutoTradeRunAnalysisProto {
                schema_version: 1,
                run_id: ctx.run_id.clone(),
                portfolio_id: ctx.agent_id.clone(),
                decision_mode: "fixed_orders_test".into(),
                reviewed_investments: reviewed,
                ..Default::default()
            },
            cited_metrics: cited,
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
        })
    }

    fn name(&self) -> &'static str {
        "fixed_orders_test"
    }
}

#[tokio::test]
async fn p0_1_cross_env_cross_agent_and_broker_mismatch_hard_rejected() {
    let qv = MockQvServer::start(QvMockState::default()).await;
    let alpaca_live = MockAlpaca::start(AlpacaMockState::default()).await;
    let alpaca_paper = MockAlpaca::start(AlpacaMockState::default()).await;
    let dir = test_artifact_dir();

    // Default paths are isolated per (agent_id, execution_env) when no custom path is set.
    let mut cfg_a_paper = AgentConfig {
        agent_id: "bot-alpha".into(),
        execution_env: ExecutionEnv::Paper,
        ..AgentConfig::default()
    };
    let cfg_a_live = AgentConfig {
        agent_id: "bot-alpha".into(),
        execution_env: ExecutionEnv::Live,
        ..AgentConfig::default()
    };
    let cfg_b_paper = AgentConfig {
        agent_id: "bot-beta".into(),
        execution_env: ExecutionEnv::Paper,
        ..AgentConfig::default()
    };
    assert_ne!(
        resolve_approval_queue_path(&cfg_a_paper),
        resolve_approval_queue_path(&cfg_a_live)
    );
    assert_ne!(
        resolve_approval_queue_path(&cfg_a_paper),
        resolve_approval_queue_path(&cfg_b_paper)
    );
    if std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH").is_err() {
        assert_ne!(
            resolve_velocity_ledger_path(&cfg_a_paper),
            resolve_velocity_ledger_path(&cfg_a_live)
        );
    }

    // Shared custom queue file: enqueue a PAPER record for bot-alpha
    let shared_q = dir.join("shared_approvals.json");
    cfg_a_paper.approval_queue_path = Some(shared_q.to_string_lossy().to_string());
    let queue = ApprovalQueue::new(&shared_q);
    let now = Utc::now();
    let paper_rec = queue
        .enqueue(
            "bot-alpha",
            ExecutionEnv::Paper,
            sample_order("NVDA", OrderSide::Buy, "5", "125"),
            fd("125"),
            fd("625"),
            vec!["review".into()],
            "paper intent".into(),
            900,
            now,
        )
        .unwrap();

    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let broker_live = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_live.base_url(),
        true,
    )
    .unwrap();
    let broker_paper = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_paper.base_url(),
        false,
    )
    .unwrap();

    // 1. Cross-env: LIVE config + LIVE broker + --confirm-live on a PAPER record MUST fail!
    let mut live_cfg = base_config(qv.base_url(), &dir, "bot-alpha", ExecutionEnv::Live);
    live_cfg.approval_queue_path = Some(shared_q.to_string_lossy().to_string());
    let res_env = queue
        .approve_and_execute(
            &paper_rec.intent_id,
            &paper_rec.intent_sha256,
            true,
            &live_cfg,
            &client,
            &broker_live,
            &RiskPolicy::default(),
            now,
        )
        .await;
    assert!(matches!(res_env, Err(ApprovalError::ScopeMismatch(_))));
    assert!(alpaca_live.order_posts().is_empty());

    // 2. Cross-agent: bot-beta config on bot-alpha record MUST fail!
    let mut beta_cfg = base_config(qv.base_url(), &dir, "bot-beta", ExecutionEnv::Paper);
    beta_cfg.approval_queue_path = Some(shared_q.to_string_lossy().to_string());
    let res_agent = queue
        .approve_and_execute(
            &paper_rec.intent_id,
            &paper_rec.intent_sha256,
            false,
            &beta_cfg,
            &client,
            &broker_paper,
            &RiskPolicy::default(),
            now,
        )
        .await;
    assert!(matches!(res_agent, Err(ApprovalError::ScopeMismatch(_))));

    // 3. Broker mismatch: PAPER config + LIVE broker on PAPER record MUST fail!
    let mut alpha_paper_cfg = base_config(qv.base_url(), &dir, "bot-alpha", ExecutionEnv::Paper);
    alpha_paper_cfg.approval_queue_path = Some(shared_q.to_string_lossy().to_string());
    let res_brk = queue
        .approve_and_execute(
            &paper_rec.intent_id,
            &paper_rec.intent_sha256,
            true,
            &alpha_paper_cfg,
            &client,
            &broker_live,
            &RiskPolicy::default(),
            now,
        )
        .await;
    assert!(matches!(res_brk, Err(ApprovalError::ScopeMismatch(_))));
    assert!(alpaca_live.order_posts().is_empty());
    assert!(alpaca_paper.order_posts().is_empty());

    // 4. Stage A re-run passes real broker.is_live() (a LIVE record with Paper broker fails)
    let live_rec = queue
        .enqueue(
            "bot-alpha",
            ExecutionEnv::Live,
            sample_order("NVDA", OrderSide::Buy, "5", "125"),
            fd("125"),
            fd("625"),
            vec!["review".into()],
            "live intent".into(),
            900,
            now,
        )
        .unwrap();
    let res_live_brk = queue
        .approve_and_execute(
            &live_rec.intent_id,
            &live_rec.intent_sha256,
            true,
            &live_cfg,
            &client,
            &broker_paper,
            &RiskPolicy::default(),
            now,
        )
        .await;
    assert!(matches!(res_live_brk, Err(ApprovalError::ScopeMismatch(_))));
}

#[tokio::test]
async fn p0_2_velocity_ledger_corrupt_and_unwritable_fail_closed_engine_and_approvals() {
    let qv = MockQvServer::start(QvMockState::default()).await;
    let alpaca = MockAlpaca::start(AlpacaMockState::default()).await;
    let dir = test_artifact_dir();

    // 1. Corrupt ledger in engine (LIVE / velocity budget configured) -> VELOCITY_LEDGER_IO_ERROR, 0 submits
    let mut cfg = base_config(qv.base_url(), &dir, "ag-ledger-corrupt", ExecutionEnv::Live);
    let ledger_path = dir.join("velocity.json");
    fs::write(&ledger_path, "{ bad json").unwrap();
    cfg.permission_policy = Some(PermissionPolicyConfig {
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Full,
            confirm_full_turbo: true,
            execution_mode: PermissionAction::AlwaysAllow,
            max_daily_notional_usd: Some(fd("10000")),
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        true,
    )
    .unwrap();
    let adapter = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Buy, "5", "125")],
        conviction: 90,
        on_decide: None,
    };
    let live_opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live: true,
    };
    let s_corrupt = run_once_cycle(&cfg, &client, &broker, &adapter, live_opts)
        .await
        .unwrap();
    assert_eq!(s_corrupt.orders_approved, 0);
    assert!(alpaca.order_posts().is_empty());
    assert!(s_corrupt
        .orders_rejected
        .iter()
        .any(|r| r.code == "VELOCITY_LEDGER_IO_ERROR"));

    // 2. Unwritable ledger path (parent is a regular file!) -> fails closed BEFORE submit_order
    let blocker = dir.join("not_a_dir");
    fs::write(&blocker, "file").unwrap();
    let unwritable = blocker.join("velocity.json");
    cfg.velocity_ledger_path = Some(unwritable.to_string_lossy().to_string());
    let s_unw = run_once_cycle(&cfg, &client, &broker, &adapter, live_opts)
        .await
        .unwrap();
    assert_eq!(s_unw.orders_approved, 0);
    assert!(alpaca.order_posts().is_empty());
    assert!(s_unw
        .orders_rejected
        .iter()
        .any(|r| r.code == "VELOCITY_LEDGER_IO_ERROR"));

    // 3. Approval executor: corrupt ledger fails closed with VelocityLedgerIo AND reverts claim to Pending!
    let good_ledger = dir.join("appr_vel.json");
    fs::write(&good_ledger, "{ corrupt").unwrap();
    let mut appr_cfg = base_config(qv.base_url(), &dir, "ag-appr-corrupt", ExecutionEnv::Live);
    appr_cfg.velocity_ledger_path = Some(good_ledger.to_string_lossy().to_string());
    let q = ApprovalQueue::from_config(&appr_cfg);
    let now = Utc::now();
    let rec = q
        .enqueue(
            "ag-appr-corrupt",
            ExecutionEnv::Live,
            sample_order("NVDA", OrderSide::Buy, "5", "125"),
            fd("125"),
            fd("625"),
            vec!["r".into()],
            "test".into(),
            900,
            now,
        )
        .unwrap();
    let err = q
        .approve_and_execute(
            &rec.intent_id,
            &rec.intent_sha256,
            true,
            &appr_cfg,
            &client,
            &broker,
            &RiskPolicy::default(),
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ApprovalError::VelocityLedgerIo(_)));
    assert!(alpaca.order_posts().is_empty());
    // Revert-to-Pending on pre-submit write failure (test with missing file -> unwritable parent)
    fs::remove_file(&good_ledger).unwrap();
    appr_cfg.velocity_ledger_path = Some(unwritable.to_string_lossy().to_string());
    let err2 = q
        .approve_and_execute(
            &rec.intent_id,
            &rec.intent_sha256,
            true,
            &appr_cfg,
            &client,
            &broker,
            &RiskPolicy::default(),
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, ApprovalError::VelocityLedgerIo(_)));
    let after = q.list(now).unwrap();
    assert_eq!(after[0].status, PendingApprovalStatus::Pending);

    // 4. Pre-submit ledger entry is removed on definitive HTTP 422 broker rejection, but
    //    preserved on ambiguous HTTP 503 failure.
    let clean_ledger = dir.join("clean_vel.json");
    cfg.velocity_ledger_path = Some(clean_ledger.to_string_lossy().to_string());
    alpaca.state.lock().unwrap().reject_post_status = Some(422);
    let _ = run_once_cycle(&cfg, &client, &broker, &adapter, live_opts)
        .await
        .unwrap();
    assert!(
        VelocityLedger::new(&clean_ledger)
            .load_entries()
            .unwrap()
            .is_empty(),
        "definitive 422 rejection should roll back pre-persisted velocity entry"
    );
}

#[tokio::test]
async fn p1_2_pre_submit_kill_switch_and_turbo_revoke_block_after_llm_turn() {
    let qv = MockQvServer::start(QvMockState::default()).await;
    let alpaca = MockAlpaca::start(AlpacaMockState::default()).await;
    let dir = test_artifact_dir();

    // 1. Kill switch created DURING adapter turn (not present before Turn 0!)
    let ks_file = dir.join("ks_mid_turn");
    let mut cfg = base_config(qv.base_url(), &dir, "ag-ks-mid", ExecutionEnv::Paper);
    cfg.kill_switch_file = Some(ks_file.to_string_lossy().to_string());
    let ks_clone = ks_file.clone();
    let adapter_ks = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Buy, "5", "125")],
        conviction: 90,
        on_decide: Some(Arc::new(move || {
            fs::write(&ks_clone, "engaged mid-turn").unwrap();
        })),
    };
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let s_ks = run_once_cycle(&cfg, &client, &broker, &adapter_ks, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s_ks.orders_approved, 0);
    assert!(alpaca.order_posts().is_empty());
    assert!(s_ks.orders_rejected.iter().any(|r| r.code == "KILL_SWITCH_ACTIVE"));

    // 2. Turbo revoke sentinel created DURING commit_intent (after Stage B granted Turbo!)
    let rev_file = dir.join("turbo_revoked_mid");
    let rev_clone = rev_file.clone();
    let qv_st = QvMockState {
        custom_handler: Some(Arc::new(move |req| {
            if req.method == "POST" && req.path.ends_with("/telemetry/intents/commit") {
                fs::write(&rev_clone, "revoked after stage B").unwrap();
            }
            None
        })),
        ..Default::default()
    };
    let qv_hook = MockQvServer::start(qv_st).await;
    let mut cfg_tr = base_config(qv_hook.base_url(), &dir, "ag-tr-mid", ExecutionEnv::Live);
    cfg_tr.push_telemetry = true;
    cfg_tr.turbo_revoke_file = Some(rev_file.to_string_lossy().to_string());
    cfg_tr.permission_policy = Some(PermissionPolicyConfig {
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Full,
            confirm_full_turbo: true,
            execution_mode: PermissionAction::AlwaysAllow,
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    let live_broker = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        true,
    )
    .unwrap();
    let client_hook = QuantVibeClient::new(qv_hook.base_url(), Some("qv_test".into())).unwrap();
    let adapter_plain = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Buy, "5", "125")],
        conviction: 90,
        on_decide: None,
    };
    let s_tr = run_once_cycle(
        &cfg_tr,
        &client_hook,
        &live_broker,
        &adapter_plain,
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_tr.orders_approved, 0);
    assert!(alpaca.order_posts().is_empty());
    assert!(s_tr
        .orders_rejected
        .iter()
        .any(|r| r.code == "TURBO_REVOKED_BEFORE_SUBMIT"));
}

#[tokio::test]
async fn p1_3_stage_b_batch_pro_forma_sell_smurfing_blocks_second_short() {
    let qv = MockQvServer::start(QvMockState::default()).await;
    let nvda_pos = json!({
        "symbol": "NVDA",
        "asset_class": "us_equity",
        "qty": "10",
        "avg_entry_price": "100.00",
        "current_price": "125.00",
        "market_value": "1250.00",
        "unrealized_pl": "250.00"
    });
    let alpaca_no_open = MockAlpaca::start(AlpacaMockState {
        positions: vec![nvda_pos.clone()],
        ..AlpacaMockState::default()
    })
    .await;
    let alpaca_with_working_sell = MockAlpaca::start(AlpacaMockState {
        positions: vec![nvda_pos],
        open_orders: vec![json!({
            "id": "alp-open-sell-1",
            "client_order_id": "desk-working-sell-1",
            "symbol": "NVDA",
            "asset_class": "us_equity",
            "side": "sell",
            "type": "limit",
            "qty": "10",
            "filled_qty": "0",
            "limit_price": "126.00",
            "status": "new"
        })],
        ..AlpacaMockState::default()
    })
    .await;
    let dir = test_artifact_dir();

    let mut cfg = base_config(qv.base_url(), &dir, "ag-smurf-sell", ExecutionEnv::Live);
    // Allow protective exits + allow Stage A shorting, but Stage B DENYs SHORT orders!
    cfg.risk_overrides.allow_short = Some(true);
    cfg.permission_policy = Some(PermissionPolicyConfig {
        risk_reducing_policy: RiskReducingPolicy {
            auto_allow_protective_exits: true,
            ..RiskReducingPolicy::default()
        },
        rules: vec![PermissionRule {
            id: "deny-shorts".into(),
            action: PermissionAction::Deny,
            sides: vec![PermissionSide::Short],
            ..PermissionRule::default()
        }],
        ..PermissionPolicyConfig::default()
    });
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let sell_adapter = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Sell, "10", "125")],
        conviction: 90,
        on_decide: None,
    };

    // 1. Without a working open SELL order, SELL 10 against held 10 is RiskReducing -> allowed.
    let broker_clean = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_no_open.base_url(),
        true,
    )
    .unwrap();
    let s_clean = run_once_cycle(
        &cfg,
        &client,
        &broker_clean,
        &sell_adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_clean.orders_approved, 1, "1st SELL 10 (RiskReducing) allowed");
    assert_eq!(alpaca_no_open.order_posts().len(), 1);

    // 2. With an existing working open SELL 10 order on broker, ProFormaBook nets held inventory
    //    down to 0 so the new SELL 10 is classified SHORT (RiskIncreasing) and DENIED!
    let broker_working = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_with_working_sell.base_url(),
        true,
    )
    .unwrap();
    let s_working = run_once_cycle(
        &cfg,
        &client,
        &broker_working,
        &sell_adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        s_working.orders_approved, 0,
        "working open SELL 10 must consume pro-forma long inventory"
    );
    assert_eq!(alpaca_with_working_sell.order_posts().len(), 0);
    assert!(
        s_working
            .orders_rejected
            .iter()
            .any(|r| r.code == "PERMISSION_DENIED"),
        "new SELL 10 after working open SELL 10 must be classified SHORT (RiskIncreasing) and denied"
    );

    // 3. ProFormaBook intra-batch tracking also nets sequential orders inside one batch.
    let snap = broker_clean.get_account_snapshot().await.unwrap();
    let mut batch_book = ProFormaBook::new(&snap.positions, &[], Some("ag-smurf-sell-"));
    let first_sell = sample_order("NVDA", OrderSide::Sell, "10", "125");
    let second_sell = sample_order("NVDA", OrderSide::Sell, "10", "125");
    assert_eq!(
        batch_book.classify(&first_sell),
        (PermissionSide::Sell, PermissionRiskEffect::RiskReducing)
    );
    batch_book.commit(&first_sell);
    assert_eq!(
        batch_book.classify(&second_sell),
        (PermissionSide::Short, PermissionRiskEffect::RiskIncreasing)
    );
}

#[tokio::test]
async fn p1_4_p1_5_approve_rechecks_real_side_sector_velocity_locks_and_shared_ledger() {
    let qv = MockQvServer::start(QvMockState::default()).await;
    let alpaca = MockAlpaca::start(AlpacaMockState {
        post_delay_ms: 150,
        ..AlpacaMockState::default()
    })
    .await;
    let dir = test_artifact_dir();

    // Only approval_queue_path set (no velocity_ledger_path) -> engine & approvals MUST share the exact same ledger!
    let mut cfg = base_config(qv.base_url(), &dir, "ag-appr-real", ExecutionEnv::Paper);
    cfg.velocity_ledger_path = None;
    let queue = ApprovalQueue::from_config(&cfg);
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let now = Utc::now();

    // 1. Short-sell record: tightening policy with DENY on SHORT blocks approval (previously hard-coded Buy!)
    let short_rec = queue
        .enqueue(
            "ag-appr-real",
            ExecutionEnv::Paper,
            sample_order("NVDA", OrderSide::Sell, "5", "125"),
            fd("125"),
            fd("625"),
            vec!["r".into()],
            "short sell".into(),
            900,
            now,
        )
        .unwrap();
    cfg.permission_policy = Some(PermissionPolicyConfig {
        rules: vec![PermissionRule {
            id: "deny-short".into(),
            action: PermissionAction::Deny,
            sides: vec![PermissionSide::Short],
            ..PermissionRule::default()
        }],
        ..PermissionPolicyConfig::default()
    });
    let r_short = queue
        .approve_and_execute(
            &short_rec.intent_id,
            &short_rec.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &RiskPolicy {
                allow_short: true,
                ..RiskPolicy::default()
            },
            now,
        )
        .await;
    assert!(matches!(
        r_short,
        Err(ApprovalError::StageARejected { ref code, .. }) if code == "POLICY_TIGHTENED_TO_DENY"
    ));

    // 2. Sector DENY rule blocks approval using real desk-card sector ("Technology")
    let buy_rec = queue
        .enqueue(
            "ag-appr-real",
            ExecutionEnv::Paper,
            sample_order("NVDA", OrderSide::Buy, "5", "125"),
            fd("125"),
            fd("625"),
            vec!["r".into()],
            "buy nvda".into(),
            900,
            now,
        )
        .unwrap();
    cfg.permission_policy = Some(PermissionPolicyConfig {
        rules: vec![PermissionRule {
            id: "deny-tech".into(),
            action: PermissionAction::Deny,
            sectors: vec!["Technology".into()],
            ..PermissionRule::default()
        }],
        ..PermissionPolicyConfig::default()
    });
    let r_sec = queue
        .approve_and_execute(
            &buy_rec.intent_id,
            &buy_rec.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &RiskPolicy::default(),
            now,
        )
        .await;
    assert!(matches!(
        r_sec,
        Err(ApprovalError::StageARejected { ref code, .. }) if code == "POLICY_TIGHTENED_TO_DENY"
    ));

    // 3. Concurrent double-approve on the same record: advisory CAS lock allows ONLY ONE submit!
    cfg.permission_policy = Some(PermissionPolicyConfig::default());
    let rp = RiskPolicy::default();
    let (r1, r2) = tokio::join!(
        queue.approve_and_execute(
            &buy_rec.intent_id,
            &buy_rec.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &rp,
            now,
        ),
        queue.approve_and_execute(
            &buy_rec.intent_id,
            &buy_rec.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &rp,
            now,
        )
    );
    assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
    assert!(matches!(
        r1.err().or_else(|| r2.err()),
        Some(ApprovalError::NotPending { .. })
    ));
    assert_eq!(alpaca.order_posts().len(), 1);

    // 4. Shared velocity ledger path: the approved $625 fill MUST now be visible to the engine's
    //    rolling 24h velocity budget ($650 cap -> another $625 BUY breaches and escalates/denies)!
    cfg.permission_policy = Some(PermissionPolicyConfig {
        default_action: Some(PermissionAction::AlwaysAllow),
        velocity_budgets: vec![RollingVelocityBudget {
            window_seconds: 86_400,
            max_auto_notional_usd: Some(fd("650")),
            max_auto_equity_pct: None,
            max_auto_orders: None,
            max_symbol_notional_usd: None,
            on_exceed: PermissionAction::Deny,
            risk_reducing_exempt: true,
        }],
        ..PermissionPolicyConfig::default()
    });
    let adapter = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Buy, "5", "125")],
        conviction: 90,
        on_decide: None,
    };
    let s_vel = run_once_cycle(&cfg, &client, &broker, &adapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s_vel.orders_approved, 0);
    assert!(s_vel
        .orders_rejected
        .iter()
        .any(|r| r.code == "PERMISSION_DENIED"));
}

#[tokio::test]
async fn p1_6_p1_10_resilient_telemetry_persistent_fill_sync_and_pending_order_reveal() {
    let dir = test_artifact_dir();
    let mut qv_st = QvMockState::default();
    qv_st
        .unverifiable_fill_ids
        .insert("alpaca-old-bad-422".to_string());
    let qv = MockQvServer::start(qv_st).await;

    // Cycle 1: submit a resting LIMIT order (Pending) -> persists commit+nonce locally
    let alpaca = MockAlpaca::start(AlpacaMockState {
        submit_as_pending: true,
        closed_orders: vec![json!({
            "id": "old-bad-422",
            "client_order_id": format!("{}old-bad", agent_order_id_prefix("ag-pending-reveal")),
            "symbol": "NVDA",
            "asset_class": "us_equity",
            "qty": "1",
            "filled_qty": "1",
            "filled_avg_price": "10.00",
            "side": "buy",
            "type": "limit",
            "status": "filled",
            "filled_at": "2025-01-01T15:00:00Z"
        })],
        ..AlpacaMockState::default()
    })
    .await;

    let mut cfg = base_config(qv.base_url(), &dir, "ag-pending-reveal", ExecutionEnv::Paper);
    cfg.push_telemetry = true;
    cfg.commit_intents = true;
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_key".into())).unwrap();
    let broker1 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let adapter = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Buy, "4", "125")],
        conviction: 90,
        on_decide: None,
    };

    let s1 = run_once_cycle(&cfg, &client, &broker1, &adapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s1.orders_pending, 1);
    assert_eq!(s1.intent_commit_ids.len(), 1);
    let commit_id = s1.intent_commit_ids[0].clone();

    // Verify commit_intent ran BEFORE delayed fill sync!
    let reqs1 = qv.recorded();
    let commit_pos = reqs1
        .iter()
        .position(|r| r.path.ends_with("/telemetry/intents/commit"))
        .unwrap();
    let sync_pos = reqs1
        .iter()
        .position(|r| r.path.ends_with("/telemetry/fills"))
        .unwrap();
    assert!(
        commit_pos < sync_pos,
        "commit_intent MUST execute BEFORE delayed historical fill sync"
    );

    // Inspect persisted runtime state: pending_orders stores commit_id + nonce, and old-bad-422
    // was marked permanently unverifiable!
    let st = RuntimeStateStore::from_config(&cfg).load().unwrap();
    assert!(st.pending_orders.contains_key("alp-ord-0001"));
    assert!(st
        .unverifiable_fill_ids
        .contains(&"alpaca-old-bad-422".to_string()));
    let saved_nonce = st.pending_orders["alp-ord-0001"]
        .intent_reveal_nonce
        .clone();
    assert_eq!(
        st.pending_orders["alp-ord-0001"].intent_commit_id,
        commit_id
    );

    // Cycle 2 (fresh broker instance simulating restart!):
    // The resting order filled cleanly -> delayed fill sync MUST attach the exact saved
    // (intent_commit_id, intent_reveal_nonce), AND old-bad-422 MUST NOT be re-pushed!
    let req_count_before_c2 = qv.recorded().len();
    {
        let mut ast = alpaca.state.lock().unwrap();
        ast.closed_orders.push(json!({
            "id": "alp-ord-0001",
            "client_order_id": format!("{}ord1", agent_order_id_prefix("ag-pending-reveal")),
            "symbol": "NVDA",
            "asset_class": "us_equity",
            "qty": "4",
            "filled_qty": "4",
            "filled_avg_price": "125.00",
            "side": "buy",
            "type": "limit",
            "status": "filled",
            "filled_at": Utc::now().to_rfc3339()
        }));
    }
    let broker2 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let stand_pat = FixedOrdersAdapter {
        orders: vec![],
        conviction: 50,
        on_decide: None,
    };
    let s2 = run_once_cycle(&cfg, &client, &broker2, &stand_pat, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s2.delayed_fills_synced, 1);
    let fill_posts_c2: Vec<Req> = qv.recorded()[req_count_before_c2..]
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .cloned()
        .collect();
    assert_eq!(fill_posts_c2.len(), 1);
    let body2: Value = serde_json::from_str(&fill_posts_c2[0].body).unwrap();
    let pushed_fills = body2["fills"].as_array().unwrap();
    assert_eq!(pushed_fills.len(), 1, "old-bad-422 must not be retried");
    assert_eq!(pushed_fills[0]["client_fill_id"], "alpaca-alp-ord-0001");
    assert_eq!(pushed_fills[0]["intent_commit_id"], commit_id);
    assert_eq!(pushed_fills[0]["intent_reveal_nonce"], saved_nonce);

    // Cycle 3: post-execution telemetry failures (500 on fills, snapshots, runs, commits) MUST NOT
    // abort the cycle or lose executed fills!
    {
        let mut qst = qv.state.lock().unwrap();
        qst.fail_endpoints.insert("/telemetry/intents/commit".into(), 500);
        qst.fail_endpoints.insert("/telemetry/fills".into(), 500);
        qst.fail_endpoints.insert("/telemetry/snapshots".into(), 500);
        qst.fail_endpoints.insert("/telemetry/runs".into(), 500);
    }
    alpaca.state.lock().unwrap().submit_as_pending = false;
    let fast_client = QuantVibeClient::new(qv.base_url(), Some("qv_test_key".into()))
        .unwrap()
        .with_retry_config(0, 1);
    let s3 = run_once_cycle(&cfg, &fast_client, &broker2, &adapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s3.fills_executed.len(), 1);
    assert!(!s3.telemetry_errors.is_empty());
}

#[tokio::test]
async fn p1_7_remote_custom_template_wrapper_latest_and_canonical_sha_e2e() {
    let dir = test_artifact_dir();
    let prompt_latest = "---\nslug: my-custom-strategy\nname: Custom Remote\nsummary: Test\ncategory: value\nversion: 2.0.0\nrecommended_adapter: deterministic\n---\n# Custom v2\nRemote body.\n";
    let risk_val = json!({"allow_options": false, "max_orders_per_cycle": 3});
    let tools_val = json!(["get_live_quotes", "get_desk_card"]);
    let params_val = json!({"lookback": 30});
    let sha_latest = compute_template_content_sha256(
        prompt_latest,
        Some(&risk_val),
        Some(&tools_val),
        Some(&params_val),
    );

    let mut qv_st = QvMockState::default();
    qv_st.custom_templates.insert(
        "my-custom-strategy".into(),
        json!({
            "template": {
                "template_id": "tpl_my_custom",
                "slug": "my-custom-strategy",
                "name": "Custom Remote",
                "summary": "Test",
                "category": "value",
                "latest_version": "2.0.0",
                "latest_content_sha256": sha_latest,
            },
            "versions": [
                {
                    "template_id": "tpl_my_custom",
                    "version": "1.0.0",
                    "content_sha256": "0000",
                    "system_prompt_md": "# Old v1",
                    "created_at_utc": "2026-01-01T00:00:00Z"
                },
                {
                    "template_id": "tpl_my_custom",
                    "version": "2.0.0",
                    "content_sha256": sha_latest,
                    "system_prompt_md": prompt_latest,
                    "risk_profile": risk_val,
                    "required_mcp_tools": tools_val,
                    "params_schema": params_val,
                    "created_at_utc": "2026-02-01T00:00:00Z"
                }
            ],
            "latest": {
                "template_id": "tpl_my_custom",
                "version": "2.0.0",
                "content_sha256": sha_latest,
                "system_prompt_md": prompt_latest,
                "risk_profile": risk_val,
                "required_mcp_tools": tools_val,
                "params_schema": params_val,
                "created_at_utc": "2026-02-01T00:00:00Z"
            }
        }),
    );
    let qv = MockQvServer::start(qv_st).await;
    let mut cfg = base_config(qv.base_url(), &dir, "ag-custom-tpl", ExecutionEnv::Paper);
    cfg.template_slug = "my-custom-strategy".into();
    cfg.broker = Some(BrokerKind::PaperSim);
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();

    let resolved = resolve_template(&cfg, &client).await.unwrap();
    assert_eq!(resolved.slug, "my-custom-strategy");
    assert_eq!(resolved.version, "2.0.0");
    assert_eq!(resolved.content_sha256, sha_latest);
    assert!(resolved.body_markdown.contains("Custom v2"));
}

#[tokio::test]
async fn p1_8_live_quotes_trigger_stale_crossed_and_spread_gates_in_stage_a() {
    let dir = test_artifact_dir();
    let qv = MockQvServer::start(QvMockState::default()).await;
    let alpaca = MockAlpaca::start(AlpacaMockState {
        latest_quotes: Some(json!({
            "quotes": {
                "NVDA": {
                    "bp": 130.0,
                    "ap": 120.0,
                    "t": Utc::now().to_rfc3339()
                },
                "MSFT": {
                    "bp": 100.0,
                    "ap": 150.0,
                    "t": Utc::now().to_rfc3339()
                },
                "MRNA": {
                    "bp": 59.9,
                    "ap": 60.1,
                    "t": (Utc::now() - ChronoDuration::hours(2)).to_rfc3339()
                }
            }
        })),
        ..AlpacaMockState::default()
    })
    .await;

    let mut cfg = base_config(qv.base_url(), &dir, "ag-quotes-gate", ExecutionEnv::Paper);
    cfg.symbols = vec!["NVDA".into(), "MSFT".into(), "MRNA".into()];
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let adapter = FixedOrdersAdapter {
        orders: vec![
            sample_order("NVDA", OrderSide::Buy, "5", "125"),
            sample_order("MSFT", OrderSide::Buy, "2", "125"),
            sample_order("MRNA", OrderSide::Buy, "5", "60"),
        ],
        conviction: 90,
        on_decide: None,
    };

    let s = run_once_cycle(&cfg, &client, &broker, &adapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s.orders_approved, 0);
    assert!(alpaca.order_posts().is_empty());
    let codes: Vec<&str> = s.orders_rejected.iter().map(|r| r.code.as_str()).collect();
    assert!(codes.contains(&"CROSSED_QUOTE"), "{codes:?}");
    assert!(codes.contains(&"EXCESSIVE_QUOTE_SPREAD"), "{codes:?}");
    assert!(codes.contains(&"STALE_QUOTE"), "{codes:?}");
}

#[tokio::test]
async fn p2_retry_unseen_symbol_null_spot_and_persistent_streak_auto_demote() {
    let dir = test_artifact_dir();

    // 1. Null spot_price for NVDA parses cleanly, fails NVDA closed while trading MSFT!
    let mut qv_st = QvMockState::default();
    qv_st.null_spot_symbols.insert("NVDA".into());
    // When NVDA also lacks a fallback quote, Stage A rejects NVDA cleanly while MSFT trades.
    qv_st.quotes_override = Some(json!({
        "quotes": {
            "MSFT": {"price": 400.0}
        }
    }));
    let qv = MockQvServer::start(qv_st).await;
    let alpaca = MockAlpaca::start(AlpacaMockState::default()).await;
    let mut cfg = base_config(qv.base_url(), &dir, "ag-p2-null-spot", ExecutionEnv::Paper);
    cfg.symbols = vec!["NVDA".into(), "MSFT".into()];
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let adapter_null = FixedOrdersAdapter {
        orders: vec![
            sample_order("NVDA", OrderSide::Buy, "5", "125"),
            sample_order("MSFT", OrderSide::Buy, "2", "400"),
        ],
        conviction: 90,
        on_decide: None,
    };
    let s_null = run_once_cycle(&cfg, &client, &broker, &adapter_null, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s_null.orders_approved, 1, "MSFT should still trade cleanly");
    assert_eq!(s_null.fills_executed[0].symbol, "MSFT");
    assert!(s_null
        .orders_rejected
        .iter()
        .any(|r| r.order.symbol == "NVDA" && r.code == "MISSING_SPOT_PRICE"));

    // Even if `/quotes` returns a spot price for NVDA while GroundTruthPack has `spot_price: null`,
    // Dexter MUST fail closed on trading NVDA instead of trusting ungrounded quotes.
    {
        let mut st = qv.state.lock().unwrap();
        st.quotes_override = None;
    }
    let adapter_nvda_only = FixedOrdersAdapter {
        orders: vec![sample_order("NVDA", OrderSide::Buy, "5", "125")],
        conviction: 90,
        on_decide: None,
    };
    let s_null_dexter = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter_nvda_only,
        CycleOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(s_null_dexter.orders_approved, 0);
    assert!(s_null_dexter
        .orders_rejected
        .iter()
        .any(|r| r.order.symbol == "NVDA" && r.code == "DEXTER_GROUNDING_FAILED"));

    // Restore NVDA spot_price on the mock server before the retry & streak subcases.
    {
        let mut st = qv.state.lock().unwrap();
        st.null_spot_symbols.clear();
    }

    // 2. Adaptation retry introducing a brand-new symbol clamps its conviction to 0 (cannot
    //    bypass AGENT_DECIDES threshold by swapping to an unseen ticker on retry!)
    struct SwapSymbolOnRetryAdapter(AtomicUsize);
    #[async_trait]
    impl DecisionAdapter for SwapSymbolOnRetryAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let turn = self.0.fetch_add(1, Ordering::SeqCst);
            let (sym, qty, px) = if turn == 0 {
                ("NVDA", "25", "125") // exceeds $1,000 cap -> adaptable feedback
            } else {
                ("MSFT", "2", "400") // swapped unseen symbol with inflated conviction 99!
            };
            let gt_px = if sym == "NVDA" { 125.0 } else { 400.0 };
            let mut cited = BTreeMap::new();
            cited.insert(format!("{sym}.spot_price"), gt_px);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![sample_order(sym, OrderSide::Buy, qty, px)],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "swap_retry_test".into(),
                    reviewed_investments: vec![AutoTradeReviewedInvestmentProto {
                        symbol: sym.into(),
                        conviction: 99,
                        spot_price: Some(gt_px),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "swap_retry_test"
        }
    }
    let mut cfg_swap = base_config(qv.base_url(), &dir, "ag-swap-clamp", ExecutionEnv::Live);
    cfg_swap.symbols = vec!["NVDA".into(), "MSFT".into()];
    cfg_swap.permission_policy = Some(PermissionPolicyConfig {
        max_permission_adapt_retries: 1,
        agent_decides_min_conviction: 70,
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Full,
            confirm_full_turbo: true,
            execution_mode: PermissionAction::AgentDecides,
            max_order_notional_usd: Some(fd("1000")),
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    let live_broker = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        true,
    )
    .unwrap();
    let live_opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live: true,
    };
    let s_swap = run_once_cycle(
        &cfg_swap,
        &client,
        &live_broker,
        &SwapSymbolOnRetryAdapter(AtomicUsize::new(0)),
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_swap.orders_approved, 0);
    assert_eq!(s_swap.orders_pending_approval.len(), 1);
    assert!(s_swap
        .permission_verdicts
        .iter()
        .any(|v| v.explanation.contains("conviction=0")));

    // 3. Persisted consecutive_losses triggers Turbo auto-demote across separate cycles!
    let alpaca_loss = MockAlpaca::start(AlpacaMockState {
        positions: vec![json!({
            "symbol": "MSFT",
            "asset_class": "us_equity",
            "qty": "10",
            "avg_entry_price": "450.00",
            "current_price": "400.00",
            "market_value": "4000.00",
            "unrealized_pl": "-500.00"
        })],
        fill_price_override: Some("400.00".into()),
        ..AlpacaMockState::default()
    })
    .await;
    let loss_broker = AlpacaBroker::new_with_base_url(
        "AKLIVEKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_loss.base_url(),
        true,
    )
    .unwrap();
    let mut cfg_streak = base_config(qv.base_url(), &dir, "ag-streak-demote", ExecutionEnv::Live);
    cfg_streak.symbols = vec!["MSFT".into(), "NVDA".into()];
    cfg_streak.permission_policy = Some(PermissionPolicyConfig {
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Full,
            confirm_full_turbo: true,
            execution_mode: PermissionAction::AlwaysAllow,
            auto_demote_on: AutoDemoteTriggers {
                auto_demote_consecutive_losses: Some(2),
                ..AutoDemoteTriggers::default()
            },
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    let sell_loss = FixedOrdersAdapter {
        orders: vec![sample_order("MSFT", OrderSide::Sell, "2", "400")],
        conviction: 90,
        on_decide: None,
    };
    let buy_after = FixedOrdersAdapter {
        // Use NVDA (a distinct symbol not in MSFT's 30-day IRS wash-sale cooldown) so Stage A
        // passes and Stage B persisted consecutive_losses=2 Turbo auto-demote is exercised!
        orders: vec![sample_order("NVDA", OrderSide::Buy, "1", "125")],
        conviction: 90,
        on_decide: None,
    };
    // Two separate closing sells below avg_entry_price ($450 -> $400) persist consecutive_losses=2
    let _ = run_once_cycle(&cfg_streak, &client, &loss_broker, &sell_loss, live_opts)
        .await
        .unwrap();
    let _ = run_once_cycle(&cfg_streak, &client, &loss_broker, &sell_loss, live_opts)
        .await
        .unwrap();
    let st_after = RuntimeStateStore::from_config(&cfg_streak).load().unwrap();
    assert_eq!(st_after.consecutive_losses, 2);
    // Cycle 3: risk-increasing BUY MUST be auto-demoted by persisted streak -> HUMAN_REVIEW!
    let s_demoted = run_once_cycle(&cfg_streak, &client, &loss_broker, &buy_after, live_opts)
        .await
        .unwrap();
    assert_eq!(s_demoted.orders_approved, 0);
    assert_eq!(s_demoted.orders_pending_approval.len(), 1);
    assert!(s_demoted.permission_verdicts[0].turbo_demoted);
}

#[tokio::test]
async fn delayed_and_immediate_fills_preserve_ai_rationale_with_brk_b_parity_and_ui_history_e2e() {
    use quant_agent::ui_config::UiHistoryStore;
    use quant_agent::wire::AutoTradeReviewedInvestmentProto;

    struct CustomThesisAdapter {
        orders: Vec<OrderIntent>,
        reviewed: Vec<AutoTradeReviewedInvestmentProto>,
    }

    #[async_trait]
    impl DecisionAdapter for CustomThesisAdapter {
        fn name(&self) -> &'static str {
            "custom_thesis_test"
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

    let dir = test_artifact_dir();
    let mut spot_overrides = BTreeMap::new();
    spot_overrides.insert("NVDA".into(), fd("125"));
    spot_overrides.insert("BRK.B".into(), fd("485"));
    spot_overrides.insert("MSFT".into(), fd("400"));

    let qv = MockQvServer::start(QvMockState {
        spot_overrides,
        ..QvMockState::default()
    })
    .await;
    let alpaca = MockAlpaca::start(AlpacaMockState {
        submit_as_pending: false,
        ..AlpacaMockState::default()
    })
    .await;

    let mut cfg = base_config(qv.base_url(), &dir, "ag-rationale-e2e", ExecutionEnv::Paper);
    cfg.symbols = vec!["NVDA".into(), "BRK-B".into(), "MSFT".into()];
    cfg.push_telemetry = true;
    cfg.commit_intents = true;
    cfg.sync_all_account_fills = true;
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_key".into())).unwrap();

    // 1. Immediate fill preserves explicit AI rationale into TelemetryFillProto & UiHistoryStore.
    let broker_imm = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let mut nvda_order = sample_order("NVDA", OrderSide::Buy, "2", "125");
    nvda_order.rationale = "NVDA AI datacenter moat + 28% MOS.".into();
    let imm_adapter = CustomThesisAdapter {
        orders: vec![nvda_order],
        reviewed: vec![AutoTradeReviewedInvestmentProto {
            symbol: "NVDA".into(),
            verdict: "BUY".into(),
            conviction: 90,
            decision_reason: "NVDA fallback thesis".into(),
            ..Default::default()
        }],
    };
    let s_imm = run_once_cycle(
        &cfg,
        &client,
        &broker_imm,
        &imm_adapter,
        CycleOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(s_imm.fills_executed.len(), 1);
    assert_eq!(
        s_imm.fills_executed[0].rationale,
        "NVDA AI datacenter moat + 28% MOS."
    );
    let imm_fill_posts: Vec<Req> = qv
        .recorded()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .collect();
    assert_eq!(imm_fill_posts.len(), 1);
    let imm_body: Value = serde_json::from_str(&imm_fill_posts[0].body).unwrap();
    assert_eq!(
        imm_body["fills"][0]["rationale"],
        "NVDA AI datacenter moat + 28% MOS."
    );
    let ui_after_imm = UiHistoryStore::from_config(&cfg).load();
    assert_eq!(
        ui_after_imm.recent_fills[0].rationale,
        "NVDA AI datacenter moat + 28% MOS."
    );

    // 2. Resting orders: BRK-B (explicit rationale) + MSFT (blank rationale -> falls back to run thesis).
    alpaca.state.lock().unwrap().submit_as_pending = true;
    let mut brk_order = sample_order("BRK-B", OrderSide::Buy, "1", "485");
    brk_order.rationale = "Long-term Berkshire B entry at 22% MOS.".into();
    let mut msft_order = sample_order("MSFT", OrderSide::Buy, "1", "400");
    msft_order.rationale = "   ".into();
    let pending_adapter = CustomThesisAdapter {
        orders: vec![brk_order, msft_order],
        reviewed: vec![
            AutoTradeReviewedInvestmentProto {
                symbol: "BRK.B".into(),
                verdict: "BUY".into(),
                conviction: 88,
                decision_reason: "Fallback Berkshire note".into(),
                ..Default::default()
            },
            AutoTradeReviewedInvestmentProto {
                symbol: "MSFT".into(),
                verdict: "BUY".into(),
                conviction: 85,
                decision_reason: "Azure AI cloud durability + 31% ROIC.".into(),
                ..Default::default()
            },
        ],
    };
    let s_pend = run_once_cycle(
        &cfg,
        &client,
        &broker_imm,
        &pending_adapter,
        CycleOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(s_pend.orders_pending, 2);

    let st = RuntimeStateStore::from_config(&cfg).load().unwrap();
    assert_eq!(
        st.pending_orders["alp-ord-0002"].rationale,
        "Long-term Berkshire B entry at 22% MOS."
    );
    assert_eq!(st.pending_orders["alp-ord-0002"].run_id, s_pend.run_id);
    assert_eq!(
        st.pending_orders["alp-ord-0003"].rationale,
        "Azure AI cloud durability + 31% ROIC."
    );
    assert_eq!(st.pending_orders["alp-ord-0003"].run_id, s_pend.run_id);

    // 3. Cycle 3 (fresh broker instance):
    //    - BRK.B arrives via `/v2/account/activities/FILL` (dotted BRK.B matching dashed BRK-B pending record!)
    //    - MSFT arrives via `/v2/orders?status=closed` (generic "Synced Alpaca LIMIT fill" placeholder!)
    let req_idx_before_sync = qv.recorded().len();
    {
        let mut ast = alpaca.state.lock().unwrap();
        ast.fill_activities.push(json!({
            "id": "act-brk-0002",
            "order_id": "alp-ord-0002",
            "symbol": "BRK.B",
            "side": "buy",
            "qty": "1",
            "price": "485.00",
            "transaction_time": Utc::now().to_rfc3339()
        }));
        ast.closed_orders.push(json!({
            "id": "alp-ord-0003",
            "client_order_id": format!("{}msft3", agent_order_id_prefix("ag-rationale-e2e")),
            "symbol": "MSFT",
            "asset_class": "us_equity",
            "qty": "1",
            "filled_qty": "1",
            "filled_avg_price": "400.00",
            "side": "buy",
            "type": "limit",
            "status": "filled",
            "filled_at": Utc::now().to_rfc3339()
        }));
    }
    let broker_sync = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let stand_pat = FixedOrdersAdapter {
        orders: vec![],
        conviction: 50,
        on_decide: None,
    };
    let s_sync = run_once_cycle(
        &cfg,
        &client,
        &broker_sync,
        &stand_pat,
        CycleOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(s_sync.delayed_fills_synced, 2);

    let sync_fill_posts: Vec<Req> = qv.recorded()[req_idx_before_sync..]
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .cloned()
        .collect();
    assert_eq!(sync_fill_posts.len(), 1);
    let sync_body: Value = serde_json::from_str(&sync_fill_posts[0].body).unwrap();
    let pushed = sync_body["fills"].as_array().unwrap();
    assert_eq!(pushed.len(), 2);

    let brk_pushed = pushed
        .iter()
        .find(|f| f["symbol"] == "BRK.B")
        .expect("BRK.B delayed fill must be pushed");
    assert_eq!(
        brk_pushed["rationale"],
        "Long-term Berkshire B entry at 22% MOS.",
        "BRK.B activity fill must hydrate AI rationale across BRK-B/BRK.B symbol parity"
    );
    let msft_pushed = pushed
        .iter()
        .find(|f| f["symbol"] == "MSFT")
        .expect("MSFT delayed fill must be pushed");
    assert_eq!(
        msft_pushed["rationale"],
        "Azure AI cloud durability + 31% ROIC.",
        "MSFT delayed fill must hydrate fallback run thesis over generic Synced Alpaca placeholder"
    );

    // Local UI fill history must ALSO carry both hydrated rationales!
    let ui_after_sync = UiHistoryStore::from_config(&cfg).load();
    let ui_brk = ui_after_sync
        .recent_fills
        .iter()
        .find(|f| f.symbol == "BRK.B")
        .expect("BRK.B delayed fill must appear in local UI history");
    assert_eq!(
        ui_brk.rationale,
        "Long-term Berkshire B entry at 22% MOS."
    );
    let ui_msft = ui_after_sync
        .recent_fills
        .iter()
        .find(|f| f.symbol == "MSFT")
        .expect("MSFT delayed fill must appear in local UI history");
    assert_eq!(
        ui_msft.rationale,
        "Azure AI cloud durability + 31% ROIC."
    );
}

#[tokio::test]
async fn multi_partial_fill_no_telemetry_idempotency_and_stage_b_approval_rationale_e2e() {
    use quant_agent::approvals::ApprovalQueue;
    use quant_agent::risk::RiskPolicy;
    use quant_agent::templates::get_bundled_template;
    use quant_agent::ui_config::UiHistoryStore;
    use quant_agent::wire::AutoTradeReviewedInvestmentProto;

    struct ScriptedThesisAdapter {
        orders: Vec<OrderIntent>,
        reviewed: Vec<AutoTradeReviewedInvestmentProto>,
        on_decide: Option<Box<dyn Fn() + Send + Sync>>,
    }

    #[async_trait]
    impl DecisionAdapter for ScriptedThesisAdapter {
        fn name(&self) -> &'static str {
            "scripted_thesis_test"
        }

        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            if let Some(ref cb) = self.on_decide {
                cb();
            }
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

    // -----------------------------------------------------------------------
    // Part 1: Multi-cycle partial fills of one resting BRK-B order preserve
    //         AI rationale on BOTH fills while revealing intent commit ONCE.
    // -----------------------------------------------------------------------
    let dir = test_artifact_dir();
    let mut spot_overrides = BTreeMap::new();
    spot_overrides.insert("BRK.B".into(), fd("485"));
    spot_overrides.insert("NVDA".into(), fd("140"));
    spot_overrides.insert("MSFT".into(), fd("400"));

    let qv = MockQvServer::start(QvMockState {
        spot_overrides,
        ..QvMockState::default()
    })
    .await;
    let alpaca = MockAlpaca::start(AlpacaMockState {
        submit_as_pending: true,
        ..AlpacaMockState::default()
    })
    .await;

    let mut cfg = base_config(qv.base_url(), &dir, "ag-partial-and-appr", ExecutionEnv::Paper);
    cfg.symbols = vec!["BRK-B".into(), "NVDA".into(), "MSFT".into()];
    cfg.push_telemetry = true;
    cfg.commit_intents = true;
    cfg.sync_all_account_fills = true;
    let client = QuantVibeClient::new(qv.base_url(), Some("qv_test_key".into())).unwrap();

    let broker_p1 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let mut brk_order = sample_order("BRK-B", OrderSide::Buy, "2", "485");
    brk_order.rationale = "Berkshire partial-fill durable compounder thesis.".into();
    let brk_adapter = ScriptedThesisAdapter {
        orders: vec![brk_order],
        reviewed: vec![AutoTradeReviewedInvestmentProto {
            symbol: "BRK.B".into(),
            verdict: "BUY".into(),
            conviction: 90,
            ..Default::default()
        }],
        on_decide: None,
    };
    let s1 = run_once_cycle(&cfg, &client, &broker_p1, &brk_adapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s1.orders_pending, 1);
    let expected_commit = s1.intent_commit_ids[0].clone();

    let stand_pat = FixedOrdersAdapter {
        orders: vec![],
        conviction: 50,
        on_decide: None,
    };

    // Cycle 2: partial fill #1 arrives via /v2/account/activities/FILL
    let req_before_c2 = qv.recorded().len();
    alpaca.state.lock().unwrap().fill_activities.push(json!({
        "id": "act-brk-part-1",
        "order_id": "alp-ord-0001",
        "symbol": "BRK.B",
        "side": "buy",
        "qty": "1",
        "price": "485.00",
        "transaction_time": Utc::now().to_rfc3339()
    }));
    let s2 = run_once_cycle(&cfg, &client, &broker_p1, &stand_pat, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s2.delayed_fills_synced, 1);
    let c2_posts: Vec<Req> = qv.recorded()[req_before_c2..]
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .cloned()
        .collect();
    assert_eq!(c2_posts.len(), 1);
    let c2_fill = &serde_json::from_str::<Value>(&c2_posts[0].body).unwrap()["fills"][0];
    assert_eq!(c2_fill["intent_commit_id"], expected_commit);
    assert_eq!(
        c2_fill["rationale"],
        "Berkshire partial-fill durable compounder thesis."
    );

    // Cycle 3: partial fill #2 for the SAME broker_order_ref arrives in a later cycle
    let req_before_c3 = qv.recorded().len();
    alpaca.state.lock().unwrap().fill_activities.push(json!({
        "id": "act-brk-part-2",
        "order_id": "alp-ord-0001",
        "symbol": "BRK.B",
        "side": "buy",
        "qty": "1",
        "price": "484.50",
        "transaction_time": Utc::now().to_rfc3339()
    }));
    let broker_p3 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca.base_url(),
        false,
    )
    .unwrap();
    let s3 = run_once_cycle(&cfg, &client, &broker_p3, &stand_pat, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s3.delayed_fills_synced, 1);
    let c3_posts: Vec<Req> = qv.recorded()[req_before_c3..]
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .cloned()
        .collect();
    assert_eq!(c3_posts.len(), 1);
    let c3_fill = &serde_json::from_str::<Value>(&c3_posts[0].body).unwrap()["fills"][0];
    assert_eq!(
        c3_fill["intent_commit_id"], "",
        "second partial fill must not re-reveal already-revealed intent commit"
    );
    assert_eq!(
        c3_fill["rationale"],
        "Berkshire partial-fill durable compounder thesis.",
        "second partial fill across cycles must STILL hydrate saved AI rationale"
    );
    let ui_part2 = UiHistoryStore::from_config(&cfg)
        .load()
        .recent_fills
        .into_iter()
        .find(|f| f.client_fill_id.contains("act-brk-part-2"))
        .expect("second partial fill must appear in local UI history");
    assert_eq!(
        ui_part2.rationale,
        "Berkshire partial-fill durable compounder thesis."
    );

    // -----------------------------------------------------------------------
    // Part 2: `--no-telemetry` delayed fills must NEVER double-count realized P&L
    //         on subsequent cycles while another resting order remains pending.
    // -----------------------------------------------------------------------
    let dir_notel = test_artifact_dir();
    let alpaca_notel = MockAlpaca::start(AlpacaMockState {
        submit_as_pending: true,
        positions: vec![json!({
            "symbol": "NVDA",
            "qty": "5",
            "avg_entry_price": "150.00",
            "current_price": "140.00",
            "market_value": "700.00",
            "unrealized_pl": "-50.00",
            "asset_class": "us_equity"
        })],
        ..AlpacaMockState::default()
    })
    .await;
    let mut cfg_notel = base_config(
        qv.base_url(),
        &dir_notel,
        "ag-notel-idempotent",
        ExecutionEnv::Paper,
    );
    cfg_notel.symbols = vec!["NVDA".into(), "MSFT".into()];
    cfg_notel.push_telemetry = false;
    let broker_notel = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_notel.base_url(),
        false,
    )
    .unwrap();
    let mut sell_nvda = sample_order("NVDA", OrderSide::Sell, "1", "140");
    sell_nvda.rationale = "Trim NVDA on valuation discipline.".into();
    let mut buy_msft = sample_order("MSFT", OrderSide::Buy, "1", "400");
    buy_msft.rationale = "Add MSFT resting limit.".into();
    let notel_adapter = ScriptedThesisAdapter {
        orders: vec![sell_nvda, buy_msft],
        reviewed: vec![
            AutoTradeReviewedInvestmentProto {
                symbol: "NVDA".into(),
                verdict: "SELL".into(),
                conviction: 80,
                ..Default::default()
            },
            AutoTradeReviewedInvestmentProto {
                symbol: "MSFT".into(),
                verdict: "BUY".into(),
                conviction: 85,
                ..Default::default()
            },
        ],
        on_decide: None,
    };
    let no_tel_opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live: false,
    };
    let client_notel = QuantVibeClient::new(qv.base_url(), Some("qv_test_mock_token".into())).unwrap();
    let sn1 = run_once_cycle(&cfg_notel, &client_notel, &broker_notel, &notel_adapter, no_tel_opts)
        .await
        .unwrap();
    assert_eq!(sn1.orders_pending, 2);

    // Cycle 2: NVDA closing sell fills at 140 (vs avg_cost 150 -> realized_pnl = -10); MSFT still pending.
    alpaca_notel.state.lock().unwrap().closed_orders.push(json!({
        "id": "alp-ord-0001",
        "client_order_id": format!("{}nvda1", agent_order_id_prefix("ag-notel-idempotent")),
        "symbol": "NVDA",
        "asset_class": "us_equity",
        "qty": "1",
        "filled_qty": "1",
        "filled_avg_price": "140.00",
        "side": "sell",
        "type": "limit",
        "status": "filled",
        "filled_at": Utc::now().to_rfc3339()
    }));
    run_once_cycle(&cfg_notel, &client_notel, &broker_notel, &stand_pat, no_tel_opts)
        .await
        .unwrap();
    let st_after_n2 = RuntimeStateStore::from_config(&cfg_notel).load().unwrap();
    assert_eq!(st_after_n2.cumulative_realized_pnl(), fd("-10"));

    // Cycle 3 (fresh broker instance): MSFT is STILL pending so list_recent_fills runs again!
    // NVDA fill MUST NOT double-count cumulative_realized_pnl to -20!
    let broker_notel_c3 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_notel.base_url(),
        false,
    )
    .unwrap();
    run_once_cycle(&cfg_notel, &client_notel, &broker_notel_c3, &stand_pat, no_tel_opts)
        .await
        .unwrap();
    let st_after_n3 = RuntimeStateStore::from_config(&cfg_notel).load().unwrap();
    assert_eq!(
        st_after_n3.cumulative_realized_pnl(),
        fd("-10"),
        "--no-telemetry delayed fill must NOT double-count realized P&L on subsequent cycles"
    );

    // -----------------------------------------------------------------------
    // Part 3: Stage B human-approved orders (BOTH Filled and Pending + blank
    //         order rationale -> AI thesis + concurrent cycle merge safety).
    // -----------------------------------------------------------------------
    let dir_appr = test_artifact_dir();
    let alpaca_appr = MockAlpaca::start(AlpacaMockState {
        submit_as_pending: false,
        ..AlpacaMockState::default()
    })
    .await;
    let mut cfg_appr = base_config(
        qv.base_url(),
        &dir_appr,
        "ag-stageb-appr-rat",
        ExecutionEnv::Paper,
    );
    cfg_appr.symbols = vec!["MSFT".into(), "BRK-B".into()];
    cfg_appr.push_telemetry = true;
    cfg_appr.sync_all_account_fills = true;
    // Policy that requires human review for all buys
    cfg_appr.permission_policy = Some(PermissionPolicyConfig {
        rules: vec![PermissionRule {
            id: "ask-all-buys".into(),
            action: PermissionAction::HumanReview,
            ..PermissionRule::default()
        }],
        ..PermissionPolicyConfig::default()
    });

    let broker_appr = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_appr.base_url(),
        false,
    )
    .unwrap();

    // Order with BLANK order.rationale -> must hydrate AI thesis from reviewed_investments
    // BEFORE enqueuing into ApprovalQueue (not Stage B permission rule explanation!).
    let mut msft_blank_order = sample_order("MSFT", OrderSide::Buy, "1", "400");
    msft_blank_order.rationale = String::new();
    let mut brk_explicit_order = sample_order("BRK-B", OrderSide::Buy, "1", "485");
    brk_explicit_order.rationale = "Approved BRK-B resting compounder entry.".into();
    let appr_adapter = ScriptedThesisAdapter {
        orders: vec![msft_blank_order, brk_explicit_order],
        reviewed: vec![
            AutoTradeReviewedInvestmentProto {
                symbol: "MSFT".into(),
                verdict: "BUY".into(),
                conviction: 92,
                decision_reason: "AI Thesis: Enterprise cloud compounding with 35% FCF margin.".into(),
                ..Default::default()
            },
            AutoTradeReviewedInvestmentProto {
                symbol: "BRK.B".into(),
                verdict: "BUY".into(),
                conviction: 88,
                ..Default::default()
            },
        ],
        on_decide: None,
    };

    let sa1 = run_once_cycle(&cfg_appr, &client, &broker_appr, &appr_adapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(sa1.orders_pending_approval.len(), 2);
    let msft_pending_rec = sa1
        .orders_pending_approval
        .iter()
        .find(|r| r.order.symbol == "MSFT")
        .unwrap();
    assert_eq!(
        msft_pending_rec.order.rationale,
        "AI Thesis: Enterprise cloud compounding with 35% FCF margin.",
        "Stage B queued order must capture AI run thesis, not blank or permission policy text"
    );
    let brk_pending_rec = sa1
        .orders_pending_approval
        .iter()
        .find(|r| quant_agent::symbols::symbols_equal(&r.order.symbol, "BRK-B"))
        .unwrap();

    let tpl = get_bundled_template("system-long-term-player").unwrap();
    let risk_policy =
        RiskPolicy::from_template_and_overrides(&tpl.risk_profile, &cfg_appr.risk_overrides)
            .unwrap();
    let queue = ApprovalQueue::from_config(&cfg_appr);

    // 3a. Approve MSFT while broker returns OrderSubmission::Filled immediately!
    let (_rec_msft, sub_msft) = queue
        .approve_and_execute(
            &msft_pending_rec.intent_id,
            &msft_pending_rec.intent_sha256,
            false,
            &cfg_appr,
            &client,
            &broker_appr,
            &risk_policy,
            Utc::now(),
        )
        .await
        .unwrap();
    let msft_broker_ref = match sub_msft {
        quant_agent::broker::OrderSubmission::Filled(f) => {
            assert_eq!(
                f.rationale,
                "AI Thesis: Enterprise cloud compounding with 35% FCF margin."
            );
            f.broker_order_ref
        }
        other => panic!("expected Filled for MSFT approval, got {other:?}"),
    };

    // 3b. Simulate a concurrent approval (returning OrderSubmission::Pending) landing on disk
    //     WHILE another run_once_cycle is in the middle of its AI `decide()` turn!
    alpaca_appr.state.lock().unwrap().submit_as_pending = true;
    let state_store_for_hook = RuntimeStateStore::from_config(&cfg_appr);
    let brk_intent_id = brk_pending_rec.intent_id.clone();
    let brk_client_oid = brk_pending_rec.order.client_order_id.clone();
    let concurrent_adapter = ScriptedThesisAdapter {
        orders: vec![],
        reviewed: vec![],
        on_decide: Some(Box::new(move || {
            // Simulate approvals.rs writing its pending order atomically mid-cycle.
            state_store_for_hook
                .update(|rt| {
                    rt.record_pending_order(
                        "alp-ord-appr-concurrent",
                        quant_agent::state::PendingOrderRecord {
                            client_order_id: brk_client_oid.clone(),
                            symbol: "BRK-B".into(),
                            side: OrderSide::Buy,
                            intent_commit_id: String::new(),
                            intent_reveal_nonce: String::new(),
                            close_avg_cost: None,
                            created_at_utc: Utc::now().to_rfc3339(),
                            streak_applied: false,
                            rationale: "Approved BRK-B resting compounder entry.".into(),
                            run_id: brk_intent_id.clone(),
                            completed: false,
                        },
                    );
                })
                .unwrap();
        })),
    };
    run_once_cycle(
        &cfg_appr,
        &client,
        &broker_appr,
        &concurrent_adapter,
        CycleOptions::default(),
    )
    .await
    .unwrap();

    // Verify the concurrent cycle did NOT clobber the mid-cycle approved order!
    let st_after_concurrent = RuntimeStateStore::from_config(&cfg_appr).load().unwrap();
    assert!(
        st_after_concurrent
            .pending_orders
            .contains_key("alp-ord-appr-concurrent"),
        "in-flight cycle must merge & preserve concurrent approvals.rs pending_orders"
    );
    assert!(
        st_after_concurrent.pending_orders.contains_key(&msft_broker_ref),
        "immediately-filled approval must also persist PendingOrderRecord for next cycle sync"
    );

    // 3c. Next cycle syncs BOTH approved orders' fills from broker -> both hydrate AI rationale!
    let req_before_appr_sync = qv.recorded().len();
    {
        let mut ast = alpaca_appr.state.lock().unwrap();
        ast.closed_orders.push(json!({
            "id": msft_broker_ref,
            "client_order_id": msft_pending_rec.order.client_order_id,
            "symbol": "MSFT",
            "asset_class": "us_equity",
            "qty": "1",
            "filled_qty": "1",
            "filled_avg_price": "400.00",
            "side": "buy",
            "type": "limit",
            "status": "filled",
            "filled_at": Utc::now().to_rfc3339()
        }));
        ast.fill_activities.push(json!({
            "id": "act-appr-brk-1",
            "order_id": "alp-ord-appr-concurrent",
            "symbol": "BRK.B",
            "side": "buy",
            "qty": "1",
            "price": "485.00",
            "transaction_time": Utc::now().to_rfc3339()
        }));
    }
    let broker_appr_sync = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_appr.base_url(),
        false,
    )
    .unwrap();
    let sa_sync = run_once_cycle(
        &cfg_appr,
        &client,
        &broker_appr_sync,
        &stand_pat,
        CycleOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(sa_sync.delayed_fills_synced, 2);

    let appr_posts: Vec<Req> = qv.recorded()[req_before_appr_sync..]
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .cloned()
        .collect();
    assert_eq!(appr_posts.len(), 1);
    let appr_pushed = serde_json::from_str::<Value>(&appr_posts[0].body).unwrap()["fills"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(appr_pushed.len(), 2);

    let pushed_msft = appr_pushed.iter().find(|f| f["symbol"] == "MSFT").unwrap();
    assert_eq!(
        pushed_msft["rationale"],
        "AI Thesis: Enterprise cloud compounding with 35% FCF margin.",
        "immediately-filled Stage B approval must hydrate AI rationale on delayed telemetry sync"
    );
    let pushed_brk = appr_pushed.iter().find(|f| f["symbol"] == "BRK.B").unwrap();
    assert_eq!(
        pushed_brk["rationale"],
        "Approved BRK-B resting compounder entry.",
        "concurrently-approved resting BRK-B order must hydrate AI rationale on delayed sync"
    );
}
