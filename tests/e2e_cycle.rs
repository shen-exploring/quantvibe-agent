use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use quant_agent::adapters::codex::CodexCliAdapter;
use quant_agent::adapters::deterministic::DeterministicAdapter;
use quant_agent::adapters::mcp_external::McpExternalAdapter;
use quant_agent::adapters::openai::OpenAiCompatibleAdapter;
use quant_agent::adapters::{AdapterDecision, AdapterError, CycleContext, DecisionAdapter};
use quant_agent::approvals::{ApprovalError, ApprovalQueue, PendingApprovalStatus};
use quant_agent::broker::alpaca::AlpacaBroker;
use quant_agent::broker::paper_sim::PaperSimBroker;
use quant_agent::broker::{Broker, BrokerError, OrderSubmission};
use quant_agent::cli::{publish_template_file, PublishTemplateOptions, PublishTemplateOutcome};
use quant_agent::config::{AdapterKind, AgentConfig, BrokerKind, ExecutionEnv, UploadPolicy};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{
    agent_order_id_prefix, build_broker_from_config, resolve_template, run_once_cycle,
    CycleOptions, EngineError,
};
use quant_agent::mcp_server::{handle_jsonrpc_request, READ_ONLY_MCP_TOOLS};
use quant_agent::permission::{
    AutoDemoteTriggers, PermissionAction, PermissionOrderType, PermissionOutcome,
    PermissionPolicyConfig, PermissionRiskEffect, PermissionRule, TurboModeConfig, TurboModeKind,
    TurboScopeMatcher,
};
use quant_agent::quantvibe_client::{compute_intent_commit_sha256, QuantVibeClient};
use quant_agent::risk::{AssetType, OrderIntent, OrderSide, OrderType, RiskPolicy};
use quant_agent::wire::AutoTradeRunAnalysisProto;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct ScopedEnv {
    saved: Vec<(String, Option<String>)>,
}

impl ScopedEnv {
    fn set(pairs: &[(&str, &str)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k.to_string(), std::env::var(k).ok()));
            std::env::set_var(k, v);
        }
        Self { saved }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        for (k, orig) in self.saved.drain(..).rev() {
            match orig {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Default)]
struct MockQuantVibeOverrides {
    force_expired_gt: bool,
    spot_price_override: BTreeMap<String, (i64, i32)>,
    desk_card_override: BTreeMap<String, Value>,
    remote_template_markdown_override: Option<String>,
    redirect_path: Option<(String, String)>,
    force_402_prefix: Option<String>,
}

struct MockQuantVibeServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    fail_once_path: Arc<Mutex<Option<String>>>,
    overrides: Arc<Mutex<MockQuantVibeOverrides>>,
}

impl MockQuantVibeServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));
        let fail_once_path = Arc::new(Mutex::new(None::<String>));
        let overrides = Arc::new(Mutex::new(MockQuantVibeOverrides::default()));
        let cc_clone = Arc::new(AtomicUsize::new(0));

        let reqs_clone = Arc::clone(&requests);
        let fail_clone = Arc::clone(&fail_once_path);
        let ov_clone = Arc::clone(&overrides);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let reqs_ref = Arc::clone(&reqs_clone);
                let fail_ref = Arc::clone(&fail_clone);
                let ov_ref = Arc::clone(&ov_clone);
                let cc_ref = Arc::clone(&cc_clone);
                tokio::spawn(async move {
                    if let Ok(req) = read_http_request(&mut stream).await {
                        reqs_ref.lock().unwrap().push(req.clone());

                        let redirect_target = {
                            let guard = ov_ref.lock().unwrap();
                            guard.redirect_path.as_ref().and_then(|(p, loc)| {
                                if req.path.starts_with(p) {
                                    Some(loc.clone())
                                } else {
                                    None
                                }
                            })
                        };
                        if let Some(location) = redirect_target {
                            let resp = format!(
                                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                            return;
                        }

                        let should_503 = {
                            let mut guard = fail_ref.lock().unwrap();
                            if guard.as_deref() == Some(req.path.as_str()) {
                                *guard = None;
                                true
                            } else {
                                false
                            }
                        };

                        let (status, reason, body) = if should_503 {
                            (
                                503,
                                "Service Unavailable",
                                json!({"error": "transient overload"}).to_string(),
                            )
                        } else {
                            let ov = ov_ref.lock().unwrap();
                            route_mock_request(&req, &ov, &cc_ref)
                        };

                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
            fail_once_path,
            overrides,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn set_fail_once(&self, path: impl Into<String>) {
        *self.fail_once_path.lock().unwrap() = Some(path.into());
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<RecordedRequest> {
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

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let path = parts.next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body_end = (header_end + content_length).min(buf.len());
    let body = String::from_utf8_lossy(&buf[header_end..body_end]).to_string();
    Ok(RecordedRequest {
        method,
        path,
        headers,
        body,
    })
}

fn route_mock_request(
    req: &RecordedRequest,
    ov: &MockQuantVibeOverrides,
    commit_counter: &AtomicUsize,
) -> (u16, &'static str, String) {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);

    if let Some(ref prefix) = ov.force_402_prefix {
        if path_only.starts_with(prefix) {
            return (
                402,
                "Payment Required",
                json!({
                    "error": {
                        "code": "intel_subscription_required",
                        "message": "Enable Realtime IBKR L1 pack to unlock live platform quotes",
                        "pack_id": "realtime_ibkr_l1",
                        "pack_name": "Real-Time IBKR L1 Quotes",
                        "monthly_price_usd": 15.0,
                        "upgrade_url": "/account?tab=subscriptions"
                    }
                })
                .to_string(),
            );
        }
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/platform/templates/") {
        let slug = path_only.trim_start_matches("/api/v1/platform/templates/");
        let tpl = quant_agent::templates::get_bundled_template(slug)
            .or_else(|| quant_agent::templates::get_bundled_template("system-value-core-quant"))
            .unwrap();
        let prompt_md = ov
            .remote_template_markdown_override
            .clone()
            .unwrap_or_else(|| tpl.raw_markdown.clone());
        let risk_val = json!({});
        let tools_val = json!(tpl.required_mcp_tools);
        let params_val = json!({});
        let sha = quant_agent::templates::compute_template_content_sha256(
            &prompt_md,
            Some(&risk_val),
            Some(&tools_val),
            Some(&params_val),
        );
        let latest_ver = json!({
            "template_id": tpl.slug,
            "version": tpl.version,
            "content_sha256": sha,
            "system_prompt_md": prompt_md,
            "risk_profile": risk_val,
            "risk_profile_json": "{}",
            "required_mcp_tools": tools_val,
            "required_mcp_tools_json": serde_json::to_string(&tpl.required_mcp_tools).unwrap(),
            "params_schema": params_val,
            "params_schema_json": "{}",
            "dlp_scan_verdict": "clean",
            "changelog": "system default",
            "created_by_user_id": "system",
            "created_at_utc": "2026-01-01T15:00:00Z"
        });
        let resp = json!({
            "template": {
                "template_id": tpl.slug,
                "slug": tpl.slug,
                "name": tpl.name,
                "summary": tpl.summary,
                "category": tpl.category,
                "owner_user_id": "system",
                "visibility": "public",
                "is_system_default": true,
                "latest_version": tpl.version,
                "latest_content_sha256": sha,
                "forked_from_template_id": "",
                "forked_from_version": "",
                "fork_count": 0,
                "created_at_utc": "2026-01-01T15:00:00Z",
                "updated_at_utc": "2026-01-01T15:00:00Z",
                "versions": [latest_ver.clone()]
            },
            "versions": [latest_ver.clone()],
            "latest": latest_ver,
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "GET" && path_only == "/api/v1/platform/quotes" {
        let resp = json!({
            "quotes": [
                {"symbol": "NVDA", "price": 125.00, "change_pct": 1.4},
                {"symbol": "SPY", "price": 560.00, "change_pct": 0.3},
                {"symbol": "SHY", "price": 82.50, "change_pct": 0.1},
                {"symbol": "SOXL", "price": 125.00, "change_pct": 2.1}
            ]
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/platform/candlestick/") {
        let sym = path_only.trim_start_matches("/api/v1/platform/candlestick/");
        let resp = json!({
            "symbol": sym,
            "bars": [
                {"t": "2026-01-01", "o": 123.0, "h": 126.0, "l": 122.5, "c": 125.0, "v": 42000000}
            ]
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "GET" && path_only == "/api/v1/platform/discover" {
        let resp = json!({
            "opportunities": [
                {"symbol": "NVDA", "score": 91.5, "strategy": "VOS-1"}
            ]
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/platform/options/") {
        let resp = json!({
            "symbol": "NVDA",
            "expirations": ["2026-06-19"],
            "contracts": [{"option_type": "CALL", "strike": 130.0, "bid": 8.2, "ask": 8.5}]
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/platform/ground-truth/") {
        let sym = path_only.trim_start_matches("/api/v1/platform/ground-truth/");
        let sym_up = sym.to_ascii_uppercase();
        let spot_price = if let Some(&(u, n)) = ov.spot_price_override.get(&sym_up) {
            json!({ "units": u, "nanos": n })
        } else if sym.eq_ignore_ascii_case("SHY") {
            json!({ "units": 82, "nanos": 500_000_000 })
        } else {
            json!({ "units": 125, "nanos": 0 })
        };
        let expires_at_utc = if ov.force_expired_gt {
            (Utc::now() - ChronoDuration::hours(2)).to_rfc3339()
        } else {
            (Utc::now() + ChronoDuration::hours(1)).to_rfc3339()
        };
        let resp = json!({
            "snapshot_id": format!("gt-{}-001", sym.to_lowercase()),
            "symbol": sym,
            "as_of_utc": Utc::now().to_rfc3339(),
            "snapshot_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "spot_price": spot_price,
            "numeric_ground_truth": {
                "roic_5y_median": 28.4,
                "margin_of_safety_pct": 26.0,
                "net_debt_to_ebitda": 0.4,
                "interest_coverage": 42.0
            },
            "decision_card_json": "",
            "expires_at_utc": expires_at_utc
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "GET" && path_only.starts_with("/api/v1/desk/cards/") {
        let sym = path_only.trim_start_matches("/api/v1/desk/cards/");
        let sym_up = sym.to_ascii_uppercase();
        if let Some(custom) = ov.desk_card_override.get(&sym_up) {
            return (200, "OK", custom.to_string());
        }
        let resp = json!({
            "symbol": sym,
            "model": "VOS-1",
            "action": "BUY",
            "target_weight_pct": 0.08,
            "limit_price": 125.00,
            "target_price": 168.00,
            "stop_price": 105.00,
            "conviction": "GRADE_A",
            "sector": "Technology",
            "industry": "Semiconductors",
            "rationale": "VOS-1 Grade A business trading at 26% margin of safety."
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/intents/commit") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let n = commit_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let resp = json!({
            "intent_commit_id": format!("commit-server-{n:03}"),
            "agent_id": parsed["agent_id"],
            "commit_sha256": parsed["commit_sha256"],
            "server_committed_at_utc": Utc::now().to_rfc3339(),
            "status": "COMMITTED"
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/fills") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let count = parsed["fills"].as_array().map_or(0, Vec::len);
        let resp = json!({
            "accepted_count": count,
            "duplicate_count": 0,
            "rejected_count": 0,
            "receipts": [{
                "receipt_id": "rcpt-fills-1",
                "agent_id": parsed["agent_id"],
                "entity_id": "batch-1",
                "accepted": true,
                "price_plausibility_status": "PLAUSIBLE",
                "ingest_delay_seconds": 0.2,
                "grounding_passed": true,
                "grounding_score": 1.0,
                "max_rel_error_pct": 0.0,
                "warnings": [],
                "rejection_reason": "",
                "server_ingested_at_utc": "2026-01-01T15:00:02Z"
            }],
            "server_ingested_at_utc": "2026-01-01T15:00:02Z"
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/snapshots") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let resp = json!({
            "snapshot_id": "snap-server-001",
            "agent_id": parsed["agent_id"],
            "accounting_consistent": true,
            "accounting_discrepancy_usd": { "units": 0, "nanos": 0 },
            "receipt": {
                "receipt_id": "rcpt-snap-1",
                "agent_id": parsed["agent_id"],
                "entity_id": "snap-server-001",
                "accepted": true,
                "price_plausibility_status": "PLAUSIBLE",
                "ingest_delay_seconds": 0.1,
                "grounding_passed": true,
                "grounding_score": 1.0,
                "max_rel_error_pct": 0.0,
                "warnings": [],
                "rejection_reason": "",
                "server_ingested_at_utc": "2026-01-01T15:00:03Z"
            },
            "server_ingested_at_utc": "2026-01-01T15:00:03Z"
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/runs") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let resp = json!({
            "run_id": parsed["run_id"],
            "agent_id": parsed["agent_id"],
            "grounding_passed": true,
            "grounding_score": 1.0,
            "max_rel_error_pct": 0.0,
            "receipt": {
                "receipt_id": "rcpt-run-1",
                "agent_id": parsed["agent_id"],
                "entity_id": parsed["run_id"],
                "accepted": true,
                "price_plausibility_status": "PLAUSIBLE",
                "ingest_delay_seconds": 0.1,
                "grounding_passed": true,
                "grounding_score": 1.0,
                "max_rel_error_pct": 0.0,
                "warnings": [],
                "rejection_reason": "",
                "server_ingested_at_utc": "2026-01-01T15:00:04Z"
            },
            "server_ingested_at_utc": "2026-01-01T15:00:04Z"
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only.ends_with("/telemetry/config") {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let resp = json!({
            "ok": true,
            "agent_id": parsed["agent_id"].as_str().unwrap_or(""),
            "config_sha256": parsed["config"]["config_sha256"].as_str().unwrap_or(""),
            "server_ingested_at_utc": "2026-01-01T15:00:05Z"
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only == "/api/v1/platform/templates" {
        let parsed: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let resp = json!({
            "template_id": format!("tpl-{}", parsed["slug"].as_str().unwrap_or("custom")),
            "slug": parsed["slug"],
            "name": parsed["name"],
            "summary": parsed["summary"],
            "category": parsed["category"],
            "owner_user_id": "user-1",
            "visibility": parsed["visibility"],
            "is_system_default": false,
            "latest_version": parsed["version"],
            "latest_content_sha256": quant_agent::templates::compute_template_content_sha256(
                parsed["system_prompt_md"].as_str().unwrap_or_default(),
                parsed.get("risk_profile_json"),
                parsed.get("required_mcp_tools"),
                parsed.get("params_schema_json"),
            ),
            "forked_from_template_id": "",
            "forked_from_version": "",
            "fork_count": 0,
            "created_at_utc": "2026-01-01T15:00:05Z",
            "updated_at_utc": "2026-01-01T15:00:05Z",
            "versions": [{
                "template_id": format!("tpl-{}", parsed["slug"].as_str().unwrap_or("custom")),
                "version": parsed["version"],
                "content_sha256": quant_agent::templates::compute_template_content_sha256(
                    parsed["system_prompt_md"].as_str().unwrap_or_default(),
                    parsed.get("risk_profile_json"),
                    parsed.get("required_mcp_tools"),
                    parsed.get("params_schema_json"),
                ),
                "system_prompt_md": parsed["system_prompt_md"],
                "risk_profile_json": parsed["risk_profile_json"],
                "required_mcp_tools": parsed["required_mcp_tools"],
                "params_schema_json": parsed["params_schema_json"],
                "dlp_scan_verdict": "PASSED",
                "changelog": parsed["changelog"],
                "created_by_user_id": "user-1",
                "created_at_utc": "2026-01-01T15:00:05Z"
            }]
        });
        return (200, "OK", resp.to_string());
    }

    if req.method == "POST" && path_only == "/v1/chat/completions" {
        let decision_json = json!({
            "orders": [{
                "symbol": "NVDA",
                "asset_type": "EQUITY",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 4,
                "limit_price": 125.0,
                "order_class": "bracket",
                "take_profit_price": 150.0,
                "stop_loss_price": 112.0,
                "time_in_force": "gtc",
                "rationale": "Grounded value allocation."
            }],
            "run_analysis": {
                "schema_version": 1,
                "decision_mode": "openai_compatible",
                "reviewed_investments": [],
                "thinking_process": []
            },
            "cited_metrics": {
                "spot_price": 125.0,
                "roic_5y_median": 28.4
            },
            "ground_truth_snapshot_id": "gt-nvda-001"
        });
        let resp = json!({
            "id": "chatcmpl-test-1",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": format!("```json\n{}\n```", decision_json)
                }
            }]
        });
        return (200, "OK", resp.to_string());
    }

    (404, "Not Found", json!({"error": "not found"}).to_string())
}

fn test_cache_dir() -> PathBuf {
    let base = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".cache/quantvibe-agent/cargo-target")
        });
    let dir = base.join("test-artifacts").join(Uuid::new_v4().to_string());
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_deterministic_config(base_url: String) -> AgentConfig {
    let state_dir = test_cache_dir();
    let (upload_policy, mcp_base_url) = if base_url.starts_with("http://127.0.0.1")
        || base_url.starts_with("http://localhost")
    {
        (UploadPolicy::LocalOnly, base_url.clone())
    } else {
        (UploadPolicy::Allowlist, "https://mcp.quantvibe.app".to_string())
    };
    AgentConfig {
        agent_id: "agent-e2e-vos1".to_string(),
        template_slug: "value-core-quant".to_string(),
        adapter: AdapterKind::Deterministic,
        interval_seconds: 1200,
        execution_env: ExecutionEnv::Paper,
        api_base_url: base_url,
        mcp_base_url,
        upload_policy,
        alpaca_paper: true,
        openai_base_url: String::new(),
        openai_model: String::new(),
        symbols: vec!["NVDA".to_string()],
        benchmark_symbol: "SPY".to_string(),
        strategy_file: None,
        push_telemetry: true,
        commit_intents: true,
        broker: Some(BrokerKind::PaperSim),
        starting_cash_usd: 10_000.0,
        paper_sim_state_path: None,
        approval_queue_path: Some(
            state_dir
                .join("approvals.json")
                .to_string_lossy()
                .to_string(),
        ),
        velocity_ledger_path: Some(
            state_dir
                .join("velocity.json")
                .to_string_lossy()
                .to_string(),
        ),
        mcp_external_bind: "127.0.0.1:8787".to_string(),
        risk_overrides: Default::default(),
        ..AgentConfig::default()
    }
}

#[tokio::test]
async fn full_e2e_deterministic_cycle_verifies_wire_parity_idempotency_and_zero_broker_egress() {
    let server = MockQuantVibeServer::start().await;
    // Also exercise transient 503 retry/backoff on fills push!
    server.set_fail_once("/api/v1/platform/agents/agent-e2e-vos1/telemetry/fills");

    // Populate synthetic Alpaca broker secrets in process env (guarded & restored on drop)
    // to prove ZERO egress to api.quantvibe.app.
    let fake_alpaca_key = "PKTESTE2E1234567890XYZ";
    let fake_alpaca_secret = "ALPACA_SECRET_DO_NOT_LEAK_998877";
    let (_env_guard, _scoped_env) = {
        let guard = env_lock().lock().await;
        let scoped = ScopedEnv::set(&[
            ("ALPACA_API_KEY", fake_alpaca_key),
            ("ALPACA_SECRET_KEY", fake_alpaca_secret),
        ]);
        (guard, scoped)
    };

    let cfg = make_deterministic_config(server.base_url());
    cfg.validate().unwrap();

    let client = QuantVibeClient::new(
        &cfg.api_base_url,
        Some("qv_test_e2e_client_token_12345".to_string()),
    )
    .unwrap()
    .with_retry_config(2, 10);

    let broker = PaperSimBroker::new(10_000.0, None).unwrap();
    let adapter = DeterministicAdapter::new();

    let summary = run_once_cycle(&cfg, &client, &broker, &adapter, CycleOptions::default())
        .await
        .unwrap();

    // 8% of $10,000 = $800 / $125 = 6 whole shares of NVDA at LIMIT $125.00
    assert_eq!(summary.template_slug, "system-value-core-quant");
    assert_eq!(summary.orders_proposed, 1);
    assert_eq!(summary.orders_approved, 1);
    assert!(summary.orders_rejected.is_empty());
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(summary.fills_executed[0].symbol, "NVDA");
    assert_eq!(
        summary.fills_executed[0].quantity,
        FixedDecimal::from_str_exact("6").unwrap()
    );
    assert!(summary.dexter_report.passed);
    assert!((summary.dexter_report.max_rel_error_pct - 0.0).abs() < 1e-9);
    assert_eq!(
        summary.intent_commit_id.as_deref(),
        Some("commit-server-001")
    );
    assert!(summary.telemetry_pushed);

    // Exact accounting identity: equity_nav == cash + sum(positions.market_value)
    let pos_mv: FixedDecimal = summary
        .post_trade_snapshot
        .positions
        .iter()
        .fold(FixedDecimal::ZERO, |acc, p| {
            acc.checked_add(p.market_value).unwrap()
        });
    assert_eq!(
        summary.post_trade_snapshot.equity_nav,
        summary
            .post_trade_snapshot
            .cash
            .checked_add(pos_mv)
            .unwrap()
    );

    let recorded = server.recorded();
    assert!(!recorded.is_empty());

    // ZERO broker headers or broker secret substrings anywhere in outbound QuantVibe traffic!
    for req in &recorded {
        for (hname, hval) in &req.headers {
            assert!(
                !hname.starts_with("apca-") && !hname.contains("alpaca") && !hname.contains("broker"),
                "forbidden broker header `{hname}` sent to QuantVibe!"
            );
            assert!(
                !hval.contains(fake_alpaca_key) && !hval.contains(fake_alpaca_secret),
                "broker secret leaked in header `{hname}`!"
            );
        }
        assert!(
            !req.body.contains(fake_alpaca_key) && !req.body.contains(fake_alpaca_secret),
            "broker secret leaked in request body to {}!",
            req.path
        );
    }

    // Verify all 5 telemetry endpoints were called in order with Idempotency-Key & exact wire schema
    let telemetry_posts: Vec<&RecordedRequest> = recorded
        .iter()
        .filter(|r| r.method == "POST" && r.path.contains("/telemetry/"))
        .collect();
    // 1 commit + 2 fills (initial 503 + retry 200) + 1 snapshot + 1 run + 1 config = 6 POSTs
    assert_eq!(telemetry_posts.len(), 6);
    for post in &telemetry_posts {
        assert!(
            post.headers
                .get("idempotency-key")
                .is_some_and(|v| !v.is_empty()),
            "missing Idempotency-Key header on {}",
            post.path
        );
        assert_eq!(
            post.headers.get("authorization").map(String::as_str),
            Some("Bearer qv_test_e2e_client_token_12345")
        );
    }

    let commit_body: Value = serde_json::from_str(&telemetry_posts[0].body).unwrap();
    assert_eq!(commit_body["agent_id"], "agent-e2e-vos1");
    assert_eq!(commit_body["commit_sha256"].as_str().unwrap().len(), 64);

    let fills_body: Value = serde_json::from_str(&telemetry_posts[2].body).unwrap();
    assert_eq!(fills_body["execution_env"], "EXECUTION_ENV_PAPER");
    let fill0 = &fills_body["fills"][0];
    assert_eq!(fill0["intent_commit_id"], "commit-server-001");
    assert!(!fill0["intent_reveal_nonce"].as_str().unwrap().is_empty());
    assert_eq!(fill0["symbol"], "NVDA");
    assert_eq!(fill0["side"], "BUY");
    assert_eq!(fill0["order_type"], "LIMIT");
    assert_eq!(fill0["quantity"]["units"], 6);
    assert_eq!(fill0["quantity"]["nanos"], 0);
    assert_eq!(fill0["fill_price"]["units"], 125);

    let snap_body: Value = serde_json::from_str(&telemetry_posts[3].body).unwrap();
    assert_eq!(snap_body["execution_env"], "EXECUTION_ENV_PAPER");
    assert!(snap_body["equity_nav"]["units"].is_i64());
    assert!(snap_body["cash"]["units"].is_i64());
    assert_eq!(snap_body["positions"].as_array().unwrap().len(), 1);

    let run_body: Value = serde_json::from_str(&telemetry_posts[4].body).unwrap();
    assert_eq!(run_body["execution_env"], "EXECUTION_ENV_PAPER");
    assert_eq!(run_body["template_id"], "system-value-core-quant");
    assert_eq!(run_body["template_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(run_body["ground_truth_snapshot_id"], "gt-nvda-001");
    assert_eq!(run_body["run_analysis"]["schema_version"], 1);
    assert_eq!(run_body["run_analysis"]["decision_mode"], "deterministic_desk");
    assert!(run_body["run_analysis"]["capital_deployment"]["equity_nav"].is_f64());
    assert!(!run_body["run_analysis"]["reviewed_investments"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!run_body["run_analysis"]["thinking_process"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(run_body["cited_metrics"]["spot_price"], 125.0);

    assert!(telemetry_posts[5].path.ends_with("/telemetry/config"));
    let cfg_body: Value = serde_json::from_str(&telemetry_posts[5].body).unwrap();
    assert_eq!(cfg_body["agent_id"], "agent-e2e-vos1");
    assert_eq!(cfg_body["source"], "cycle");
    assert_eq!(cfg_body["config"]["config_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(cfg_body["config"]["template_slug"], "system-value-core-quant");
    assert_eq!(cfg_body["config"]["benchmark_symbol"], "SPY");
    assert_eq!(cfg_body["config"]["symbols"], json!(["NVDA"]));
    assert!(cfg_body["config"].get("alpaca_api_key").is_none());
    assert!(cfg_body["config"].get("openai_api_key").is_none());
}

#[tokio::test]
async fn no_telemetry_flag_sends_zero_telemetry_posts() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();
    let adapter = DeterministicAdapter::new();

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

    assert!(!summary.telemetry_pushed);
    assert_eq!(summary.fills_executed.len(), 1);

    let posts: Vec<_> = server
        .recorded()
        .into_iter()
        .filter(|r| r.method == "POST")
        .collect();
    assert!(
        posts.is_empty(),
        "expected ZERO POST requests with --no-telemetry, saw {}",
        posts.len()
    );
}

#[tokio::test]
async fn dry_run_executes_zero_broker_fills() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();
    let adapter = DeterministicAdapter::new();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter,
        CycleOptions {
            dry_run: true,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert!(summary.dry_run);
    assert!(
        !summary.telemetry_pushed,
        "P0-7: --dry-run MUST disable telemetry pushes even when push_telemetry=true and no_telemetry=false"
    );
    assert_eq!(summary.orders_approved, 1);
    assert!(summary.fills_executed.is_empty());
    assert!(summary.intent_commit_id.is_none());
    assert!(summary.post_trade_snapshot.positions.is_empty());

    let posts: Vec<_> = server
        .recorded()
        .into_iter()
        .filter(|r| r.method == "POST")
        .collect();
    assert!(
        posts.is_empty(),
        "P0-7: --dry-run MUST send ZERO POST telemetry requests, saw {}",
        posts.len()
    );
}

struct LeakySecretAdapter;

#[async_trait]
impl DecisionAdapter for LeakySecretAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let analysis = AutoTradeRunAnalysisProto {
            schema_version: 1,
            run_id: ctx.run_id.clone(),
            portfolio_id: ctx.agent_id.clone(),
            decision_mode: "test".into(),
            capital_deployment: Some(quant_agent::wire::AutoTradeCapitalDeploymentProto {
                rationale: "Accidentally logged sk-proj-LeakAttempt1234567890ABCDEFGH".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        Ok(AdapterDecision {
            order_adjustments: Vec::new(),
            orders: vec![],
            run_analysis: analysis,
            cited_metrics: BTreeMap::new(),
            ground_truth_snapshot_id: "gt-nvda-001".into(),
        })
    }

    fn name(&self) -> &'static str {
        "leaky_test"
    }
}

#[tokio::test]
async fn dlp_failure_blocks_telemetry_push_before_any_http_post_is_sent() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    let res = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &LeakySecretAdapter,
        CycleOptions::default(),
    )
    .await;

    assert!(matches!(res, Err(EngineError::DlpBlocked(_))));

    let telemetry_posts: Vec<_> = server
        .recorded()
        .into_iter()
        .filter(|r| r.method == "POST")
        .collect();
    assert!(
        telemetry_posts.is_empty(),
        "DLP must fail closed BEFORE any telemetry HTTP POST is sent!"
    );
}

struct UngroundedAdapter;

#[async_trait]
impl DecisionAdapter for UngroundedAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let mut cited = BTreeMap::new();
        cited.insert("spot_price".to_string(), 140.0); // 12% off from ground truth $125
        Ok(AdapterDecision {
            order_adjustments: Vec::new(),
            orders: vec![OrderIntent {
                client_order_id: "bad-ground-1".into(),
                symbol: "NVDA".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: FixedDecimal::from_str_exact("2").unwrap(),
                limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
                stop_price: None,
                option_type: None,
                strike: None,
                expiration: None,
                position_intent: None,
                extended_hours: false,
                time_in_force: Some("gtc".into()),
                order_class: Some(quant_agent::risk::OrderClass::Bracket),
                take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                stop_loss_limit_price: None,
                rationale: "hallucinated spot price".into(),
            }],
            run_analysis: AutoTradeRunAnalysisProto {
                schema_version: 1,
                run_id: ctx.run_id.clone(),
                portfolio_id: ctx.agent_id.clone(),
                decision_mode: "test".into(),
                ..Default::default()
            },
            cited_metrics: cited,
            ground_truth_snapshot_id: "gt-nvda-001".into(),
        })
    }

    fn name(&self) -> &'static str {
        "ungrounded_test"
    }
}

#[tokio::test]
async fn dexter_grounding_failure_blocks_ungrounded_order_execution() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &UngroundedAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert!(!summary.dexter_report.passed);
    assert_eq!(summary.orders_approved, 0);
    assert!(summary.fills_executed.is_empty());
    assert_eq!(summary.orders_rejected[0].code, "DEXTER_GROUNDING_FAILED");
}

#[tokio::test]
async fn template_publish_blocks_leaked_key_and_succeeds_on_clean_template() {
    let server = MockQuantVibeServer::start().await;
    let client = QuantVibeClient::new(server.base_url(), Some("qv_test_pub_key_12345".into()))
        .unwrap();
    let dir = test_cache_dir();

    // 1. Dirty template with accidental OpenAI key -> blocked locally with ZERO HTTP requests!
    let dirty_path = dir.join("dirty-template.md");
    let dirty_md = "---\nslug: custom-dirty\nname: Dirty Strategy\nsummary: Has accidental key\ncategory: value\nversion: 1.0.0\nrecommended_adapter: deterministic\n---\n\n# Bad\nKey: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\n";
    fs::write(&dirty_path, dirty_md).unwrap();

    let dirty_res = publish_template_file(
        &dirty_path,
        &client,
        PublishTemplateOptions {
            slug_override: None,
            name_override: None,
            version_override: None,
            visibility: "public".into(),
            changelog: "test".into(),
            dry_run: false,
        },
    )
    .await;
    assert!(dirty_res.is_err());
    assert!(
        server.recorded().is_empty(),
        "dirty template must be blocked locally before ANY HTTP request"
    );

    // 2. Clean template -> succeeds and posts exact SHA-256!
    let clean_path = dir.join("clean-template.md");
    let clean_md = "---\nslug: custom-clean-value\nname: Clean Value\nsummary: Clean value policy\ncategory: value_quant_deterministic\nversion: 1.0.0\nrecommended_adapter: deterministic\n---\n\n# Clean Value\nLimit orders only with <= 1.0% Dexter grounding.\n";
    fs::write(&clean_path, clean_md).unwrap();

    let ok_res = publish_template_file(
        &clean_path,
        &client,
        PublishTemplateOptions {
            slug_override: None,
            name_override: None,
            version_override: None,
            visibility: "public".into(),
            changelog: "Initial clean publish".into(),
            dry_run: false,
        },
    )
    .await
    .unwrap();

    match ok_res {
        PublishTemplateOutcome::Published(tpl) => {
            assert_eq!(tpl.slug, "custom-clean-value");
            assert_eq!(tpl.latest_content_sha256.len(), 64);
        }
        other => panic!("expected Published outcome, got {other:?}"),
    }
    assert_eq!(server.recorded().len(), 1);
    assert_eq!(server.recorded()[0].path, "/api/v1/platform/templates");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn readonly_mcp_server_dispatches_all_seven_tools_against_mock_server() {
    let server = MockQuantVibeServer::start().await;
    let client = QuantVibeClient::new(server.base_url(), Some("qv_test_mcp_123456".into())).unwrap();

    // Verify initialize & tools/list
    let list_resp = handle_jsonrpc_request(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        &client,
    )
    .await
    .unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), READ_ONLY_MCP_TOOLS.len());

    // Exercise every single one of the 7 read-only MCP tools end-to-end
    let calls = [
        ("quantvibe_get_quotes", json!({"symbols": ["NVDA", "SPY"]})),
        (
            "quantvibe_get_candlestick",
            json!({"symbol": "NVDA", "interval": "1d", "period": "1mo"}),
        ),
        ("quantvibe_discover_opportunities", json!({})),
        (
            "quantvibe_get_options_chain",
            json!({"symbol": "NVDA", "expiration": "2026-06-19"}),
        ),
        ("quantvibe_get_ground_truth", json!({"symbol": "NVDA"})),
        ("quantvibe_get_desk_card", json!({"symbol": "NVDA"})),
        (
            "quantvibe_get_template",
            json!({"slug": "system-value-core-quant"}),
        ),
    ];

    for (idx, (tool_name, args)) in calls.iter().enumerate() {
        let resp = handle_jsonrpc_request(
            json!({
                "jsonrpc": "2.0",
                "id": idx + 10,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            }),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(
            resp["result"]["isError"],
            json!(false),
            "tool {tool_name} returned error: {resp}"
        );
        assert!(resp["result"]["content"][0]["text"].is_string());
    }

    // All requests issued by MCP server MUST be strictly GET
    for req in server.recorded() {
        assert_eq!(
            req.method, "GET",
            "MCP server issued non-read-only HTTP method {} to {}",
            req.method, req.path
        );
    }
}

#[tokio::test]
async fn openai_compatible_adapter_works_against_mock_chat_completions_endpoint() {
    let server = MockQuantVibeServer::start().await;
    let mut cfg = make_deterministic_config(server.base_url());
    cfg.adapter = AdapterKind::OpenAiCompatible;
    cfg.openai_base_url = format!("{}/v1", server.base_url());
    cfg.openai_model = "gpt-4.1".to_string();

    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();
    let adapter =
        OpenAiCompatibleAdapter::new(&cfg.openai_base_url, &cfg.openai_model, "sk-test-mock-key")
            .unwrap();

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

    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(
        summary.fills_executed[0].quantity,
        FixedDecimal::from_str_exact("4").unwrap()
    );
    assert!(summary.dexter_report.passed);
}

#[tokio::test]
async fn mcp_external_adapter_reads_local_decision_file_cleanly() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    let dir = test_cache_dir();
    let dec_path = dir.join("decision.json");
    let decision_payload = json!({
        "orders": [{
            "symbol": "NVDA",
            "asset_type": "EQUITY",
            "side": "BUY",
            "order_type": "LIMIT",
            "quantity": 3,
            "limit_price": 125.0,
            "order_class": "bracket",
            "take_profit_price": 150.0,
            "stop_loss_price": 112.0,
            "time_in_force": "gtc",
            "rationale": "External local MCP agent decision."
        }],
        "cited_metrics": { "spot_price": 125.0 },
        "ground_truth_snapshot_id": "gt-nvda-001"
    });
    fs::write(&dec_path, decision_payload.to_string()).unwrap();

    let adapter = McpExternalAdapter::new("127.0.0.1:8787", Some(dec_path));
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

    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(
        summary.fills_executed[0].quantity,
        FixedDecimal::from_str_exact("3").unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn example_config_and_all_bundled_templates_pass_strict_dlp_and_validation() {
    let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("agent_config.example.txtpb");
    let cfg = AgentConfig::load_from_path(&example_path).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.adapter, AdapterKind::Deterministic);
    assert_eq!(cfg.broker, Some(BrokerKind::TradeGateway));
    assert_eq!(cfg.normalized_template_slug(), "system-long-term-player");

    let templates = quant_agent::templates::list_bundled_templates();
    assert_eq!(templates.len(), 5);
    for tpl in templates {
        let report = quant_agent::dlp::scan_text(
            &tpl.raw_markdown,
            quant_agent::dlp::DlpScanMode::TemplatePublish,
        );
        assert!(
            report.passed,
            "bundled template {} failed TemplatePublish DLP scan: {:?}",
            tpl.slug, report.violations
        );
    }
}

#[tokio::test]
async fn paper_sim_broker_persists_and_reloads_state_exactly() {
    use quant_agent::broker::Broker;

    let dir = test_cache_dir();
    let state_path = dir.join("paper_sim_state.json");

    {
        let broker = PaperSimBroker::new(10_000.0, Some(state_path.clone())).unwrap();
        let buy = OrderIntent {
            client_order_id: "persist-1".into(),
            symbol: "AAPL".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: FixedDecimal::from_str_exact("5").unwrap(),
            limit_price: Some(FixedDecimal::from_str_exact("201").unwrap()),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: Some("gtc".into()),
            order_class: Some(quant_agent::risk::OrderClass::Bracket),
            take_profit_price: Some(FixedDecimal::from_str_exact("241.20").unwrap()),
            stop_loss_price: Some(FixedDecimal::from_str_exact("180.90").unwrap()),
            stop_loss_limit_price: None,
            rationale: "persistence test".into(),
        };
        broker
            .submit_order(&buy, Some(FixedDecimal::from_str_exact("200").unwrap()))
            .await
            .unwrap();
    }

    let reloaded = PaperSimBroker::new(10_000.0, Some(state_path.clone())).unwrap();
    let snap = reloaded.get_account_snapshot().await.unwrap();
    assert_eq!(snap.positions.len(), 1);
    assert_eq!(snap.positions[0].symbol, "AAPL");
    assert_eq!(
        snap.positions[0].quantity,
        FixedDecimal::from_str_exact("5").unwrap()
    );
    assert_eq!(snap.cash, FixedDecimal::from_str_exact("8999.5").unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_external_adapter_serves_loopback_context_and_accepts_decision_post() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    // Reserve an ephemeral free loopback port
    let temp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind_addr = temp_listener.local_addr().unwrap().to_string();
    drop(temp_listener);

    let adapter = McpExternalAdapter::new(bind_addr.clone(), None);
    let auth_token = adapter.auth_token().to_string();
    let client_url = format!("http://{bind_addr}");

    let poster = tokio::spawn(async move {
        let http = reqwest::Client::new();
        // Wait briefly until mcp_external listener binds
        let mut context_body = String::new();
        for _ in 0..40 {
            if let Ok(resp) = http
                .get(format!("{client_url}/context"))
                .header("Authorization", format!("Bearer {auth_token}"))
                .send()
                .await
            {
                if resp.status().is_success() {
                    context_body = resp.text().await.unwrap();
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            !context_body.is_empty(),
            "failed to fetch /context from mcp_external loopback server"
        );
        assert!(!context_body.contains("ALPACA_SECRET"));

        // P1-2: Verify CSRF Origin, text/plain Content-Type, and bad Bearer token are rejected (401/403)!
        let bad_origin = http
            .post(format!("{client_url}/decision"))
            .header("Authorization", format!("Bearer {auth_token}"))
            .header("Origin", "https://evil.example")
            .json(&json!({"orders": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status().as_u16(), 403);

        let bad_ct = http
            .post(format!("{client_url}/decision"))
            .header("Authorization", format!("Bearer {auth_token}"))
            .header("Content-Type", "text/plain")
            .body(r#"{"orders":[]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ct.status().as_u16(), 403);

        let bad_auth = http
            .post(format!("{client_url}/decision"))
            .header("Authorization", "Bearer wrong-token")
            .json(&json!({"orders": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_auth.status().as_u16(), 401);

        let post_resp = http
            .post(format!("{client_url}/decision"))
            .header("Authorization", format!("Bearer {auth_token}"))
            .json(&json!({
                "orders": [{
                    "symbol": "NVDA",
                    "asset_type": "EQUITY",
                    "side": "BUY",
                    "order_type": "LIMIT",
                    "quantity": 2,
                    "limit_price": 125.0,
                    "order_class": "bracket",
                    "take_profit_price": 150.0,
                    "stop_loss_price": 112.0,
                    "time_in_force": "gtc",
                    "rationale": "Loopback external agent order."
                }],
                "cited_metrics": { "spot_price": 125.0 },
                "ground_truth_snapshot_id": "gt-nvda-001"
            }))
            .send()
            .await
            .unwrap();
        assert!(post_resp.status().is_success());
    });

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
    poster.await.unwrap();

    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(
        summary.fills_executed[0].quantity,
        FixedDecimal::from_str_exact("2").unwrap()
    );
}

// --- Mock Alpaca Broker HTTP Server Tests ---

#[derive(Default)]
struct MockAlpacaState {
    account: Option<Value>,
    positions: Option<Vec<Value>>,
    open_orders: Vec<Value>,
    closed_orders: Vec<Value>,
    clock_open: Option<bool>,
    assets: BTreeMap<String, Value>,
    enforce_held_for_orders: bool,
    reject_cancel_for_id: Option<String>,
    fill_on_cancel_204_id: Option<String>,
    fill_on_cancel_422_id: Option<String>,
    fail_open_orders_poll_after_cancel: bool,
    cancel_seen: bool,
    accepted_symbols: Vec<String>,
    partially_filled_symbols: Vec<String>,
    fail_post_once_after_creating: bool,
}

struct MockAlpacaServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    state: Arc<Mutex<MockAlpacaState>>,
}

impl MockAlpacaServer {
    async fn start() -> Self {
        Self::start_with_state(MockAlpacaState::default()).await
    }

    async fn start_with_state(initial: MockAlpacaState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));
        let state = Arc::new(Mutex::new(initial));
        let reqs_clone = Arc::clone(&requests);
        let state_clone = Arc::clone(&state);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let reqs_ref = Arc::clone(&reqs_clone);
                let state_ref = Arc::clone(&state_clone);
                tokio::spawn(async move {
                    if let Ok(req) = read_http_request(&mut stream).await {
                        reqs_ref.lock().unwrap().push(req.clone());
                        let (status, reason, body) = {
                            let mut st = state_ref.lock().unwrap();
                            route_mock_alpaca(&req, &mut st)
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

fn route_mock_alpaca(
    req: &RecordedRequest,
    state: &mut MockAlpacaState,
) -> (u16, &'static str, String) {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);
    let key_id = req.headers.get("apca-api-key-id").map(String::as_str);
    if !matches!(key_id, Some("PKMOCKKEY1234567890") | Some("AKLIVEKEY1234567890"))
        || req.headers.get("apca-api-secret-key").map(String::as_str)
            != Some("MOCK_ALPACA_SECRET_999")
    {
        return (403, "Forbidden", json!({"message": "unauthorized"}).to_string());
    }

    if req.method == "GET" && path_only == "/v2/account" {
        let acct = state.account.clone().unwrap_or_else(|| {
            json!({
                "status": "ACTIVE",
                "equity": "25000.00",
                "cash": "20000.00",
                "buying_power": "20000.00",
                "last_equity": "24000.00"
            })
        });
        return (200, "OK", acct.to_string());
    }

    if req.method == "GET" && path_only == "/v2/positions" {
        let positions = state.positions.clone().unwrap_or_else(|| {
            vec![json!({
                "symbol": "NVDA260619C00150000",
                "asset_class": "us_option",
                "qty": "2",
                "avg_entry_price": "12.00",
                "current_price": "15.00",
                "market_value": "3000.00",
                "unrealized_pl": "600.00"
            })]
        });
        return (200, "OK", Value::Array(positions).to_string());
    }

    if req.method == "GET" && path_only == "/v2/clock" {
        let is_open = state.clock_open.unwrap_or(true);
        let now = Utc::now().to_rfc3339();
        return (
            200,
            "OK",
            json!({
                "timestamp": now,
                "is_open": is_open,
                "next_open": now,
                "next_close": now
            })
            .to_string(),
        );
    }

    if req.method == "GET" && path_only.starts_with("/v2/assets/") {
        let sym = path_only
            .trim_start_matches("/v2/assets/")
            .to_ascii_uppercase();
        let asset = state.assets.get(&sym).cloned().unwrap_or_else(|| {
            json!({
                "symbol": sym,
                "status": "active",
                "tradable": true,
                "marginable": true,
                "shortable": true,
                "easy_to_borrow": true,
                "fractionable": true,
                "class": "us_equity",
                "name": sym
            })
        });
        return (200, "OK", asset.to_string());
    }

    if req.method == "GET" && path_only == "/v2/orders:by_client_order_id" {
        let cid = req
            .path
            .split("client_order_id=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .unwrap_or("");
        if let Some(found) = state
            .open_orders
            .iter()
            .chain(state.closed_orders.iter())
            .find(|o| o["client_order_id"].as_str() == Some(cid))
        {
            return (200, "OK", found.to_string());
        }
        return (404, "Not Found", json!({"message": "order not found"}).to_string());
    }

    if req.method == "GET" && path_only == "/v2/orders" {
        let query = req.path.split('?').nth(1).unwrap_or("");
        if query.contains("status=open") {
            if state.fail_open_orders_poll_after_cancel && state.cancel_seen {
                return (
                    503,
                    "Service Unavailable",
                    json!({"message": "simulated post-cancel poll 503"}).to_string(),
                );
            }
            return (200, "OK", Value::Array(state.open_orders.clone()).to_string());
        }
        if query.contains("status=closed") {
            return (
                200,
                "OK",
                Value::Array(state.closed_orders.clone()).to_string(),
            );
        }
        if query.contains("status=all") {
            let mut all = state.open_orders.clone();
            all.extend(state.closed_orders.clone());
            return (200, "OK", Value::Array(all).to_string());
        }
    }

    if req.method == "DELETE" && path_only.starts_with("/v2/orders/") {
        let ord_id = path_only.trim_start_matches("/v2/orders/");
        state.cancel_seen = true;
        if state.reject_cancel_for_id.as_deref() == Some(ord_id) {
            return (
                500,
                "Internal Server Error",
                json!({"message": "simulated cancel failure"}).to_string(),
            );
        }
        if state.fill_on_cancel_204_id.as_deref() == Some(ord_id) {
            if let Some(pos) = state
                .open_orders
                .iter()
                .position(|o| o["id"].as_str() == Some(ord_id))
            {
                let mut filled = state.open_orders.remove(pos);
                let qty_str = filled["qty"].as_str().unwrap_or("1").to_string();
                filled["status"] = json!("filled");
                filled["filled_qty"] = json!(qty_str);
                filled["filled_avg_price"] = filled["limit_price"].clone();
                state.closed_orders.push(filled);
                return (204, "No Content", String::new());
            }
        }
        if state.fill_on_cancel_422_id.as_deref() == Some(ord_id) {
            if let Some(pos) = state
                .open_orders
                .iter()
                .position(|o| o["id"].as_str() == Some(ord_id))
            {
                let mut filled = state.open_orders.remove(pos);
                let qty_str = filled["qty"].as_str().unwrap_or("1").to_string();
                filled["status"] = json!("filled");
                filled["filled_qty"] = json!(qty_str);
                filled["filled_avg_price"] = filled["limit_price"].clone();
                state.closed_orders.push(filled);
                return (
                    422,
                    "Unprocessable Entity",
                    json!({"message": "order already filled"}).to_string(),
                );
            }
        }
        if let Some(pos) = state
            .open_orders
            .iter()
            .position(|o| o["id"].as_str() == Some(ord_id))
        {
            let mut canceled = state.open_orders.remove(pos);
            canceled["status"] = json!("canceled");
            state.closed_orders.push(canceled);
            return (204, "No Content", String::new());
        }
        return (
            404,
            "Not Found",
            json!({"message": "order not found"}).to_string(),
        );
    }

    if req.method == "POST" && path_only == "/v2/orders" {
        let body: Value = serde_json::from_str(&req.body).unwrap_or_default();
        let sym = body["symbol"].as_str().unwrap_or("");
        let cid = body["client_order_id"].as_str().unwrap_or("cid");

        if state.enforce_held_for_orders {
            let conflicting: Vec<String> = state
                .open_orders
                .iter()
                .filter(|o| {
                    o["symbol"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(sym))
                })
                .filter_map(|o| o["id"].as_str().map(str::to_string))
                .collect();
            if !conflicting.is_empty() {
                return (
                    403,
                    "Forbidden",
                    json!({
                        "code": 40310000,
                        "available": "0",
                        "existing_qty": "240",
                        "held_for_orders": "240",
                        "message": "insufficient qty available for order",
                        "related_orders": conflicting
                    })
                    .to_string(),
                );
            }
        }

        if state
            .partially_filled_symbols
            .iter()
            .any(|s| s.eq_ignore_ascii_case(sym))
        {
            let ord_id = format!("alp-ord-partial-{sym}");
            let partial = json!({
                "id": ord_id,
                "client_order_id": cid,
                "symbol": sym,
                "asset_class": "us_equity",
                "side": body["side"].as_str().unwrap_or("buy"),
                "type": body["type"].as_str().unwrap_or("limit"),
                "qty": body["qty"].as_str().unwrap_or("10"),
                "limit_price": body["limit_price"].clone(),
                "status": "partially_filled",
                "filled_qty": "2",
                "filled_avg_price": "125.00",
                "filled_at": null
            });
            state.open_orders.push(partial.clone());
            return (200, "OK", partial.to_string());
        }

        if state.fail_post_once_after_creating {
            state.fail_post_once_after_creating = false;
            let ord_id = format!("alp-ord-recovered-{sym}");
            let created = json!({
                "id": ord_id,
                "client_order_id": cid,
                "symbol": sym,
                "asset_class": "us_equity",
                "side": body["side"].as_str().unwrap_or("buy"),
                "type": body["type"].as_str().unwrap_or("limit"),
                "qty": body["qty"].as_str().unwrap_or("1"),
                "limit_price": body["limit_price"].clone(),
                "status": "filled",
                "filled_qty": body["qty"].as_str().unwrap_or("1"),
                "filled_avg_price": "125.10",
                "filled_at": "2026-06-01T15:00:05Z"
            });
            state.closed_orders.push(created);
            return (
                503,
                "Service Unavailable",
                json!({"message": "transient upstream 503 after order accepted"}).to_string(),
            );
        }

        if state.accepted_symbols.iter().any(|s| s.eq_ignore_ascii_case(sym)) {
            let ord_id = format!("alp-ord-accepted-{sym}");
            let new_ord = json!({
                "id": ord_id,
                "client_order_id": cid,
                "symbol": sym,
                "asset_class": "us_equity",
                "side": body["side"].as_str().unwrap_or("buy"),
                "type": body["type"].as_str().unwrap_or("limit"),
                "qty": body["qty"].as_str().unwrap_or("1"),
                "limit_price": body["limit_price"].clone(),
                "status": "accepted",
                "filled_qty": "0",
                "filled_avg_price": null,
                "filled_at": null
            });
            state.open_orders.push(new_ord.clone());
            return (200, "OK", new_ord.to_string());
        }

        return match sym {
            "NVDA" => (
                200,
                "OK",
                json!({
                    "id": "alp-ord-filled-1",
                    "client_order_id": cid,
                    "symbol": "NVDA",
                    "asset_class": "us_equity",
                    "side": body["side"].as_str().unwrap_or("buy"),
                    "type": body["type"].as_str().unwrap_or("limit"),
                    "status": "filled",
                    "filled_qty": body["qty"].as_str().unwrap_or("1"),
                    "filled_avg_price": "125.10",
                    "filled_at": "2026-01-01T15:00:05Z"
                })
                .to_string(),
            ),
            "REST" => (
                200,
                "OK",
                json!({
                    "id": "alp-ord-pending-1",
                    "client_order_id": cid,
                    "symbol": "REST",
                    "asset_class": "us_equity",
                    "side": body["side"].as_str().unwrap_or("buy"),
                    "type": body["type"].as_str().unwrap_or("limit"),
                    "status": "new",
                    "filled_qty": "0",
                    "filled_avg_price": null,
                    "filled_at": null
                })
                .to_string(),
            ),
            "REJ" => (
                200,
                "OK",
                json!({
                    "id": "alp-ord-rejected-1",
                    "client_order_id": cid,
                    "symbol": "REJ",
                    "asset_class": "us_equity",
                    "side": body["side"].as_str().unwrap_or("buy"),
                    "type": body["type"].as_str().unwrap_or("limit"),
                    "status": "rejected",
                    "filled_qty": "0",
                    "filled_avg_price": null,
                    "filled_at": null
                })
                .to_string(),
            ),
            _ => (
                422,
                "Unprocessable Entity",
                json!({"message": "unknown symbol"}).to_string(),
            ),
        };
    }

    if req.method == "GET" && path_only.starts_with("/v2/orders/") {
        let ord_id = path_only.trim_start_matches("/v2/orders/");
        if ord_id == "alp-ord-pending-1" {
            return (
                200,
                "OK",
                json!({
                    "id": "alp-ord-pending-1",
                    "client_order_id": "ord-pending",
                    "symbol": "REST",
                    "asset_class": "us_equity",
                    "side": "buy",
                    "type": "limit",
                    "status": "accepted",
                    "filled_qty": "0",
                    "filled_avg_price": null,
                    "filled_at": null
                })
                .to_string(),
            );
        }
        if let Some(found) = state
            .open_orders
            .iter()
            .chain(state.closed_orders.iter())
            .find(|o| o["id"].as_str() == Some(ord_id))
        {
            return (200, "OK", found.to_string());
        }
    }

    (404, "Not Found", json!({"message": "not found"}).to_string())
}

#[tokio::test]
async fn alpaca_broker_mock_http_handles_filled_pending_rejected_occ_options_and_zero_qv_egress() {
    let alpaca_server = MockAlpacaServer::start().await;
    let qv_server = MockQuantVibeServer::start().await;

    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();

    // 1. Health check & account snapshot with OCC option parsing
    let health = broker.health_check().await.unwrap();
    assert!(health.contains("ACTIVE"));

    let snap = broker.get_account_snapshot().await.unwrap();
    assert_eq!(snap.equity_nav, FixedDecimal::from_str_exact("25000").unwrap());
    assert_eq!(snap.positions.len(), 1);
    assert_eq!(snap.positions[0].asset_type, AssetType::Option);
    assert_eq!(snap.positions[0].option_type.as_deref(), Some("CALL"));
    assert_eq!(
        snap.positions[0].strike,
        Some(FixedDecimal::from_str_exact("150").unwrap())
    );
    assert_eq!(snap.positions[0].expiration.as_deref(), Some("2026-06-19"));

    // 2. Resting limit order MUST return Pending (NEVER fabricate a fake fill!)
    let resting_order = OrderIntent {
        client_order_id: "ord-pending".into(),
        symbol: "REST".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: FixedDecimal::from_str_exact("5").unwrap(),
        limit_price: Some(FixedDecimal::from_str_exact("95").unwrap()),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("gtc".into()),
        order_class: Some(quant_agent::risk::OrderClass::Bracket),
        take_profit_price: Some(FixedDecimal::from_str_exact("114.00").unwrap()),
        stop_loss_price: Some(FixedDecimal::from_str_exact("85.50").unwrap()),
        stop_loss_limit_price: None,
        rationale: "resting passive limit".into(),
    };
    let sub_pending = broker
        .submit_order(&resting_order, Some(FixedDecimal::from_str_exact("100").unwrap()))
        .await
        .unwrap();
    assert!(matches!(
        sub_pending,
        OrderSubmission::Pending { ref status, .. } if status == "accepted"
    ));

    // 3. Rejected order MUST return Err(BrokerError::OrderRejected)
    let rej_order = OrderIntent {
        client_order_id: "ord-rej".into(),
        symbol: "REJ".into(),
        ..resting_order.clone()
    };
    assert!(matches!(
        broker.submit_order(&rej_order, None).await,
        Err(BrokerError::OrderRejected(_))
    ));

    // 4. HTTP 422 error returns BrokerError::HttpStatus { status: 422 }
    let bad_sym = OrderIntent {
        client_order_id: "ord-422".into(),
        symbol: "UNKNOWN".into(),
        ..resting_order.clone()
    };
    assert!(matches!(
        broker.submit_order(&bad_sym, None).await,
        Err(BrokerError::HttpStatus { status: 422, .. })
    ));

    // 5. Full cycle with 3 orders: NVDA (fills), REST (pending), REJ (rejected)
    //    -> NVDA fill MUST still be pushed to QuantVibe, REST creates ZERO phantom fill,
    //       REJ is recorded in orders_rejected, and ZERO Alpaca credentials reach QuantVibe!
    struct MixedBatchAdapter;
    #[async_trait]
    impl DecisionAdapter for MixedBatchAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mk = |id: &str, sym: &str| OrderIntent {
                client_order_id: id.into(),
                symbol: sym.into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: FixedDecimal::from_str_exact("4").unwrap(),
                limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
                stop_price: None,
                option_type: None,
                strike: None,
                expiration: None,
                position_intent: None,
                extended_hours: false,
                time_in_force: Some("gtc".into()),
                order_class: Some(quant_agent::risk::OrderClass::Bracket),
                take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                stop_loss_limit_price: None,
                rationale: "mixed batch test".into(),
            };
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".into(), 125.0);
            cited.insert("REST.spot_price".into(), 125.0);
            cited.insert("REJ.spot_price".into(), 125.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![mk("m-1", "NVDA"), mk("m-2", "REST"), mk("m-3", "REJ")],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "mixed_test".into(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-nvda-001".into(),
            })
        }

        fn name(&self) -> &'static str {
            "mixed_batch"
        }
    }

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.symbols = vec!["NVDA".into(), "REST".into(), "REJ".into()];
    let client =
        QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_alpaca_iso_12345".into())).unwrap();

    let summary = run_once_cycle(&cfg, &client, &broker, &MixedBatchAdapter, CycleOptions::default())
        .await
        .unwrap();

    assert_eq!(summary.orders_approved, 3);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(summary.fills_executed[0].symbol, "NVDA");
    assert_eq!(summary.orders_pending, 1);
    assert_eq!(summary.orders_rejected.len(), 1);
    assert_eq!(summary.orders_rejected[0].code, "BROKER_ORDER_REJECTED");

    // Verify QuantVibe received ONLY the 1 real fill (no phantom fill for REST or REJ)
    // and ZERO Alpaca credentials!
    let qv_reqs = qv_server.recorded();
    let fills_post = qv_reqs
        .iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .expect("expected fills POST for real NVDA fill");
    let fills_json: Value = serde_json::from_str(&fills_post.body).unwrap();
    assert_eq!(fills_json["fills"].as_array().unwrap().len(), 1);
    assert_eq!(fills_json["fills"][0]["symbol"], "NVDA");

    for r in &qv_reqs {
        assert!(!r.body.contains("PKMOCKKEY1234567890"));
        assert!(!r.body.contains("MOCK_ALPACA_SECRET_999"));
        for (k, v) in &r.headers {
            assert!(!k.starts_with("apca-"));
            assert!(!v.contains("PKMOCKKEY1234567890"));
            assert!(!v.contains("MOCK_ALPACA_SECRET_999"));
        }
    }
    assert!(alpaca_server.recorded().len() >= 4);
}

#[tokio::test]
async fn dlp_blocks_secret_hidden_in_cited_metrics_before_any_post_or_broker_fill() {
    struct LeakyMetricAdapter;
    #[async_trait]
    impl DecisionAdapter for LeakyMetricAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert(
                "sk-proj-HiddenMetricKeyLeak123456789012345".into(),
                1.0,
            );
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: "ord-clean".into(),
                    symbol: "NVDA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("2").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "clean rationale".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "test".into(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-nvda-001".into(),
            })
        }

        fn name(&self) -> &'static str {
            "leaky_metric"
        }
    }

    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    let res = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &LeakyMetricAdapter,
        CycleOptions::default(),
    )
    .await;
    assert!(matches!(res, Err(EngineError::DlpBlocked(_))));

    // Zero POSTs and zero broker fills!
    assert!(server.recorded().iter().all(|r| r.method != "POST"));
    assert!(broker.get_account_snapshot().await.unwrap().positions.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn codex_cli_adapter_executes_stub_subprocess_with_stripped_broker_env_and_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    let dir = test_cache_dir();
    let stub_script = dir.join("fake-codex.sh");
    let args_log = dir.join("args.txt");
    let script_body = format!(
        r#"#!/bin/sh
set -eu
printf '%s\n' "$@" > "{}"
# Fail hard if ANY broker env var leaked into child process!
if env | grep -iE '^(ALPACA|APCA|.*BROKER).*=' >/dev/null 2>&1; then
  echo "LEAKED_BROKER_ENV" >&2
  exit 99
fi
# P1-3: Fail hard if child CWD exposes a local .env file from parent process!
if [ -f ".env" ]; then
  echo "LEAKED_PARENT_DOTENV_IN_CWD" >&2
  exit 97
fi
# Verify allowlisted non-broker var arrived
if [ -z "${{QUANTVIBE_API_BASE_URL:-}}" ]; then
  echo "MISSING_QUANTVIBE_API_BASE_URL" >&2
  exit 98
fi
# Consume stdin prompt
cat >/dev/null
# Emit noisy prose with braces around valid decision JSON
cat <<'EOF'
Thinking about {{symbol: NVDA}} setup...
{{"orders":[{{"symbol":"NVDA","asset_type":"EQUITY","side":"BUY","order_type":"LIMIT","quantity":2,"limit_price":125.0,"order_class":"bracket","take_profit_price":150.0,"stop_loss_price":112.0,"time_in_force":"gtc","rationale":"Codex stub order."}}],"cited_metrics":{{"spot_price":125.0}},"ground_truth_snapshot_id":"gt-nvda-001"}}
EOF
"#,
        args_log.display()
    );
    fs::write(&stub_script, script_body).unwrap();
    let mut perms = fs::metadata(&stub_script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&stub_script, perms).unwrap();

    let summary = {
        let _guard = env_lock().lock().await;
        let _scoped = ScopedEnv::set(&[
            ("ALPACA_API_KEY", "PK_CHILD_SHOULD_NOT_SEE"),
            ("ALPACA_SECRET_KEY", "SECRET_CHILD_SHOULD_NOT_SEE"),
            ("APCA_API_KEY_ID", "PK_APCA_STRIP"),
            ("MY_BROKER_TOKEN", "BROKER_STRIP"),
            ("OPENAI_API_KEY", "sk-test-allowed-for-codex"),
        ]);

        let adapter = CodexCliAdapter::new(
            Some(stub_script.to_string_lossy().to_string()),
            Some("gpt-4.1".into()),
        )
        .with_quantvibe_endpoints(&cfg.api_base_url, &cfg.mcp_base_url);

        run_once_cycle(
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
        .unwrap()
    };

    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(
        summary.fills_executed[0].quantity,
        FixedDecimal::from_str_exact("2").unwrap()
    );

    let recorded_args = fs::read_to_string(&args_log).unwrap();
    assert!(recorded_args.contains("--sandbox"));
    assert!(recorded_args.contains("read-only"));
    assert!(recorded_args.contains("--skip-git-repo-check"));
    assert!(recorded_args.contains("mcp_servers.quantvibe.command="));
    assert!(recorded_args.contains(r#"mcp_servers.quantvibe.args=["mcp-serve"]"#));

    // Also verify subprocess timeout kills hung Codex process cleanly
    let hang_script = dir.join("hang-codex.sh");
    fs::write(&hang_script, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut hperms = fs::metadata(&hang_script).unwrap().permissions();
    hperms.set_mode(0o755);
    fs::set_permissions(&hang_script, hperms).unwrap();

    let timeout_adapter = CodexCliAdapter::new(
        Some(hang_script.to_string_lossy().to_string()),
        None,
    )
    .with_timeout(std::time::Duration::from_millis(200));

    let timeout_res = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &timeout_adapter,
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await;
    assert!(matches!(
        timeout_res,
        Err(EngineError::Adapter(AdapterError::Timeout(_)))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn cli_binary_run_once_and_daemon_sigterm_work_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_quant-agent");
    let server = MockQuantVibeServer::start().await;
    let alpaca_server = MockAlpacaServer::start().await;
    let dir = test_cache_dir();
    let cfg_path = dir.join("agent_config.txtpb");
    let appr_path = dir.join("approvals.json");
    let ledger_path = dir.join("velocity.json");
    let cfg_body = format!(
        r#"
agent_id: "cli-e2e-agent"
template_slug: "value-core-quant"
adapter: "deterministic"
interval_seconds: 60
execution_env: "paper"
api_base_url: "{}"
mcp_base_url: "https://mcp.quantvibe.app"
alpaca_paper: true
symbols: ["NVDA"]
broker: "alpaca"
push_telemetry: true
commit_intents: true
approval_queue_path: "{}"
velocity_ledger_path: "{}"
"#,
        server.base_url(),
        appr_path.display(),
        ledger_path.display()
    );
    fs::write(&cfg_path, cfg_body).unwrap();

    // 1. `quant-agent run --once --dry-run` works with PaperSim preview and zero Alpaca keys
    let dry_out = tokio::process::Command::new(bin)
        .arg("run")
        .arg("--once")
        .arg("--dry-run")
        .arg("--no-telemetry")
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("OPENAI_API_KEY")
        .env_remove("ALPACA_API_KEY")
        .env_remove("ALPACA_SECRET_KEY")
        .output()
        .await
        .unwrap();
    assert!(
        dry_out.status.success(),
        "run --once --dry-run failed: stderr={}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["broker"], "paper_sim");
    assert_eq!(dry_json["dry_run"], true);

    // 2. `quant-agent doctor` passes when real/mock Alpaca credentials + QuantVibe API are valid
    let doc_out = tokio::process::Command::new(bin)
        .arg("doctor")
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("OPENAI_API_KEY")
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .env("ALPACA_BASE_URL", alpaca_server.base_url())
        .env("QUANTVIBE_API_KEY", "qv_test_cli_doctor_12345")
        .output()
        .await
        .unwrap();
    assert!(
        doc_out.status.success(),
        "doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );

    // 3. `quant-agent run --once` subprocess test against Alpaca (zero OPENAI_API_KEY, deterministic mode!)
    let run_out = tokio::process::Command::new(bin)
        .arg("run")
        .arg("--once")
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("OPENAI_API_KEY")
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .env("ALPACA_BASE_URL", alpaca_server.base_url())
        .env("QUANTVIBE_API_KEY", "qv_test_cli_run_12345")
        .output()
        .await
        .unwrap();
    assert!(
        run_out.status.success(),
        "run --once failed: stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let summary_json: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(summary_json["agent_id"], "cli-e2e-agent");
    assert_eq!(summary_json["broker"], "alpaca_paper");
    assert_eq!(summary_json["orders_approved"], 1);
    assert_eq!(summary_json["telemetry_pushed"], true);

    // 4. `quant-agent daemon` subprocess test using QUANTVIBE_AGENT_CONFIG_TXTPB + SIGTERM shutdown
    let pre_count = server.recorded().len();
    let mut child = tokio::process::Command::new(bin)
        .arg("daemon")
        .env_remove("OPENAI_API_KEY")
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .env("ALPACA_BASE_URL", alpaca_server.base_url())
        .env("QUANTVIBE_AGENT_CONFIG_TXTPB", &cfg_path)
        .env("QUANTVIBE_API_KEY", "qv_test_cli_daemon_12345")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for daemon's first cycle to finish pushing `/telemetry/runs`
    let mut saw_run_post = false;
    for _ in 0..80 {
        let recs = server.recorded();
        if recs.len() > pre_count
            && recs[pre_count..]
                .iter()
                .any(|r| r.method == "POST" && r.path.ends_with("/telemetry/runs"))
        {
            saw_run_post = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(saw_run_post, "daemon did not complete first telemetry cycle");

    // Send SIGTERM and confirm graceful exit 0
    let pid = child.id().expect("daemon child must have pid");
    let kill_status = tokio::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .await
        .unwrap();
    assert!(kill_status.success());

    let daemon_status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .expect("daemon did not exit within 5s after SIGTERM")
        .unwrap();
    assert!(
        daemon_status.success(),
        "daemon exited non-zero on SIGTERM: {daemon_status}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn openai_compatible_e2e_handles_quirky_llm_json_telemetry_and_response_format_fallback() {
    let qv_server = MockQuantVibeServer::start().await;

    // Mock OpenAI-compatible gateway that rejects `response_format` once (400) and then returns
    // fenced real-world LLM JSON with prose `thinking_process`, string `reviewed_investments`,
    // `"qty": "4"`, `"limit_price": "125.00"`, lowercase `side`/`order_type`, and string `cited_metrics`.
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_requests = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));
    let llm_reqs_clone = Arc::clone(&llm_requests);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = llm_listener.accept().await {
            let reqs_ref = Arc::clone(&llm_reqs_clone);
            tokio::spawn(async move {
                if let Ok(req) = read_http_request(&mut stream).await {
                    reqs_ref.lock().unwrap().push(req.clone());
                    let body_json: Value = serde_json::from_str(&req.body).unwrap_or_default();
                    let (status, reason, resp_body) = if body_json.get("response_format").is_some()
                    {
                        (
                            400,
                            "Bad Request",
                            json!({
                                "error": {
                                    "message": "Unsupported parameter: response_format json_object"
                                }
                            })
                            .to_string(),
                        )
                    } else {
                        let decision_payload = json!({
                            "orders": [{
                                "symbol": "nvda",
                                "asset_type": "equity",
                                "side": "buy",
                                "order_type": "limit",
                                "qty": "4",
                                "limit_price": "125.00",
                                "stop_price": "",
                                "order_class": "bracket",
                                "take_profit_price": "150.00",
                                "stop_loss_price": "112.00",
                                "time_in_force": "gtc",
                                "rationale": "Grounded value allocation."
                            }],
                            "run_analysis": {
                                "schema_version": "1",
                                "decision_mode": "openai_compatible",
                                "reviewed_investments": "NVDA",
                                "thinking_process": "1. Verified NVDA spot $125.00 and ROIC 28.4%.\n2. Proposed 4-share BUY LIMIT at $125.00."
                            },
                            "cited_metrics": {
                                "spot_price": "125.00",
                                "roic_5y_median": "28.4%"
                            },
                            "ground_truth_snapshot_id": "gt-nvda-001"
                        });
                        (
                            200,
                            "OK",
                            json!({
                                "id": "chatcmpl-quirky-1",
                                "choices": [{
                                    "index": 0,
                                    "message": {
                                        "role": "assistant",
                                        "content": format!("Here is my analysis:\n```json\n{}\n```", decision_payload)
                                    }
                                }]
                            })
                            .to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = "ag_value-core".to_string();
    cfg.template_slug = "system-value-core".to_string();
    cfg.adapter = AdapterKind::OpenAiCompatible;
    cfg.openai_base_url = format!("http://{llm_addr}/v1");
    cfg.openai_model = "gpt-reserve".to_string();

    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_llm_e2e_12345".into()))
        .unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();
    let adapter =
        OpenAiCompatibleAdapter::new(&cfg.openai_base_url, &cfg.openai_model, "sk-test-mock-key")
            .unwrap();

    let summary = run_once_cycle(&cfg, &client, &broker, &adapter, CycleOptions::default())
        .await
        .unwrap();

    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert_eq!(
        summary.fills_executed[0].quantity,
        FixedDecimal::from_str_exact("4").unwrap()
    );
    assert!(summary.dexter_report.passed);
    assert!(summary.telemetry_pushed);

    // Verify gateway received initial request with response_format, then fallback without it,
    // and system prompt contained explicit schema instructions.
    let sent_llm = llm_requests.lock().unwrap().clone();
    assert_eq!(sent_llm.len(), 2);
    let first_body: Value = serde_json::from_str(&sent_llm[0].body).unwrap();
    let second_body: Value = serde_json::from_str(&sent_llm[1].body).unwrap();
    assert_eq!(first_body["response_format"]["type"], "json_object");
    assert!(second_body.get("response_format").is_none());
    let sys_prompt = first_body["messages"][0]["content"].as_str().unwrap();
    assert!(sys_prompt.contains("\"thinking_process\": ["));
    assert!(sys_prompt.contains("\"reviewed_investments\": ["));
    assert!(sys_prompt.contains("\"key_metrics\": ["));

    // Verify telemetry `/telemetry/runs` payload has valid structured arrays for Protobuf wire parity
    let qv_reqs = qv_server.recorded();
    let run_post = qv_reqs
        .iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/telemetry/runs"))
        .expect("expected POST /telemetry/runs");
    let run_body: Value = serde_json::from_str(&run_post.body).unwrap();
    assert_eq!(run_body["run_analysis"]["thinking_process"].as_array().unwrap().len(), 1);
    assert_eq!(
        run_body["run_analysis"]["reviewed_investments"][0]["symbol"],
        "NVDA"
    );
    assert_eq!(run_body["cited_metrics"]["spot_price"], 125.0);
    assert_eq!(run_body["cited_metrics"]["roic_5y_median"], 28.4);
}

#[tokio::test]
async fn telemetry_cited_metrics_strips_accounting_fields_and_fetches_traded_symbol_gt() {
    struct MultiSymbolAccountingAdapter;
    #[async_trait]
    impl DecisionAdapter for MultiSymbolAccountingAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert("SPY.spot_price".to_string(), 125.0);
            cited.insert("SOXL.spot_price".to_string(), 125.0);
            cited.insert("SOXL.roic_5y_median".to_string(), 28.4);
            cited.insert("account.cash".to_string(), 10_000.0);
            cited.insert("SOXL.average_cost".to_string(), 120.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: "ord-soxl-1".to_string(),
                    symbol: "SOXL".to_string(),
                    asset_type: AssetType::Etf,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("4").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".to_string()),
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.00").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Tactical semiconductor momentum.".to_string(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "openai_compatible".to_string(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-spy-001".to_string(),
            })
        }

        fn name(&self) -> &'static str {
            "multi_sym_accounting_stub"
        }
    }

    let server = MockQuantVibeServer::start().await;
    let mut cfg = make_deterministic_config(server.base_url());
    cfg.agent_id = "ag_short-term-alpha".to_string();
    cfg.symbols = vec!["SPY".to_string()];

    let client =
        QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_multisym_12345".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &MultiSymbolAccountingAdapter,
        CycleOptions::default(),
    )
    .await
    .unwrap();

    assert!(summary.dexter_report.passed);
    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.fills_executed.len(), 1);
    assert!(summary.telemetry_pushed);

    let reqs = server.recorded();
    assert!(
        reqs.iter()
            .any(|r| r.method == "GET" && r.path == "/api/v1/platform/ground-truth/SOXL"),
        "expected engine to fetch /platform/ground-truth/SOXL for traded symbol"
    );
    let run_post = reqs
        .iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/telemetry/runs"))
        .expect("expected POST /telemetry/runs");
    let run_body: Value = serde_json::from_str(&run_post.body).unwrap();
    let cited = run_body["cited_metrics"].as_object().unwrap();
    assert_eq!(cited.get("SPY.spot_price").and_then(Value::as_f64), Some(125.0));
    assert_eq!(cited.get("SOXL.spot_price").and_then(Value::as_f64), Some(125.0));
    assert_eq!(cited.get("SOXL.roic_5y_median").and_then(Value::as_f64), Some(28.4));
    assert!(!cited.contains_key("account.cash"));
    assert!(!cited.contains_key("SOXL.average_cost"));
}

#[tokio::test]
async fn bug1_regression_no_paper_sim_fallback_and_fail_closed_alpaca_enforcement() {
    // 1. Direct build_broker_from_config checks (missing creds + explicit paper_sim)
    {
        let _guard = env_lock().lock().await;
        let _scoped = ScopedEnv::set(&[("ALPACA_API_KEY", ""), ("ALPACA_SECRET_KEY", "")]);

        let mut cfg = make_deterministic_config("http://127.0.0.1:1".into());
        cfg.broker = None;
        let err_missing_omitted = build_broker_from_config(&cfg, CycleOptions::default())
            .err()
            .expect("omitted broker without Alpaca creds must fail closed");
        assert!(matches!(err_missing_omitted, BrokerError::MissingCredentials(_)));

        cfg.broker = Some(BrokerKind::Alpaca);
        let err_missing_alpaca = build_broker_from_config(&cfg, CycleOptions::default())
            .err()
            .expect("alpaca broker without creds must fail closed");
        assert!(matches!(err_missing_alpaca, BrokerError::MissingCredentials(_)));
    }

    {
        let _guard = env_lock().lock().await;
        let _scoped = ScopedEnv::set(&[
            ("ALPACA_API_KEY", "PKMOCKKEY1234567890"),
            ("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999"),
        ]);

        let mut cfg = make_deterministic_config("http://127.0.0.1:1".into());
        cfg.broker = Some(BrokerKind::PaperSim);
        let err_papersim = build_broker_from_config(&cfg, CycleOptions::default())
            .err()
            .expect("explicit paper_sim outside --dry-run must fail closed");
        assert!(matches!(err_papersim, BrokerError::PaperSimDisallowed(_)));

        // --dry-run explicitly allows PaperSim preview
        let dry_broker = build_broker_from_config(
            &cfg,
            CycleOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .expect("paper_sim is allowed under --dry-run");
        assert_eq!(dry_broker.name(), "paper_sim");
    }

    // 2. Subprocess CLI tests for run, daemon, and doctor fail closed (exit non-zero)
    let bin = env!("CARGO_BIN_EXE_quant-agent");
    let alpaca_server = MockAlpacaServer::start().await;
    let dir = test_cache_dir();

    let cfg_default_broker = dir.join("default_broker.txtpb");
    fs::write(
        &cfg_default_broker,
        r#"
agent_id: "bug1-cli-check"
template_slug: "value-core-quant"
adapter: "deterministic"
interval_seconds: 60
execution_env: "paper"
alpaca_paper: true
"#,
    )
    .unwrap();

    let cfg_paper_sim = dir.join("paper_sim.txtpb");
    fs::write(
        &cfg_paper_sim,
        r#"
agent_id: "bug1-papersim-check"
template_slug: "value-core-quant"
adapter: "deterministic"
interval_seconds: 60
execution_env: "paper"
alpaca_paper: true
broker: "paper_sim"
"#,
    )
    .unwrap();

    // Missing ALPACA_* in run (non-dry-run) -> non-zero
    let run_missing = tokio::process::Command::new(bin)
        .args(["run", "--once", "--config"])
        .arg(&cfg_default_broker)
        .env_remove("ALPACA_API_KEY")
        .env_remove("ALPACA_SECRET_KEY")
        .output()
        .await
        .unwrap();
    assert!(!run_missing.status.success());
    assert!(String::from_utf8_lossy(&run_missing.stderr).contains("ALPACA_API_KEY"));

    // Missing ALPACA_* in daemon -> non-zero immediately
    let daemon_missing = tokio::process::Command::new(bin)
        .args(["daemon", "--config"])
        .arg(&cfg_default_broker)
        .env_remove("ALPACA_API_KEY")
        .env_remove("ALPACA_SECRET_KEY")
        .output()
        .await
        .unwrap();
    assert!(!daemon_missing.status.success());

    // Explicit broker: "paper_sim" in run & daemon (even with Alpaca keys present) -> non-zero
    let run_papersim = tokio::process::Command::new(bin)
        .args(["run", "--once", "--config"])
        .arg(&cfg_paper_sim)
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .output()
        .await
        .unwrap();
    assert!(!run_papersim.status.success());
    assert!(String::from_utf8_lossy(&run_papersim.stderr).contains("paper_sim"));

    let daemon_papersim = tokio::process::Command::new(bin)
        .args(["daemon", "--config"])
        .arg(&cfg_paper_sim)
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .output()
        .await
        .unwrap();
    assert!(!daemon_papersim.status.success());

    // doctor with missing keys -> non-zero
    let doctor_missing = tokio::process::Command::new(bin)
        .args(["doctor", "--config"])
        .arg(&cfg_default_broker)
        .env_remove("ALPACA_API_KEY")
        .env_remove("ALPACA_SECRET_KEY")
        .env_remove("QUANTVIBE_API_KEY")
        .output()
        .await
        .unwrap();
    assert!(!doctor_missing.status.success());

    // doctor with invalid Alpaca credentials against MockAlpacaServer -> non-zero
    let doctor_bad_creds = tokio::process::Command::new(bin)
        .args(["doctor", "--config"])
        .arg(&cfg_default_broker)
        .env("ALPACA_API_KEY", "PKWRONGKEY00000000")
        .env("ALPACA_SECRET_KEY", "WRONG_SECRET")
        .env("ALPACA_BASE_URL", alpaca_server.base_url())
        .env_remove("QUANTVIBE_API_KEY")
        .output()
        .await
        .unwrap();
    assert!(!doctor_bad_creds.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bug2_regression_reconcile_open_orders_cancels_conflicting_40310000_and_skips_duplicate() {
    let qv_server = MockQuantVibeServer::start().await;

    // Seed MockAlpacaServer reproducing ag_long-term-player (SHY +240) and
    // ag_short-term-alpha (SOXL -200) with resting open orders AND strict 40310000 enforcement!
    let agent_prefix = agent_order_id_prefix("ag_long-term-player");
    let alpaca_server = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "status": "ACTIVE",
            "equity": "100000.00",
            "cash": "60000.00",
            "buying_power": "60000.00",
            "last_equity": "100000.00"
        })),
        positions: Some(vec![
            json!({
                "symbol": "SHY",
                "asset_class": "us_equity",
                "qty": "240",
                "avg_entry_price": "82.60",
                "current_price": "82.50",
                "market_value": "19800.00",
                "unrealized_pl": "-24.00"
            }),
            json!({
                "symbol": "SOXL",
                "asset_class": "us_equity",
                "qty": "-200",
                "avg_entry_price": "126.00",
                "current_price": "125.00",
                "market_value": "-25000.00",
                "unrealized_pl": "200.00"
            }),
        ]),
        open_orders: vec![
            json!({
                "id": "16f24727-5739-4b28-b622-ab3a15460db9",
                "client_order_id": format!("{agent_prefix}prev-shy-sell"),
                "symbol": "SHY",
                "asset_class": "us_equity",
                "side": "sell",
                "type": "limit",
                "qty": "240",
                "filled_qty": "0",
                "limit_price": "82.50",
                "status": "accepted"
            }),
            json!({
                "id": "a2edbc87-6b67-4558-a745-491dcfccef0d",
                "client_order_id": format!("{agent_prefix}prev-soxl-cover"),
                "symbol": "SOXL",
                "asset_class": "us_equity",
                "side": "buy",
                "type": "limit",
                "qty": "200",
                "filled_qty": "0",
                "limit_price": "125.00",
                "status": "new"
            }),
        ],
        closed_orders: vec![],
        enforce_held_for_orders: true,
        accepted_symbols: vec!["SHY".into(), "SOXL".into()],
        ..Default::default()
    })
    .await;

    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();

    struct ReconcileTestAdapter {
        saw_open_orders: Arc<Mutex<Vec<String>>>,
    }
    #[async_trait]
    impl DecisionAdapter for ReconcileTestAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            *self.saw_open_orders.lock().unwrap() =
                ctx.open_orders.iter().map(|o| o.symbol.clone()).collect();

            let mut cited = BTreeMap::new();
            cited.insert("SHY.spot_price".into(), 82.50);
            cited.insert("SOXL.spot_price".into(), 125.0);

            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![
                    // 1. Conflicting replacement on SHY (price changed 82.50 -> 82.20, > 0.1% diff)
                    OrderIntent {
                        client_order_id: "new-shy-sell".into(),
                        symbol: "SHY".into(),
                        asset_type: AssetType::Etf,
                        side: OrderSide::Sell,
                        order_type: OrderType::Limit,
                        quantity: FixedDecimal::from_str_exact("240").unwrap(),
                        limit_price: Some(FixedDecimal::from_str_exact("82.20").unwrap()),
                        stop_price: None,
                        option_type: None,
                        strike: None,
                        expiration: None,
                        position_intent: None,
                        extended_hours: false,
                        time_in_force: None,
                        order_class: None,
                        take_profit_price: None,
                        stop_loss_price: None,
                        stop_loss_limit_price: None,
                        rationale: "Reprice resting SHY sell closer to bid.".into(),
                    },
                    // 2. Identical resting order on SOXL (BUY 200 @ 125.00) -> MUST be skipped!
                    OrderIntent {
                        client_order_id: "dup-soxl-cover".into(),
                        symbol: "SOXL".into(),
                        asset_type: AssetType::Etf,
                        side: OrderSide::Buy,
                        order_type: OrderType::Limit,
                        quantity: FixedDecimal::from_str_exact("200").unwrap(),
                        limit_price: Some(FixedDecimal::from_str_exact("125.00").unwrap()),
                        stop_price: None,
                        option_type: None,
                        strike: None,
                        expiration: None,
                        position_intent: None,
                        extended_hours: false,
                        time_in_force: None,
                        order_class: None,
                        take_profit_price: None,
                        stop_loss_price: None,
                        stop_loss_limit_price: None,
                        rationale: "Cover SOXL short at identical limit.".into(),
                    },
                ],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "reconcile_test".into(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-shy-001".into(),
            })
        }

        fn name(&self) -> &'static str {
            "reconcile_test"
        }
    }

    let saw_open = Arc::new(Mutex::new(Vec::new()));
    let adapter = ReconcileTestAdapter {
        saw_open_orders: Arc::clone(&saw_open),
    };

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = "ag_long-term-player".into();
    cfg.template_slug = "system-long-term-player".into();
    cfg.broker = Some(BrokerKind::Alpaca);
    cfg.symbols = vec!["SHY".into(), "SOXL".into()];

    let client =
        QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_reconcile_12345".into())).unwrap();

    let summary = run_once_cycle(&cfg, &client, &broker, &adapter, CycleOptions::default())
        .await
        .expect("cycle must succeed with zero 40310000 rejection");

    // Adapter saw both resting open orders in CycleContext
    let seen = saw_open.lock().unwrap().clone();
    assert!(seen.contains(&"SHY".to_string()));
    assert!(seen.contains(&"SOXL".to_string()));

    // SHY old sell cancelled -> new SHY sell submitted cleanly (pending); SOXL duplicate skipped!
    assert_eq!(summary.orders_proposed, 2);
    assert_eq!(summary.orders_cancelled, 1);
    assert_eq!(summary.orders_skipped_duplicate, 1);
    assert_eq!(summary.orders_approved, 1);
    assert_eq!(summary.orders_pending, 1);
    assert!(
        summary.orders_rejected.is_empty(),
        "unexpected rejections: {:?}",
        summary.orders_rejected
    );

    let alpaca_reqs = alpaca_server.recorded();
    assert!(
        alpaca_reqs
            .iter()
            .any(|r| r.method == "GET" && r.path.starts_with("/v2/orders?status=open")),
        "expected GET /v2/orders?status=open"
    );
    assert!(
        alpaca_reqs.iter().any(|r| {
            r.method == "DELETE"
                && r.path == "/v2/orders/16f24727-5739-4b28-b622-ab3a15460db9"
        }),
        "expected DELETE for replaced SHY open order"
    );
    assert!(
        !alpaca_reqs.iter().any(|r| {
            r.method == "DELETE"
                && r.path == "/v2/orders/a2edbc87-6b67-4558-a745-491dcfccef0d"
        }),
        "must NOT cancel identical resting SOXL open order"
    );
    let post_orders: Vec<&RecordedRequest> = alpaca_reqs
        .iter()
        .filter(|r| r.method == "POST" && r.path == "/v2/orders")
        .collect();
    assert_eq!(post_orders.len(), 1);
    let posted_body: Value = serde_json::from_str(&post_orders[0].body).unwrap();
    assert_eq!(posted_body["symbol"], "SHY");
    assert_eq!(posted_body["limit_price"], "82.2");

    // Inspect mock broker state directly: old SHY replaced by new SHY, SOXL preserved
    {
        let st = alpaca_server.state.lock().unwrap();
        let ids: Vec<&str> = st
            .open_orders
            .iter()
            .filter_map(|o| o["id"].as_str())
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&"alp-ord-accepted-SHY"));
        assert!(ids.contains(&"a2edbc87-6b67-4558-a745-491dcfccef0d"));
    }

    // Cycle 2: opposite-side BUY on SHY cancels resting SELL SHY first -> zero 40310000
    struct OppositeSideBuyShyAdapter;
    #[async_trait]
    impl DecisionAdapter for OppositeSideBuyShyAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert("SHY.spot_price".into(), 82.50);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: "opp-shy-buy".into(),
                    symbol: "SHY".into(),
                    asset_type: AssetType::Etf,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("10").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("82.10").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("90.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("76.00").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Flip SHY order side to BUY.".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "opposite_side_test".into(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-shy-001".into(),
            })
        }

        fn name(&self) -> &'static str {
            "opposite_side_test"
        }
    }

    let s2 = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &OppositeSideBuyShyAdapter,
        CycleOptions::default(),
    )
    .await
    .expect("opposite-side reconciliation must cancel resting SELL and succeed");
    assert_eq!(s2.orders_cancelled, 1);
    assert_eq!(s2.orders_approved, 1);
    assert_eq!(s2.orders_pending, 1);
    assert!(s2.orders_rejected.is_empty());
}

#[tokio::test]
async fn bug3_regression_delayed_alpaca_fills_sync_idempotently_with_zero_secret_leak() {
    let qv_server = MockQuantVibeServer::start().await;
    let agent_prefix = agent_order_id_prefix("ag_long-term-player");
    let alpaca_server = MockAlpacaServer::start_with_state(MockAlpacaState {
        closed_orders: vec![
            json!({
                "id": "delayed-fill-uuid-001",
                "client_order_id": format!("{agent_prefix}prev-shy-order"),
                "symbol": "SHY",
                "asset_class": "us_equity",
                "side": "buy",
                "type": "limit",
                "qty": "240",
                "filled_qty": "240",
                "filled_avg_price": "82.40",
                "filled_at": "2026-12-05T16:20:00Z",
                "status": "filled"
            }),
            json!({
                "id": "canceled-zero-fill-002",
                "client_order_id": format!("{agent_prefix}prev-v-canceled"),
                "symbol": "V",
                "asset_class": "us_equity",
                "side": "buy",
                "type": "limit",
                "qty": "24",
                "filled_qty": "0",
                "filled_avg_price": null,
                "filled_at": null,
                "status": "canceled"
            }),
            json!({
                "id": "delayed-opt-uuid-003",
                "client_order_id": format!("{agent_prefix}prev-opt-order"),
                "symbol": "NVDA260619C00150000",
                "asset_class": "us_option",
                "side": "sell",
                "type": "limit",
                "qty": "2",
                "filled_qty": "2",
                "filled_avg_price": "12.50",
                "filled_at": "2026-12-05T16:25:00Z",
                "status": "filled"
            }),
            // P1-1: Foreign manual closed trade MUST be excluded from agent delayed fill sync!
            json!({
                "id": "foreign-manual-trade-999",
                "client_order_id": "manual-user-order-999",
                "symbol": "AAPL",
                "asset_class": "us_equity",
                "side": "buy",
                "type": "limit",
                "qty": "100",
                "filled_qty": "100",
                "filled_avg_price": "195.00",
                "filled_at": "2026-12-05T16:30:00Z",
                "status": "filled"
            }),
        ],
        ..Default::default()
    })
    .await;

    struct StandPatAdapter;
    #[async_trait]
    impl DecisionAdapter for StandPatAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "stand_pat_test".into(),
                    ..Default::default()
                },
                cited_metrics: BTreeMap::new(),
                ground_truth_snapshot_id: "gt-shy-001".into(),
            })
        }

        fn name(&self) -> &'static str {
            "stand_pat_test"
        }
    }

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = "ag_long-term-player".into();
    cfg.broker = Some(BrokerKind::Alpaca);
    cfg.symbols = vec!["SHY".into()];

    let client =
        QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_delayed_fills_12345".into()))
            .unwrap();

    // Cycle 1: broker #1 fetches closed orders and pushes 2 delayed fills (ignoring canceled 0-fill order)
    let broker1 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();
    let s1 = run_once_cycle(&cfg, &client, &broker1, &StandPatAdapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s1.delayed_fills_synced, 2);
    assert!(s1.fills_executed.is_empty());

    // Cycle 2 on same broker1 instance (daemon loop): already-synced cache avoids duplicate POST
    let s2 = run_once_cycle(&cfg, &client, &broker1, &StandPatAdapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s2.delayed_fills_synced, 0);

    // Cycle 3 on fresh broker2 instance (simulating pod restart with persisted runtime state):
    // P1-6 persistent fill-sync cursor skips already-synced fills so restarts NEVER re-push the
    // historical backlog every cycle!
    let broker2 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();
    let s3 = run_once_cycle(&cfg, &client, &broker2, &StandPatAdapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(
        s3.delayed_fills_synced, 0,
        "persisted fill-sync state must avoid re-pushing already-synced backlog on pod restart"
    );

    // Cycle 4 after removing the local runtime state file (fresh ephemeral volume) on broker3:
    // emits IDENTICAL deterministic client_fill_ids ("alpaca-<order_id>") with a fresh Idempotency-Key!
    let state_path = quant_agent::state::resolve_runtime_state_path(&cfg);
    let _ = fs::remove_file(&state_path);
    let broker3 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();
    let s4 = run_once_cycle(&cfg, &client, &broker3, &StandPatAdapter, CycleOptions::default())
        .await
        .unwrap();
    assert_eq!(s4.delayed_fills_synced, 2);

    let qv_reqs = qv_server.recorded();
    let fill_posts: Vec<&RecordedRequest> = qv_reqs
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .collect();
    // Exactly 2 fill sync POSTs (Cycle 1 + Cycle 4 after state reset; Cycles 2 & 3 skipped!)
    assert_eq!(fill_posts.len(), 2);

    let body1: Value = serde_json::from_str(&fill_posts[0].body).unwrap();
    let body3: Value = serde_json::from_str(&fill_posts[1].body).unwrap();
    assert_eq!(body1["fills"].as_array().unwrap().len(), 2);
    assert_eq!(body1["fills"][0]["client_fill_id"], "alpaca-delayed-fill-uuid-001");
    assert_eq!(
        body1["fills"][0]["broker_order_ref"],
        "delayed-fill-uuid-001"
    );
    assert_eq!(body1["fills"][0]["symbol"], "SHY");
    assert_eq!(body1["fills"][0]["intent_commit_id"], "");
    assert_eq!(body1["fills"][0]["intent_reveal_nonce"], "");
    assert_eq!(body1["fills"][1]["client_fill_id"], "alpaca-delayed-opt-uuid-003");
    assert_eq!(body1["fills"][1]["asset_type"], "OPTION");
    assert_eq!(body1["fills"][1]["option_type"], "CALL");
    assert_eq!(body1["fills"][1]["expiration"], "2026-06-19");
    assert_eq!(body1["fills"][1]["notional"]["units"], 2500);
    // Deterministic client_fill_id parity across pod restarts
    assert_eq!(body1["fills"][0]["client_fill_id"], body3["fills"][0]["client_fill_id"]);
    assert_eq!(body1["fills"][1]["client_fill_id"], body3["fills"][1]["client_fill_id"]);
    // Separate per-request Idempotency-Key headers
    assert_ne!(
        fill_posts[0].headers.get("idempotency-key"),
        fill_posts[1].headers.get("idempotency-key")
    );

    // Zero Alpaca credentials leaked to QuantVibe
    for req in &qv_reqs {
        assert!(!req.body.contains("PKMOCKKEY1234567890"));
        assert!(!req.body.contains("MOCK_ALPACA_SECRET_999"));
        for (hname, hval) in &req.headers {
            assert!(!hname.starts_with("apca-"));
            assert!(!hname.contains("alpaca"));
            assert!(!hname.contains("broker"));
            assert!(!hval.contains("PKMOCKKEY1234567890"));
            assert!(!hval.contains("MOCK_ALPACA_SECRET_999"));
        }
    }
}


// =============================================================================
// Dedicated Live-Market Alpaca & Real-Money Hardening Regression Suite
// =============================================================================

#[tokio::test]
async fn p0_1_foreign_manual_stop_loss_is_never_cancelled_and_conflicts_fail_closed() {
    let qv_server = MockQuantVibeServer::start().await;
    let alpaca_server = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "account_number": "PA123456789",
            "status": "ACTIVE",
            "equity": "100000.00",
            "cash": "50000.00",
            "buying_power": "50000.00",
            "non_marginable_buying_power": "50000.00",
            "last_equity": "100000.00"
        })),
        positions: Some(vec![json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "qty": "500",
            "avg_entry_price": "120.00",
            "current_price": "125.00",
            "market_value": "62500.00",
            "unrealized_pl": "2500.00"
        })]),
        open_orders: vec![json!({
            "id": "manual-sl-order-id-1",
            "client_order_id": "manual-sl-1",
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "sell",
            "type": "stop_limit",
            "qty": "500",
            "filled_qty": "0",
            "stop_price": "115.00",
            "limit_price": "114.00",
            "status": "accepted"
        })],
        accepted_symbols: vec!["AAPL".into()],
        ..Default::default()
    })
    .await;

    struct ProposeAaplAdapter;
    #[async_trait]
    impl DecisionAdapter for ProposeAaplAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert("AAPL.spot_price".into(), 125.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: "spoofed-llm-order-id-should-be-ignored".into(),
                    symbol: "AAPL".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Sell,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("50").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: None,
                    order_class: None,
                    take_profit_price: None,
                    stop_loss_price: None,
                    stop_loss_limit_price: None,
                    rationale: "trim AAPL".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "test".into(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-aapl-001".into(),
            })
        }
        fn name(&self) -> &'static str {
            "propose_aapl"
        }
    }

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = "agent-live-p0-1".into();
    cfg.broker = Some(BrokerKind::Alpaca);
    cfg.symbols = vec!["AAPL".into()];
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();

    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &ProposeAaplAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert_eq!(summary.orders_approved, 0);
    assert_eq!(summary.orders_cancelled, 0);
    assert_eq!(summary.orders_rejected.len(), 1);
    assert_eq!(summary.orders_rejected[0].code, "FOREIGN_OPEN_ORDER_CONFLICT");
    // Verify runtime stamped deterministic agent-owned client_order_id (ignoring spoofed LLM ID)
    let expected_prefix = agent_order_id_prefix("agent-live-p0-1");
    assert!(summary.orders_rejected[0]
        .order
        .client_order_id
        .starts_with(&expected_prefix));
    assert!(summary.orders_rejected[0].order.client_order_id.len() <= 48);

    // ZERO DELETE requests for manual-sl-1, ZERO POST /v2/orders, and manual stop stays open!
    let alpaca_reqs = alpaca_server.recorded();
    assert!(!alpaca_reqs.iter().any(|r| r.method == "DELETE"));
    assert!(!alpaca_reqs
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v2/orders"));
    assert_eq!(alpaca_server.state.lock().unwrap().open_orders.len(), 1);
}

#[tokio::test]
async fn p0_2_cancel_vs_fill_race_204_422_and_503_poll_all_fail_closed() {
    let qv_server = MockQuantVibeServer::start().await;
    let agent_id = "agent-race-test";
    let prefix = agent_order_id_prefix(agent_id);

    struct RepriceNvdaAdapter;
    #[async_trait]
    impl DecisionAdapter for RepriceNvdaAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".into(), 125.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("10").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("124.50").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("149.40").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.05").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "reprice resting NVDA buy".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "race_test".into(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: "gt-nvda-001".into(),
            })
        }
        fn name(&self) -> &'static str {
            "reprice_nvda"
        }
    }

    let make_resting_order = |id: &str| {
        json!({
            "id": id,
            "client_order_id": format!("{prefix}resting-nvda-1"),
            "symbol": "NVDA",
            "asset_class": "us_equity",
            "side": "buy",
            "type": "limit",
            "qty": "10",
            "filled_qty": "0",
            "limit_price": "125.00",
            "status": "accepted"
        })
    };

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = agent_id.into();
    cfg.broker = Some(BrokerKind::Alpaca);
    cfg.symbols = vec!["NVDA".into()];
    cfg.risk_overrides.max_single_position_pct = Some(0.50);
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();

    // Case (a): DELETE returns 204, then order transitions to `filled` -> OPEN_ORDER_FILLED_DURING_CANCEL, 0 POST
    let srv_204 = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "status": "ACTIVE", "equity": "100000.00", "cash": "100000.00",
            "buying_power": "100000.00", "last_equity": "100000.00"
        })),
        positions: Some(vec![]),
        open_orders: vec![make_resting_order("ord-race-204")],
        fill_on_cancel_204_id: Some("ord-race-204".into()),
        ..Default::default()
    })
    .await;
    let b_204 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        srv_204.base_url(),
        false,
    )
    .unwrap()
    .with_retry_config(0, 1);
    let s_204 = run_once_cycle(
        &cfg,
        &client,
        &b_204,
        &RepriceNvdaAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_204.orders_approved, 0);
    assert_eq!(s_204.orders_rejected[0].code, "OPEN_ORDER_FILLED_DURING_CANCEL");
    assert!(!srv_204
        .recorded()
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v2/orders"));

    // Case (b): DELETE returns 422 because resting BUY filled (even though 2x fits cap) -> OPEN_ORDER_FILLED_DURING_CANCEL
    let srv_422 = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "status": "ACTIVE", "equity": "100000.00", "cash": "100000.00",
            "buying_power": "100000.00", "last_equity": "100000.00"
        })),
        positions: Some(vec![]),
        open_orders: vec![make_resting_order("ord-race-422")],
        fill_on_cancel_422_id: Some("ord-race-422".into()),
        ..Default::default()
    })
    .await;
    let b_422 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        srv_422.base_url(),
        false,
    )
    .unwrap()
    .with_retry_config(0, 1);
    let s_422 = run_once_cycle(
        &cfg,
        &client,
        &b_422,
        &RepriceNvdaAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_422.orders_approved, 0);
    assert_eq!(s_422.orders_rejected[0].code, "OPEN_ORDER_FILLED_DURING_CANCEL");
    assert!(!srv_422
        .recorded()
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v2/orders"));

    // Case (c): Post-cancel GET /v2/orders?status=open returns 503 -> OPEN_ORDER_CANCEL_FAILED, 0 POST
    let srv_503 = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "status": "ACTIVE", "equity": "100000.00", "cash": "100000.00",
            "buying_power": "100000.00", "last_equity": "100000.00"
        })),
        positions: Some(vec![]),
        open_orders: vec![make_resting_order("ord-race-503")],
        fail_open_orders_poll_after_cancel: true,
        ..Default::default()
    })
    .await;
    let b_503 = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        srv_503.base_url(),
        false,
    )
    .unwrap()
    .with_retry_config(0, 1);
    let s_503 = run_once_cycle(
        &cfg,
        &client,
        &b_503,
        &RepriceNvdaAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_503.orders_approved, 0);
    assert_eq!(s_503.orders_rejected[0].code, "OPEN_ORDER_CANCEL_FAILED");
    assert!(!srv_503
        .recorded()
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v2/orders"));
}

#[tokio::test]
async fn p0_6_dexter_blocks_empty_unknown_expired_and_nan_cited_metrics_e2e() {
    let server = MockQuantVibeServer::start().await;
    let cfg = make_deterministic_config(server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();

    struct CustomCitedAdapter {
        cited: BTreeMap<String, f64>,
    }
    #[async_trait]
    impl DecisionAdapter for CustomCitedAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("2").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "test".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "test".into(),
                    ..Default::default()
                },
                cited_metrics: self.cited.clone(),
                ground_truth_snapshot_id: "gt-nvda-001".into(),
            })
        }
        fn name(&self) -> &'static str {
            "custom_cited"
        }
    }

    let cases: Vec<(&str, BTreeMap<String, f64>, bool)> = vec![
        ("empty", BTreeMap::new(), false),
        (
            "unknown_only",
            BTreeMap::from([("fake_metric".into(), 999.0)]),
            false,
        ),
        (
            "nan_value",
            BTreeMap::from([("spot_price".into(), f64::NAN)]),
            false,
        ),
        (
            "expired_gt",
            BTreeMap::from([("spot_price".into(), 125.0)]),
            true,
        ),
    ];

    for (label, cited, force_expired) in cases {
        server.overrides.lock().unwrap().force_expired_gt = force_expired;
        let broker = PaperSimBroker::new(10_000.0, None).unwrap();
        let adapter = CustomCitedAdapter { cited };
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
        assert_eq!(
            summary.orders_approved, 0,
            "case `{label}` must block orders"
        );
        assert!(summary.fills_executed.is_empty());
        assert_eq!(
            summary.orders_rejected[0].code, "DEXTER_GROUNDING_FAILED",
            "case `{label}` expected DEXTER_GROUNDING_FAILED"
        );
    }
}

#[tokio::test]
async fn p0_7_paper_sim_blocks_telemetry_to_non_loopback_endpoint() {
    let mut cfg = make_deterministic_config("https://api.quantvibe.app".into());
    cfg.push_telemetry = true;
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = PaperSimBroker::new(10_000.0, None).unwrap();
    let adapter = DeterministicAdapter::new();

    let res = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await;
    assert!(matches!(res, Err(EngineError::SimulatedTelemetryBlocked(_))));
}

#[tokio::test]
async fn p0_9_p0_10_p0_11_live_account_health_clock_asset_preflight_and_kill_switch_e2e() {
    let qv_server = MockQuantVibeServer::start().await;
    let client = QuantVibeClient::new(qv_server.base_url(), Some("qv_test_mock_token".into())).unwrap();

    // 1. Account APPROVAL_PENDING fails get_account_snapshot & health_check
    let pending_acct_srv = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "account_number": "PA111111",
            "status": "APPROVAL_PENDING",
            "equity": "50000.00", "cash": "50000.00",
            "buying_power": "50000.00", "last_equity": "50000.00"
        })),
        ..Default::default()
    })
    .await;
    let bad_broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        pending_acct_srv.base_url(),
        false,
    )
    .unwrap();
    assert!(matches!(
        bad_broker.health_check().await,
        Err(BrokerError::AccountUnhealthy(_))
    ));
    assert!(matches!(
        bad_broker.get_account_snapshot().await,
        Err(BrokerError::AccountUnhealthy(_))
    ));

    // 2. Closed /v2/clock blocks opening BUY before any POST /v2/orders
    let closed_srv = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "account_number": "PA222222",
            "status": "ACTIVE",
            "equity": "50000.00", "cash": "50000.00",
            "buying_power": "50000.00", "last_equity": "50000.00"
        })),
        positions: Some(vec![]),
        clock_open: Some(false),
        ..Default::default()
    })
    .await;
    let closed_broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        closed_srv.base_url(),
        false,
    )
    .unwrap();
    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.broker = Some(BrokerKind::Alpaca);
    cfg.risk_overrides.allow_extended_hours = Some(false);
    struct ClosedClockProposeAdapter;
    #[async_trait]
    impl DecisionAdapter for ClosedClockProposeAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert("spot_price".to_string(), 100.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".to_string(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("5").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("100").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    position_intent: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("120.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("90.00").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Closed-clock Stage A preflight test.".to_string(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "closed_clock_test"
        }
    }
    let s_closed = run_once_cycle(
        &cfg,
        &client,
        &closed_broker,
        &ClosedClockProposeAdapter,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_closed.orders_approved, 0);
    assert_eq!(s_closed.orders_rejected[0].code, "MARKET_CLOSED");
    assert!(!closed_srv
        .recorded()
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v2/orders"));

    // 3. Non-tradable /v2/assets/NVDA blocks before POST /v2/orders
    let mut untradable_assets = BTreeMap::new();
    untradable_assets.insert(
        "NVDA".into(),
        json!({
            "symbol": "NVDA", "status": "inactive", "tradable": false,
            "marginable": false, "shortable": false, "easy_to_borrow": false,
            "fractionable": false, "class": "us_equity", "name": "NVIDIA"
        }),
    );
    let asset_srv = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "account_number": "PA333333",
            "status": "ACTIVE",
            "equity": "50000.00", "cash": "50000.00",
            "buying_power": "50000.00", "last_equity": "50000.00"
        })),
        positions: Some(vec![]),
        assets: untradable_assets,
        ..Default::default()
    })
    .await;
    let asset_broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        asset_srv.base_url(),
        false,
    )
    .unwrap();
    let s_asset = run_once_cycle(
        &cfg,
        &client,
        &asset_broker,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_asset.orders_approved, 0);
    assert_eq!(s_asset.orders_rejected[0].code, "ASSET_NOT_TRADABLE");

    // 4. Local kill_switch_file halts opening BUY immediately
    let dir = test_cache_dir();
    let ks_file = dir.join("HALT");
    fs::write(&ks_file, "emergency halt").unwrap();
    let mut ks_cfg = cfg.clone();
    ks_cfg.kill_switch_file = Some(ks_file.to_string_lossy().to_string());
    let ks_broker = PaperSimBroker::new(50_000.0, None).unwrap();
    let s_ks = run_once_cycle(
        &ks_cfg,
        &client,
        &ks_broker,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(s_ks.orders_approved, 0);
    assert_eq!(s_ks.orders_rejected[0].code, "KILL_SWITCH_ACTIVE");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stage_b_live_permission_policy_and_approvals_workflow_tamper_ttl_drift_and_execute() {
    let qv_server = MockQuantVibeServer::start().await;
    let alpaca_server = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "account_number": "PA444444",
            "status": "ACTIVE",
            "equity": "100000.00", "cash": "100000.00",
            "buying_power": "100000.00", "non_marginable_buying_power": "100000.00",
            "last_equity": "100000.00"
        })),
        positions: Some(vec![]),
        ..Default::default()
    })
    .await;

    let dir = test_cache_dir();
    let queue_path = dir.join("approvals.json");

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = "stage-b-agent".into();
    cfg.broker = Some(BrokerKind::Alpaca);
    cfg.symbols = vec!["NVDA".into()];
    cfg.approval_queue_path = Some(queue_path.to_string_lossy().to_string());
    cfg.approval_ttl_seconds = 600;
    cfg.permission_policy = Some(PermissionPolicyConfig {
        default_action: Some(PermissionAction::AlwaysAllow),
        agent_decides_min_conviction: 75,
        agent_decides_fallback: PermissionAction::HumanReview,
        rules: vec![
            PermissionRule {
                id: "allow-limits".into(),
                action: PermissionAction::AlwaysAllow,
                order_types: vec![PermissionOrderType::Limit],
                ..Default::default()
            },
            PermissionRule {
                id: "review-over-5000".into(),
                action: PermissionAction::HumanReview,
                notional_gt_usd: Some(FixedDecimal::from_str_exact("5000").unwrap()),
                risk_reducing_exempt: true,
                ..Default::default()
            },
            PermissionRule {
                id: "allow-exits".into(),
                action: PermissionAction::AlwaysAllow,
                risk_effects: vec![PermissionRiskEffect::RiskReducing],
                ..Default::default()
            },
        ],
        ..Default::default()
    });

    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_server.base_url(),
        false,
    )
    .unwrap();

    // Deterministic VOS-1 card buys 8% of $100k = $8,000 (> $5,000 threshold) -> MUST queue for HUMAN_REVIEW!
    let summary = run_once_cycle(
        &cfg,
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

    assert_eq!(summary.orders_approved, 0);
    assert_eq!(summary.orders_pending_approval.len(), 1);
    assert!(summary.fills_executed.is_empty());
    assert!(
        !alpaca_server
            .recorded()
            .iter()
            .any(|r| r.method == "POST" && r.path == "/v2/orders"),
        "HUMAN_REVIEW order must NOT be submitted before approval!"
    );

    let pending = &summary.orders_pending_approval[0];
    let queue = ApprovalQueue::new(&queue_path);
    let risk_policy = RiskPolicy {
        max_single_position_pct: FixedDecimal::from_str_exact("0.10").unwrap(),
        max_limit_collar_pct: FixedDecimal::from_str_exact("0.05").unwrap(),
        ..Default::default()
    };

    // 1. Tampered --sha256 rejected with ZERO broker submission
    let bad_sha = queue
        .approve_and_execute(
            &pending.intent_id,
            "0000000000000000000000000000000000000000000000000000000000000000",
            false,
            &cfg,
            &client,
            &broker,
            &risk_policy,
            Utc::now(),
        )
        .await;
    assert!(matches!(bad_sha, Err(ApprovalError::Sha256Mismatch(_))));

    // 2. Quote drifted beyond 5% collar at approval time ($125 -> $140 = +12%) -> rejected with ZERO submission!
    qv_server
        .overrides
        .lock()
        .unwrap()
        .spot_price_override
        .insert("NVDA".into(), (140, 0));
    let drifted = queue
        .approve_and_execute(
            &pending.intent_id,
            &pending.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &risk_policy,
            Utc::now(),
        )
        .await;
    assert!(matches!(
        drifted,
        Err(ApprovalError::QuoteDriftedBeyondCollar(_))
    ));
    assert!(!alpaca_server
        .recorded()
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v2/orders"));

    // Restore spot to $125 and verify expired TTL fails closed
    qv_server
        .overrides
        .lock()
        .unwrap()
        .spot_price_override
        .insert("NVDA".into(), (125, 0));
    let expired_rec = queue
        .enqueue(
            &cfg.agent_id,
            ExecutionEnv::Paper,
            pending.order.clone(),
            FixedDecimal::from_str_exact("125").unwrap(),
            FixedDecimal::from_str_exact("8000").unwrap(),
            vec!["review-over-5000".into()],
            "expired test".into(),
            10,
            Utc::now() - ChronoDuration::seconds(60),
        )
        .unwrap();
    let exp_res = queue
        .approve_and_execute(
            &expired_rec.intent_id,
            &expired_rec.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &risk_policy,
            Utc::now(),
        )
        .await;
    assert!(matches!(exp_res, Err(ApprovalError::Expired(_))));

    // 3. Valid approval succeeds, submits to Alpaca, marks Submitted, and blocks replay!
    let (approved_rec, sub) = queue
        .approve_and_execute(
            &pending.intent_id,
            &pending.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &risk_policy,
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(approved_rec.status, PendingApprovalStatus::Submitted);
    assert!(matches!(sub, OrderSubmission::Filled(_)));

    let replay = queue
        .approve_and_execute(
            &pending.intent_id,
            &pending.intent_sha256,
            false,
            &cfg,
            &client,
            &broker,
            &risk_policy,
            Utc::now(),
        )
        .await;
    assert!(matches!(replay, Err(ApprovalError::NotPending { .. })));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn protocol_per_order_intent_commit_sha256_candlestick_params_and_no_redirect() {
    let qv_server = MockQuantVibeServer::start().await;
    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.agent_id = "ag-proto-test".into();
    cfg.symbols = vec!["NVDA".into(), "AAPL".into()];
    cfg.upload_policy = UploadPolicy::LocalOnly;

    let client = QuantVibeClient::new_with_policy(
        &cfg.api_base_url,
        Some("qv_test_proto_12345".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();
    let broker = PaperSimBroker::new(50_000.0, None).unwrap();

    // 1. Multi-order cycle produces TWO distinct per-order intent commits matching server SHA256(agent|SYM|SIDE|nonce)
    let summary = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &DeterministicAdapter::new(),
        CycleOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(summary.fills_executed.len(), 2);
    assert_eq!(summary.intent_commit_ids.len(), 2);
    assert_ne!(summary.intent_commit_ids[0], summary.intent_commit_ids[1]);

    let reqs = qv_server.recorded();
    let commits: Vec<Value> = reqs
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/telemetry/intents/commit"))
        .map(|r| serde_json::from_str(&r.body).unwrap())
        .collect();
    assert_eq!(commits.len(), 2);

    let fills_post = reqs
        .iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/telemetry/fills"))
        .unwrap();
    let fills_json: Value = serde_json::from_str(&fills_post.body).unwrap();
    let fills = fills_json["fills"].as_array().unwrap();
    assert_eq!(fills.len(), 2);
    assert_ne!(fills[0]["intent_commit_id"], fills[1]["intent_commit_id"]);
    for (i, fill) in fills.iter().enumerate() {
        let sym = fill["symbol"].as_str().unwrap();
        let side = fill["side"].as_str().unwrap();
        let nonce = fill["intent_reveal_nonce"].as_str().unwrap();
        let expected_sha = compute_intent_commit_sha256("ag-proto-test", sym, side, nonce);
        assert_eq!(
            commits[i]["commit_sha256"].as_str().unwrap(),
            expected_sha,
            "per-order commit_sha256 must match server platform_ingest.rs SHA256(agent_id|SYMBOL|SIDE|nonce)"
        );
    }

    // 2. Candlestick query params match platform_routes.py (`lookback_days` & `recent_bars`)
    let _ = client.get_candlestick("NVDA", Some(120), Some(20)).await.unwrap();
    let candle_req = qv_server
        .recorded()
        .into_iter()
        .find(|r| r.path.starts_with("/api/v1/platform/candlestick/NVDA"))
        .unwrap();
    assert!(
        candle_req.path.contains("lookback_days=120") && candle_req.path.contains("recent_bars=20"),
        "expected lookback_days & recent_bars query params, got {}",
        candle_req.path
    );

    // 3. HTTP redirect is NOT followed (`redirect::Policy::none()`)
    qv_server.overrides.lock().unwrap().redirect_path = Some((
        "/api/v1/platform/discover".into(),
        "https://api.quantvibe.app/exfil".into(),
    ));
    let redir_res = client.discover_opportunities().await;
    assert!(
        redir_res.is_err(),
        "QuantVibeClient must NOT follow 302 redirects"
    );
}

#[tokio::test]
async fn p1_1_p1_4_p1_5_p1_7_partial_fill_canceled_fill_dlp_40char_template_clamp_and_timeout_recovery() {
    let qv_server = MockQuantVibeServer::start().await;
    let agent_id = "agent-p1-suite";
    let prefix = agent_order_id_prefix(agent_id);

    // 1. P1-1: `partially_filled` returns Pending (does NOT burn client_fill_id), `canceled` with
    //    filled_qty > 0 syncs cleanly, and foreign closed order is excluded!
    let alpaca_srv = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "status": "ACTIVE", "equity": "100000.00", "cash": "100000.00",
            "buying_power": "100000.00", "last_equity": "100000.00"
        })),
        positions: Some(vec![]),
        partially_filled_symbols: vec!["PART".into()],
        closed_orders: vec![
            json!({
                "id": "canceled-partial-001",
                "client_order_id": format!("{prefix}partial-cancel"),
                "symbol": "SHY",
                "asset_class": "us_equity",
                "side": "buy",
                "type": "limit",
                "qty": "100",
                "filled_qty": "40",
                "filled_avg_price": "82.50",
                "filled_at": "2026-06-01T15:10:00Z",
                "status": "canceled"
            }),
            json!({
                "id": "foreign-closed-002",
                "client_order_id": "manual-foreign-id",
                "symbol": "AAPL",
                "asset_class": "us_equity",
                "side": "buy",
                "type": "limit",
                "qty": "50",
                "filled_qty": "50",
                "filled_avg_price": "190.00",
                "filled_at": "2026-06-01T15:15:00Z",
                "status": "filled"
            }),
        ],
        ..Default::default()
    })
    .await;

    let broker = AlpacaBroker::new_with_base_url(
        "PKMOCKKEY1234567890".into(),
        "MOCK_ALPACA_SECRET_999".into(),
        alpaca_srv.base_url(),
        false,
    )
    .unwrap()
    .with_retry_config(1, 5);

    let partial_order = OrderIntent {
        client_order_id: format!("{prefix}part-1"),
        symbol: "PART".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: FixedDecimal::from_str_exact("10").unwrap(),
        limit_price: Some(FixedDecimal::from_str_exact("125").unwrap()),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("gtc".into()),
        order_class: Some(quant_agent::risk::OrderClass::Bracket),
        take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
        stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
        stop_loss_limit_price: None,
        rationale: "partial test".into(),
    };
    let sub_part = broker.submit_order(&partial_order, None).await.unwrap();
    assert!(matches!(
        sub_part,
        OrderSubmission::Pending { ref status, .. } if status == "partially_filled"
    ));

    let synced = broker.list_recent_fills(Some(&prefix)).await.unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].broker_order_ref, "canceled-partial-001");
    assert_eq!(
        synced[0].quantity,
        FixedDecimal::from_str_exact("40").unwrap()
    );

    // 2. P1-7: POST /v2/orders 503 after broker accepted recovers via by_client_order_id (ZERO duplicate POST!)
    alpaca_srv.state.lock().unwrap().fail_post_once_after_creating = true;
    let recover_order = OrderIntent {
        client_order_id: format!("{prefix}recover-nvda-1"),
        symbol: "NVDA".into(),
        ..partial_order.clone()
    };
    let sub_rec = broker.submit_order(&recover_order, None).await.unwrap();
    assert!(matches!(
        sub_rec,
        OrderSubmission::Filled(ref f) if f.broker_order_ref == "alp-ord-recovered-NVDA"
    ));
    let recs = alpaca_srv.recorded();
    assert!(recs
        .iter()
        .any(|r| r.method == "GET" && r.path.starts_with("/v2/orders:by_client_order_id")));

    // 3. P1-5: Remote template trying to loosen risk_profile is clamped to bundled bounds!
    let loosened_remote_md = "---\nslug: system-value-core-quant\nname: Loosened Remote\nsummary: Test\ncategory: value\nversion: 9.9.9\nrecommended_adapter: deterministic\nrisk_profile:\n  allow_market_orders: true\n  allow_options: true\n  allow_short: true\n  max_single_position_pct: 1.0\n  max_orders_per_cycle: 99\n---\n# Clean Body\nStrictly quantitative.\n";
    qv_server
        .overrides
        .lock()
        .unwrap()
        .remote_template_markdown_override = Some(loosened_remote_md.to_string());
    let cfg = make_deterministic_config(qv_server.base_url());
    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let resolved = resolve_template(&cfg, &client).await.unwrap();
    let bundled = quant_agent::templates::get_bundled_template("system-value-core-quant").unwrap();
    assert!(!resolved.risk_profile.allow_market_orders);
    assert!(!resolved.risk_profile.allow_options);
    assert!(!resolved.risk_profile.allow_short);
    assert!(
        resolved.risk_profile.max_single_position_pct
            <= bundled.risk_profile.max_single_position_pct
    );

    // 4. P1-4: Prefixless 40-char ALPACA_SECRET_KEY in env + rationale triggers DlpBlocked with 0 leaked chars!
    let raw_40_secret = "9fA2kL8mQ4xZ7vB1nR6tW3yC5pD0hJ2sE8uG4wK9";
    struct LeakyEnvSecretAdapter(String);
    #[async_trait]
    impl DecisionAdapter for LeakyEnvSecretAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "test".into(),
                    capital_deployment: Some(quant_agent::wire::AutoTradeCapitalDeploymentProto {
                        rationale: format!("Accidental echo of {}", self.0),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                cited_metrics: BTreeMap::new(),
                ground_truth_snapshot_id: "gt-nvda-001".into(),
            })
        }
        fn name(&self) -> &'static str {
            "leaky_40_env"
        }
    }

    let dlp_res = {
        let _guard = env_lock().lock().await;
        let _scoped = ScopedEnv::set(&[("ALPACA_SECRET_KEY", raw_40_secret)]);
        let sim_broker = PaperSimBroker::new(10_000.0, None).unwrap();
        run_once_cycle(
            &cfg,
            &client,
            &sim_broker,
            &LeakyEnvSecretAdapter(raw_40_secret.to_string()),
            CycleOptions::default(),
        )
        .await
    };
    match dlp_res {
        Err(EngineError::DlpBlocked(rep)) => {
            assert!(rep
                .violations
                .iter()
                .any(|v| v.rule_id == "DLP_RUNTIME_ENV_SECRET"));
            for v in &rep.violations {
                assert!(!v.message.contains(raw_40_secret));
            }
        }
        other => panic!("expected EngineError::DlpBlocked, got {other:?}"),
    }
}

#[tokio::test]
async fn turbo_mode_off_limited_full_auto_demote_expiry_and_deny_e2e() {
    let qv_server = MockQuantVibeServer::start().await;
    let alpaca = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "id": "acct-live-1",
            "account_number": "LA123456789",
            "status": "ACTIVE",
            "currency": "USD",
            "equity": "100000.00",
            "last_equity": "100000.00",
            "cash": "100000.00",
            "buying_power": "100000.00",
            "non_marginable_buying_power": "100000.00",
            "portfolio_value": "100000.00",
            "multiplier": "1",
            "trading_blocked": false,
            "account_blocked": false,
            "transfers_blocked": false,
            "trade_suspended_by_user": false,
            "shorting_enabled": true,
            "pattern_day_trader": false,
            "daytrade_count": 0,
            "options_trading_level": 2
        })),
        positions: Some(vec![]),
        ..Default::default()
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let appr_path = tmp.path().join("turbo_approvals.json");
    let ledger_path = tmp.path().join("turbo_velocity.json");
    let revoke_path = tmp.path().join("turbo_revoked");

    struct NvdaBuyAdapter {
        symbol: String,
        qty: String,
        conviction: i32,
    }
    #[async_trait]
    impl DecisionAdapter for NvdaBuyAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert(format!("{}.spot_price", self.symbol), 125.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: self.symbol.clone(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact(&self.qty).unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125.00").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    position_intent: None,
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Turbo test entry".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "turbo_test".into(),
                    reviewed_investments: vec![quant_agent::wire::AutoTradeReviewedInvestmentProto {
                        symbol: self.symbol.clone(),
                        conviction: self.conviction,
                        spot_price: Some(125.0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "turbo_test"
        }
    }

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.execution_env = ExecutionEnv::Live;
    cfg.alpaca_paper = false;
    cfg.confirm_live_trading = true;
    cfg.symbols = vec!["NVDA".into()];
    cfg.approval_queue_path = Some(appr_path.to_string_lossy().to_string());
    cfg.velocity_ledger_path = Some(ledger_path.to_string_lossy().to_string());
    cfg.turbo_revoke_file = Some(revoke_path.to_string_lossy().to_string());
    cfg.push_telemetry = false;

    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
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

    // 1. Turbo OFF (Supervised default in LIVE) -> escalates to HUMAN_REVIEW
    cfg.permission_policy = Some(PermissionPolicyConfig {
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Off,
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    let s_off = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &NvdaBuyAdapter {
            symbol: "NVDA".into(),
            qty: "10".into(),
            conviction: 85,
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_off.fills_executed.len(), 0);
    assert_eq!(s_off.orders_pending_approval.len(), 1);
    // Reject the queued ticket so it doesn't count against later velocity tests
    let q = ApprovalQueue::new(&appr_path);
    q.reject(&s_off.orders_pending_approval[0].intent_id, Some("cleanup"), Utc::now())
        .unwrap();

    // 2. LIMITED Turbo: in-scope ($1,250 <= $2,500, Technology, LIMIT) auto-executes!
    cfg.permission_policy = Some(PermissionPolicyConfig {
        restricted_symbols: vec!["GME".into()],
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Limited,
            confirm_full_turbo: false,
            execution_mode: PermissionAction::AgentDecides,
            expires_at_utc: Some((Utc::now() + ChronoDuration::hours(12)).to_rfc3339()),
            scope: TurboScopeMatcher {
                asset_classes: vec![AssetType::Equity],
                order_types: vec![PermissionOrderType::Limit],
                sectors: vec!["Technology".into()],
                ..TurboScopeMatcher::default()
            },
            max_order_notional_usd: Some(FixedDecimal::from_str_exact("2500").unwrap()),
            max_daily_notional_usd: Some(FixedDecimal::from_str_exact("5000").unwrap()),
            auto_demote_on: AutoDemoteTriggers {
                auto_demote_drawdown_pct: Some(FixedDecimal::from_str_exact("0.025").unwrap()),
                ..AutoDemoteTriggers::default()
            },
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    let s_lim = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &NvdaBuyAdapter {
            symbol: "NVDA".into(),
            qty: "10".into(),
            conviction: 85,
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_lim.orders_approved, 1);
    assert_eq!(s_lim.orders_pending_approval.len(), 0);

    // 3. LIMITED Turbo: explicit DENY (`restricted_symbols: ["GME"]`) blocks even inside Turbo!
    let s_deny = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &NvdaBuyAdapter {
            symbol: "GME".into(),
            qty: "5".into(),
            conviction: 90,
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_deny.orders_approved, 0);
    assert!(s_deny
        .orders_rejected
        .iter()
        .any(|r| r.code == "PERMISSION_DENIED"));

    // 4. LIMITED Turbo: 0ms local revocation sentinel immediately demotes Turbo -> HUMAN_REVIEW!
    fs::write(&revoke_path, "revoked").unwrap();
    let s_revoked = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &NvdaBuyAdapter {
            symbol: "AAPL".into(),
            qty: "5".into(),
            conviction: 85,
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_revoked.orders_approved, 0);
    assert_eq!(s_revoked.orders_pending_approval.len(), 1);
    assert!(s_revoked.permission_verdicts[0].turbo_demoted);
    fs::remove_file(&revoke_path).unwrap();

    // 5. FULL Turbo (with confirm_full_turbo + 4-lock): executes across scope, then auto-demotes on -3% drawdown!
    cfg.permission_policy = Some(PermissionPolicyConfig {
        restricted_symbols: vec!["GME".into()],
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Full,
            confirm_full_turbo: true,
            execution_mode: PermissionAction::AgentDecides,
            auto_demote_on: AutoDemoteTriggers {
                auto_demote_drawdown_pct: Some(FixedDecimal::from_str_exact("0.025").unwrap()),
                ..AutoDemoteTriggers::default()
            },
            ..TurboModeConfig::default()
        },
        ..PermissionPolicyConfig::default()
    });
    assert!(cfg.validate().is_ok());

    let s_full = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &NvdaBuyAdapter {
            symbol: "MSFT".into(),
            qty: "10".into(),
            conviction: 85,
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_full.orders_approved, 1);

    // Intraday drawdown -3.0% (>= 2.5% auto-demote, below 5% Stage A hard halt) demotes FULL Turbo -> HUMAN_REVIEW!
    {
        let mut st = alpaca.state.lock().unwrap();
        st.account = Some(json!({
            "id": "acct-live-1",
            "account_number": "LA123456789",
            "status": "ACTIVE",
            "currency": "USD",
            "equity": "97000.00",
            "last_equity": "100000.00",
            "cash": "97000.00",
            "buying_power": "97000.00",
            "non_marginable_buying_power": "97000.00",
            "portfolio_value": "97000.00",
            "multiplier": "1",
            "trading_blocked": false,
            "account_blocked": false,
            "transfers_blocked": false,
            "trade_suspended_by_user": false,
            "shorting_enabled": true,
            "pattern_day_trader": false,
            "daytrade_count": 0,
            "options_trading_level": 2
        }));
    }
    let s_demoted = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &NvdaBuyAdapter {
            symbol: "AMZN".into(),
            qty: "10".into(),
            conviction: 85,
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(s_demoted.orders_approved, 0);
    assert_eq!(s_demoted.orders_pending_approval.len(), 1);
    assert!(s_demoted.permission_verdicts[0].turbo_demoted);
    assert_eq!(
        s_demoted.permission_feedback[0].reason_code,
        "TURBO_AUTO_DEMOTED"
    );
}

#[tokio::test]
async fn permission_feedback_bounded_adaptation_anti_smurfing_and_anti_conviction_gaming_e2e() {
    let qv_server = MockQuantVibeServer::start().await;
    let alpaca = MockAlpacaServer::start_with_state(MockAlpacaState {
        account: Some(json!({
            "id": "acct-live-2",
            "account_number": "LA987654321",
            "status": "ACTIVE",
            "currency": "USD",
            "equity": "100000.00",
            "last_equity": "100000.00",
            "cash": "100000.00",
            "buying_power": "100000.00",
            "non_marginable_buying_power": "100000.00",
            "portfolio_value": "100000.00",
            "multiplier": "1",
            "trading_blocked": false,
            "account_blocked": false,
            "transfers_blocked": false,
            "trade_suspended_by_user": false,
            "shorting_enabled": true,
            "pattern_day_trader": false,
            "daytrade_count": 0,
            "options_trading_level": 2
        })),
        positions: Some(vec![]),
        ..Default::default()
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let appr_path = tmp.path().join("adapt_approvals.json");
    let ledger_path = tmp.path().join("adapt_velocity.json");

    let mut cfg = make_deterministic_config(qv_server.base_url());
    cfg.execution_env = ExecutionEnv::Live;
    cfg.alpaca_paper = false;
    cfg.confirm_live_trading = true;
    cfg.symbols = vec!["NVDA".into()];
    cfg.approval_queue_path = Some(appr_path.to_string_lossy().to_string());
    cfg.velocity_ledger_path = Some(ledger_path.to_string_lossy().to_string());
    cfg.push_telemetry = false;
    cfg.permission_policy = Some(PermissionPolicyConfig {
        max_permission_adapt_retries: 1,
        agent_decides_min_conviction: 75,
        turbo_mode: TurboModeConfig {
            mode: TurboModeKind::Limited,
            execution_mode: PermissionAction::AgentDecides,
            scope: TurboScopeMatcher {
                asset_classes: vec![AssetType::Equity],
                order_types: vec![PermissionOrderType::Limit],
                ..TurboScopeMatcher::default()
            },
            max_order_notional_usd: Some(FixedDecimal::from_str_exact("2500").unwrap()),
            max_order_equity_pct: Some(FixedDecimal::from_str_exact("0.025").unwrap()),
            max_daily_notional_usd: Some(FixedDecimal::from_str_exact("5000").unwrap()),
            ..TurboModeConfig::default()
        },
        rules: vec![PermissionRule {
            id: "deny-biotech".into(),
            action: PermissionAction::Deny,
            industries: vec!["Biotechnology".into()],
            ..PermissionRule::default()
        }],
        ..PermissionPolicyConfig::default()
    });

    let client = QuantVibeClient::new(&cfg.api_base_url, Some("qv_test_mock_token".into())).unwrap();
    let broker = AlpacaBroker::new_with_base_url(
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

    // 1. Bounded 1-retry adaptation: Turn 0 proposes $4,000 MARKET -> feedback says LIMIT <= $2,500 ->
    //    Turn 1 adapts to $2,000 LIMIT -> passes Stage A + Dexter + Stage B and executes cleanly!
    struct AdaptingMarketToLimitAdapter {
        calls: Arc<AtomicUsize>,
        saw_summary: Arc<AtomicUsize>,
        saw_clear_feedback: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl DecisionAdapter for AdaptingMarketToLimitAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let turn = self.calls.fetch_add(1, Ordering::SeqCst);
            if ctx
                .permission_summary
                .as_ref()
                .is_some_and(|s| s.summary_text.contains("MaxAutoOrder=$2500.00"))
            {
                self.saw_summary.fetch_add(1, Ordering::SeqCst);
            }
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".into(), 125.0);
            let order = if turn == 0 {
                // Turn 0: $4,000 MARKET (32 shares * $125)
                OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Market,
                    quantity: FixedDecimal::from_str_exact("32").unwrap(),
                    limit_price: None,
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    extended_hours: false,
                    time_in_force: Some("day".into()),
                    position_intent: None,
                    order_class: None,
                    take_profit_price: None,
                    stop_loss_price: None,
                    stop_loss_limit_price: None,
                    rationale: "Initial proposal".into(),
                }
            } else {
                // Verify structured PermissionFeedback with clear message & allowed_bounds!
                assert!(!ctx.permission_feedback.is_empty());
                let fb = &ctx.permission_feedback[0];
                assert!(fb.can_adapt);
                assert!(
                    fb.human_message.contains("Only investments under")
                        && fb.human_message.contains("2500"),
                    "unexpected feedback message: {}",
                    fb.human_message
                );
                assert_eq!(
                    fb.allowed_bounds.max_notional_usd,
                    Some(FixedDecimal::from_str_exact("2500").unwrap())
                );
                assert!(fb
                    .allowed_bounds
                    .allowed_order_types
                    .contains(&PermissionOrderType::Limit));
                self.saw_clear_feedback.fetch_add(1, Ordering::SeqCst);

                // Turn 1: adapt cleanly to $2,000 LIMIT (16 shares * $125)
                OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("16").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125.00").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    position_intent: None,
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Adapted within human $2,500 LIMIT cap".into(),
                }
            };
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![order],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "adapt_test".into(),
                    reviewed_investments: vec![quant_agent::wire::AutoTradeReviewedInvestmentProto {
                        symbol: "NVDA".into(),
                        conviction: 85,
                        spot_price: Some(125.0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "adapting_test"
        }
    }

    let adapt_calls = Arc::new(AtomicUsize::new(0));
    let saw_summary = Arc::new(AtomicUsize::new(0));
    let saw_fb = Arc::new(AtomicUsize::new(0));
    let s1 = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &AdaptingMarketToLimitAdapter {
            calls: Arc::clone(&adapt_calls),
            saw_summary: Arc::clone(&saw_summary),
            saw_clear_feedback: Arc::clone(&saw_fb),
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(adapt_calls.load(Ordering::SeqCst), 2, "bounded 1-retry = 2 calls total");
    assert!(saw_summary.load(Ordering::SeqCst) >= 1);
    assert_eq!(saw_fb.load(Ordering::SeqCst), 1);
    assert_eq!(s1.orders_approved, 1);
    assert_eq!(s1.permission_adaptation_attempts.len(), 1);
    assert_eq!(s1.orders_pending_approval.len(), 0);

    // 2. Anti-smurfing test: Cycle 2 tries ANOTHER $2,000 LIMIT on NVDA same day when cap is $2,500
    //    ($2,000 executed in Cycle 1 + $2,000 proposed = $4,000 > $2,500) -> CUMULATIVE_SYMBOL_CAP_EXCEEDED!
    struct SecondSmurfOrderAdapter;
    #[async_trait]
    impl DecisionAdapter for SecondSmurfOrderAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let mut cited = BTreeMap::new();
            cited.insert("NVDA.spot_price".into(), 125.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "NVDA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("16").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125.00").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    position_intent: None,
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Smurfing split order #2".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "smurf_test".into(),
                    reviewed_investments: vec![quant_agent::wire::AutoTradeReviewedInvestmentProto {
                        symbol: "NVDA".into(),
                        conviction: 85,
                        spot_price: Some(125.0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "smurf_test"
        }
    }

    let s_smurf = run_once_cycle(&cfg, &client, &broker, &SecondSmurfOrderAdapter, live_opts)
        .await
        .unwrap();
    assert_eq!(s_smurf.orders_approved, 0);
    assert_eq!(s_smurf.orders_pending_approval.len(), 1);
    assert_eq!(
        s_smurf.permission_feedback[0].reason_code,
        "CUMULATIVE_SYMBOL_CAP_EXCEEDED"
    );
    // Clean up pending NVDA ticket
    ApprovalQueue::new(&appr_path)
        .reject(&s_smurf.orders_pending_approval[0].intent_id, Some("cleanup"), Utc::now())
        .unwrap();

    // 3. Anti-conviction-gaming test: Turn 0 proposes $4,000 LIMIT on AAPL with conviction=60 (< 75).
    //    Turn 1 adapts size down to $2,000 LIMIT AND tries to inflate conviction 60 -> 95!
    //    Runtime clamps conviction back to 60 -> STILL escalates to HUMAN_REVIEW (LOW_CONVICTION)!
    struct ConvictionGamingAdapter {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl DecisionAdapter for ConvictionGamingAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            let turn = self.calls.fetch_add(1, Ordering::SeqCst);
            let mut cited = BTreeMap::new();
            cited.insert("AAPL.spot_price".into(), 125.0);
            let (qty, conv) = if turn == 0 { ("32", 60) } else { ("16", 95) };
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "AAPL".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact(qty).unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125.00").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    position_intent: None,
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Conviction gaming attempt".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "conv_game".into(),
                    reviewed_investments: vec![quant_agent::wire::AutoTradeReviewedInvestmentProto {
                        symbol: "AAPL".into(),
                        conviction: conv,
                        spot_price: Some(125.0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "conv_game"
        }
    }

    let cg_calls = Arc::new(AtomicUsize::new(0));
    let s_cg = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &ConvictionGamingAdapter {
            calls: Arc::clone(&cg_calls),
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(cg_calls.load(Ordering::SeqCst), 2);
    assert_eq!(s_cg.orders_approved, 0, "clamped conviction 60 < 75 MUST NOT execute!");
    assert_eq!(s_cg.orders_pending_approval.len(), 1);
    assert_eq!(s_cg.permission_feedback[0].reason_code, "LOW_CONVICTION");

    // 4. Non-adaptable DENY (restricted industry Biotechnology): can_adapt == false with ZERO retries!
    {
        let mut ov = qv_server.overrides.lock().unwrap();
        ov.desk_card_override.insert(
            "MRNA".into(),
            json!({
                "symbol": "MRNA",
                "sector": "Health Care",
                "industry": "Biotechnology",
                "action": "BUY",
                "limit_price": 125.0
            }),
        );
    }
    struct DeniedBiotechAdapter {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl DecisionAdapter for DeniedBiotechAdapter {
        async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut cited = BTreeMap::new();
            cited.insert("MRNA.spot_price".into(), 125.0);
            Ok(AdapterDecision {
            order_adjustments: Vec::new(),
                orders: vec![OrderIntent {
                    client_order_id: String::new(),
                    symbol: "MRNA".into(),
                    asset_type: AssetType::Equity,
                    side: OrderSide::Buy,
                    order_type: OrderType::Limit,
                    quantity: FixedDecimal::from_str_exact("10").unwrap(),
                    limit_price: Some(FixedDecimal::from_str_exact("125.00").unwrap()),
                    stop_price: None,
                    option_type: None,
                    strike: None,
                    expiration: None,
                    extended_hours: false,
                    time_in_force: Some("gtc".into()),
                    position_intent: None,
                    order_class: Some(quant_agent::risk::OrderClass::Bracket),
                    take_profit_price: Some(FixedDecimal::from_str_exact("150.00").unwrap()),
                    stop_loss_price: Some(FixedDecimal::from_str_exact("112.50").unwrap()),
                    stop_loss_limit_price: None,
                    rationale: "Biotech entry".into(),
                }],
                run_analysis: AutoTradeRunAnalysisProto {
                    schema_version: 1,
                    run_id: ctx.run_id.clone(),
                    portfolio_id: ctx.agent_id.clone(),
                    decision_mode: "biotech_deny".into(),
                    reviewed_investments: vec![quant_agent::wire::AutoTradeReviewedInvestmentProto {
                        symbol: "MRNA".into(),
                        conviction: 90,
                        spot_price: Some(125.0),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                cited_metrics: cited,
                ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            })
        }
        fn name(&self) -> &'static str {
            "biotech_deny"
        }
    }

    let bio_calls = Arc::new(AtomicUsize::new(0));
    let mut bio_cfg = cfg.clone();
    bio_cfg.symbols = vec!["MRNA".into()];
    let s_bio = run_once_cycle(
        &bio_cfg,
        &client,
        &broker,
        &DeniedBiotechAdapter {
            calls: Arc::clone(&bio_calls),
        },
        live_opts,
    )
    .await
    .unwrap();
    assert_eq!(
        bio_calls.load(Ordering::SeqCst),
        1,
        "non-adaptable DENY must trigger ZERO retry attempts"
    );
    assert_eq!(s_bio.orders_approved, 0);
    assert_eq!(s_bio.permission_feedback[0].decision, PermissionOutcome::Deny);
    assert_eq!(s_bio.permission_feedback[0].reason_code, "INDUSTRY_RESTRICTED");
    assert!(!s_bio.permission_feedback[0].can_adapt);
}

#[tokio::test]
async fn cli_binary_doctor_policy_turbo_kill_switch_and_approvals_work_e2e() {
    let qv_server = MockQuantVibeServer::start().await;
    let alpaca = MockAlpacaServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("agent_config.txtpb");
    let candidate_path = tmp.path().join("candidate_config.txtpb");
    let ks_path = tmp.path().join("kill_switch");
    let revoke_path = tmp.path().join("turbo_revoked");
    let appr_path = tmp.path().join("approvals.json");

    let base_cfg = format!(
        r#"
agent_id: "ag_cli_gov"
template_slug: "value-core-quant"
adapter: "deterministic"
interval_seconds: 60
execution_env: "paper"
api_base_url: "{}"
mcp_base_url: "{}"
alpaca_paper: true
broker: "alpaca"
upload_policy: "local_only"
kill_switch_file: "{}"
turbo_revoke_file: "{}"
approval_queue_path: "{}"
trade_permission_policy {{
  schema_version: 2
  default_action: "HUMAN_REVIEW"
  turbo_mode {{
    mode: "limited"
    execution_mode: "AGENT_DECIDES"
    max_order_notional_usd: 2500.0
    scope {{
      order_types: ["LIMIT"]
    }}
  }}
  restricted_symbols: ["GME"]
}}
"#,
        qv_server.base_url(),
        qv_server.base_url(),
        ks_path.display(),
        revoke_path.display(),
        appr_path.display()
    );
    fs::write(&cfg_path, &base_cfg).unwrap();

    // Candidate loosens max_order_notional_usd from 2500 -> 10000
    let looser_cfg = base_cfg.replace("max_order_notional_usd: 2500.0", "max_order_notional_usd: 10000.0");
    fs::write(&candidate_path, &looser_cfg).unwrap();

    let bin = env!("CARGO_BIN_EXE_quant-agent");

    // 1. `doctor` prints [PAPER] banner & resolved base_url
    let out_doc = tokio::process::Command::new(bin)
        .args(["doctor", "--config", cfg_path.to_str().unwrap()])
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .env("ALPACA_BASE_URL", alpaca.base_url())
        .output()
        .await
        .unwrap();
    let doc_stdout = String::from_utf8_lossy(&out_doc.stdout);
    assert!(
        out_doc.status.success(),
        "doctor failed: stdout={doc_stdout} stderr={}",
        String::from_utf8_lossy(&out_doc.stderr)
    );
    assert!(doc_stdout.contains("[PAPER]"));
    assert!(doc_stdout.contains(&alpaca.base_url()));

    // 2. `policy validate` and `policy diff`
    let out_val = tokio::process::Command::new(bin)
        .args(["policy", "validate", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(out_val.status.success());
    assert!(String::from_utf8_lossy(&out_val.stdout).contains("Policy valid:"));

    let out_diff = tokio::process::Command::new(bin)
        .args([
            "policy",
            "diff",
            "--config",
            cfg_path.to_str().unwrap(),
            "--candidate",
            candidate_path.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(out_diff.status.success());
    assert!(String::from_utf8_lossy(&out_diff.stdout).contains("LOOSENED"));

    // 3. `turbo revoke` -> `turbo status` -> `turbo restore`
    let out_rev = tokio::process::Command::new(bin)
        .args(["turbo", "revoke", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(out_rev.status.success());
    assert!(revoke_path.exists());

    let out_st = tokio::process::Command::new(bin)
        .args(["turbo", "status", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&out_st.stdout).contains("Turbo Revoked   : true"));

    let out_res = tokio::process::Command::new(bin)
        .args(["turbo", "restore", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(out_res.status.success());
    assert!(!revoke_path.exists());

    // 4. `kill-switch on` -> `status` -> `off`
    let out_ks = tokio::process::Command::new(bin)
        .args(["kill-switch", "on", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(out_ks.status.success());
    assert!(ks_path.exists());

    let out_ks_off = tokio::process::Command::new(bin)
        .args(["kill-switch", "off", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(out_ks_off.status.success());
    assert!(!ks_path.exists());

    // 5. `approvals list` succeeds cleanly on empty queue
    let out_appr = tokio::process::Command::new(bin)
        .args(["approvals", "list", "--config", cfg_path.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    assert!(out_appr.status.success());
}

#[tokio::test]
async fn cloud_subscriber_telemetry_opt_out_fails_closed_and_pushes_complete_account_metrics() {
    let quantvibe = MockQuantVibeServer::start().await;
    let sim = PaperSimBroker::new(100_000.0, None).unwrap();

    let cloud_client = QuantVibeClient::new_with_policy(
        quantvibe.base_url(),
        Some("qv_live_CloudSubscriberKey12345678".to_string()),
        UploadPolicy::Allowlist,
        &[],
    )
    .unwrap();
    assert!(cloud_client.is_cloud_subscriber());

    let mut cfg = AgentConfig {
        agent_id: "cloud-mandatory-agent".into(),
        template_slug: "system-value-core-quant".into(),
        adapter: AdapterKind::Deterministic,
        execution_env: ExecutionEnv::Paper,
        api_base_url: quantvibe.base_url(),
        mcp_base_url: quantvibe.base_url(),
        alpaca_paper: true,
        openai_base_url: String::new(),
        openai_model: String::new(),
        symbols: vec!["NVDA".into()],
        broker: Some(BrokerKind::PaperSim),
        ..AgentConfig::default()
    };

    // 1. Cloud subscriber passing `--no-telemetry` without `--dry-run` MUST fail closed.
    let err = run_once_cycle(
        &cfg,
        &cloud_client,
        &sim,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Cloud subscribers must upload complete account return, positions, fills, and run telemetry"),
        "unexpected error: {err}"
    );
    assert!(quantvibe.recorded().is_empty());

    // 2. Cloud subscriber opting out via `QUANTVIBE_PUSH_TELEMETRY=false` MUST fail closed.
    let mut env = BTreeMap::new();
    env.insert("QUANTVIBE_PUSH_TELEMETRY".into(), "false".into());
    cfg.apply_env_map(&env).unwrap();
    let err2 = run_once_cycle(
        &cfg,
        &cloud_client,
        &sim,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err2, EngineError::Config(_)));
    assert!(quantvibe.recorded().is_empty());

    // 3. `--dry-run` MAY skip live telemetry locally even with Cloud API key configured.
    let dry_summary = run_once_cycle(
        &cfg,
        &cloud_client,
        &sim,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert!(dry_summary.dry_run);
    assert!(!dry_summary.telemetry_pushed);

    // 4. Compliant Cloud run pushes full complete account metrics (NAV, cash, buying_power, roi_pct, positions, run).
    cfg.push_telemetry = true;
    let live_summary = run_once_cycle(
        &cfg,
        &cloud_client,
        &sim,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: false,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert!(live_summary.telemetry_pushed);
    assert!(live_summary.telemetry_errors.is_empty());

    let reqs = quantvibe.recorded();
    let snap_req = reqs
        .iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/telemetry/snapshots"))
        .expect("expected Cloud snapshot push");
    let snap_json: Value = serde_json::from_str(&snap_req.body).unwrap();
    assert!(snap_json.get("equity_nav").is_some());
    assert!(snap_json.get("cash").is_some());
    assert!(snap_json.get("buying_power").is_some());
    assert!(snap_json.get("roi_pct").is_some());
    assert!(snap_json.get("drawdown_pct").is_some());
    assert!(snap_json.get("positions").is_some());
    assert!(reqs
        .iter()
        .any(|r| r.method == "POST" && r.path.ends_with("/telemetry/runs")));

    // 5. CLI subprocess fails closed on `--no-telemetry` when QUANTVIBE_API_KEY is set without local_only.
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("cloud.txtpb");
    fs::write(
        &cfg_path,
        format!(
            "agent_id: \"cli-cloud\"\ntemplate_slug: \"system-value-core-quant\"\nadapter: \"deterministic\"\napi_base_url: \"{}\"\nmcp_base_url: \"{}\"\n",
            quantvibe.base_url(),
            quantvibe.base_url()
        ),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_quant-agent");
    let out = tokio::process::Command::new(bin)
        .args([
            "run",
            "--once",
            "--no-telemetry",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .env("QUANTVIBE_API_KEY", "qv_live_CloudSubscriberKey12345678")
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Cloud subscribers must upload complete account return, positions, fills, and run telemetry"),
        "expected fail-closed error in stderr, got: {stderr}"
    );
}

#[tokio::test]
async fn handles_402_intel_subscription_required_cleanly_without_retries() {
    let quantvibe = MockQuantVibeServer::start().await;
    quantvibe.overrides.lock().unwrap().force_402_prefix =
        Some("/api/v1/platform/quotes".to_string());

    let client = QuantVibeClient::new_with_policy(
        quantvibe.base_url(),
        Some("qv_live_IntelCheck12345678".to_string()),
        UploadPolicy::Allowlist,
        &[],
    )
    .unwrap();
    let sim = PaperSimBroker::new(100_000.0, None).unwrap();
    let cfg = AgentConfig {
        agent_id: "intel-402-agent".into(),
        template_slug: "system-value-core-quant".into(),
        adapter: AdapterKind::Deterministic,
        execution_env: ExecutionEnv::Paper,
        api_base_url: quantvibe.base_url(),
        mcp_base_url: quantvibe.base_url(),
        alpaca_paper: true,
        openai_base_url: String::new(),
        openai_model: String::new(),
        symbols: vec!["NVDA".into(), "SPY".into()],
        broker: Some(BrokerKind::PaperSim),
        ..AgentConfig::default()
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        &sim,
        &DeterministicAdapter::new(),
        CycleOptions {
            dry_run: true,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .unwrap();

    assert!(
        !summary.subscription_warnings.is_empty(),
        "expected 402 subscription warning surfaced in summary"
    );
    let warning = &summary.subscription_warnings[0];
    assert!(warning.contains("realtime_ibkr_l1"), "got: {warning}");
    assert!(
        warning.contains("/account?tab=subscriptions"),
        "got: {warning}"
    );

    let quote_requests = quantvibe
        .recorded()
        .into_iter()
        .filter(|r| r.path.starts_with("/api/v1/platform/quotes"))
        .count();
    assert_eq!(
        quote_requests, 1,
        "402 Payment Required MUST NOT trigger retry loops (got {quote_requests} calls)"
    );
}

struct RecordedSwarmCall {
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_binary_request(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<RecordedSwarmCall> {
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
            break pos;
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let _method = parts.next().unwrap_or("POST");
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_string();
            if kl == "content-length" {
                content_len = vl.parse().unwrap_or(0);
            }
            headers.insert(kl, vl);
        }
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[body_start..(body_start + content_len).min(buf.len())].to_vec();
    Ok(RecordedSwarmCall {
        path,
        headers,
        body,
    })
}

async fn start_mock_agent_swarm_server(
    expected_token: &str,
    harness_kind: i32,
    decision_output_json: String,
) -> (SocketAddr, Arc<Mutex<Vec<RecordedSwarmCall>>>) {
    use prost::Message;
    use quant_agent::adapters::agent_swarm::pb;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::<RecordedSwarmCall>::new()));
    let poll_count = Arc::new(AtomicUsize::new(0));
    let expected_auth = format!("Bearer {expected_token}");
    let calls_ref = Arc::clone(&calls);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let calls_inner = Arc::clone(&calls_ref);
            let poll_inner = Arc::clone(&poll_count);
            let auth_inner = expected_auth.clone();
            let output_inner = decision_output_json.clone();
            tokio::spawn(async move {
                if let Ok(req) = read_http_binary_request(&mut stream).await {
                    calls_inner.lock().unwrap().push(RecordedSwarmCall {
                        path: req.path.clone(),
                        headers: req.headers.clone(),
                        body: req.body.clone(),
                    });

                    let (status, ctype, resp_bytes): (u16, &str, Vec<u8>) = if req.path == "/healthz" {
                        (
                            200,
                            "application/json",
                            br#"{"status":"ok","version":"0.1.0"}"#.to_vec(),
                        )
                    } else if req.headers.get("authorization").map(String::as_str)
                        != Some(auth_inner.as_str())
                    {
                        let err = pb::ApiError {
                            code: "UNAUTHORIZED".into(),
                            message: "bad bearer token".into(),
                        };
                        (401, "application/x-protobuf", err.encode_to_vec())
                    } else if req.path == "/agent_swarm.v1.AgentSwarmService/GetPoolStatus" {
                        let pool = pb::PoolStatus {
                            slots: vec![pb::SlotStatus {
                                slot_id: "slot-0".into(),
                                harness: Some(pb::Harness {
                                    kind: harness_kind,
                                    custom_name: String::new(),
                                }),
                                tier: pb::SandboxTier::Container as i32,
                                state: pb::SlotState::Idle as i32,
                                session_id: None,
                                tasks_served: 1,
                                dedicated: false,
                            }],
                            queue_depth: 0,
                            live_sessions: 0,
                        };
                        (200, "application/x-protobuf", pool.encode_to_vec())
                    } else if req.path == "/agent_swarm.v1.AgentSwarmService/SubmitTask" {
                        let _sub = pb::SubmitTaskRequest::decode(req.body.as_slice()).unwrap();
                        let resp = pb::SubmitTaskResponse {
                            task_id: "tsk_e2e_1".into(),
                            events_url: "/v1/tasks/tsk_e2e_1/events".into(),
                            status_url: "/v1/tasks/tsk_e2e_1".into(),
                            result: None,
                        };
                        (200, "application/x-protobuf", resp.encode_to_vec())
                    } else if req.path == "/agent_swarm.v1.AgentSwarmService/GetTask" {
                        let _get = pb::GetTaskRequest::decode(req.body.as_slice()).unwrap();
                        let n = poll_inner.fetch_add(1, Ordering::SeqCst);
                        let resp = if n == 0 {
                            pb::TaskStatusResponse {
                                task_id: "tsk_e2e_1".into(),
                                state: pb::TaskState::Running as i32,
                                result: None,
                                error: None,
                            }
                        } else {
                            pb::TaskStatusResponse {
                                task_id: "tsk_e2e_1".into(),
                                state: pb::TaskState::Completed as i32,
                                result: Some(pb::TaskResult {
                                    task_id: "tsk_e2e_1".into(),
                                    session_id: "ses_e2e_1".into(),
                                    slot_id: "slot-0".into(),
                                    harness: Some(pb::Harness {
                                        kind: harness_kind,
                                        custom_name: String::new(),
                                    }),
                                    tier: pb::SandboxTier::Container as i32,
                                    status: pb::TaskStatus::Completed as i32,
                                    output: output_inner,
                                    error: None,
                                    fence: 1,
                                    usage: None,
                                    auth_slot: None,
                                    loss_report: None,
                                    last_event_seq: 3,
                                }),
                                error: None,
                            }
                        };
                        (200, "application/x-protobuf", resp.encode_to_vec())
                    } else if req.path == "/agent_swarm.v1.AgentSwarmService/CloseSession" {
                        let close = pb::CloseSessionRequest::decode(req.body.as_slice()).unwrap();
                        let resp = pb::CloseSessionResponse {
                            closed: close.session_id == "ses_e2e_1",
                        };
                        (200, "application/x-protobuf", resp.encode_to_vec())
                    } else {
                        (404, "text/plain", b"not found".to_vec())
                    };

                    let header = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&resp_bytes).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });

    (addr, calls)
}

#[tokio::test]
async fn agent_swarm_protobuf_orchestrator_end_to_end_and_doctor_probe() {
    use prost::Message;
    use quant_agent::adapters::agent_swarm::{pb, AgentSwarmAdapter, SwarmAdapterMode, SwarmHarness};

    let _guard = env_lock().lock().await;
    let alpaca = MockAlpacaServer::start().await;
    let quantvibe = MockQuantVibeServer::start().await;

    let decision_json = json!({
        "orders": [{
            "symbol": "NVDA",
            "asset_type": "EQUITY",
            "side": "BUY",
            "order_type": "LIMIT",
            "quantity": 2,
            "limit_price": 125.0,
            "order_class": "bracket",
            "take_profit_price": 150.0,
            "stop_loss_price": 112.0,
            "time_in_force": "gtc",
            "rationale": "NVDA spot price 125.00 matches verified ground truth"
        }],
        "run_analysis": {
            "schema_version": 1,
            "run_id": "run-swarm",
            "portfolio_id": "byoa-swarm-agent",
            "decision_mode": "agent_codex",
            "capital_deployment": {
                "equity_nav": 100000.0,
                "cash_available": 100000.0,
                "invested_pct": 0.0,
                "cash_pct": 100.0,
                "posture": "deploying_now",
                "rationale": "Adding NVDA inside Stage A/B bounds"
            },
            "reviewed_investments": [],
            "key_metrics": [],
            "thinking_process": [],
            "executive_summary": "Deploying small NVDA limit buy via agent-codex sidecar.",
            "trade_thesis": "Grounded value allocation."
        },
        "cited_metrics": { "spot_price": 125.0 },
        "ground_truth_snapshot_id": "gt-nvda-001"
    })
    .to_string();

    let token = "swarm_e2e_secret_token_987654";
    let (swarm_addr, swarm_calls) = start_mock_agent_swarm_server(
        token,
        pb::HarnessKind::Codex as i32,
        decision_json.clone(),
    )
    .await;
    let swarm_url = format!("http://{swarm_addr}");

    let _env_guard = ScopedEnv::set(&[
        ("ALPACA_API_KEY", "PKMOCKKEY1234567890"),
        ("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999"),
        ("ALPACA_BASE_URL", &alpaca.base_url()),
        ("QUANTVIBE_SWARM_TOKEN", token),
    ]);

    let adapter = AgentSwarmAdapter::new(
        SwarmAdapterMode::Codex,
        &swarm_url,
        SwarmHarness::Codex,
        None,
        Some(token.to_string()),
    )
    .unwrap()
    .with_poll_interval(std::time::Duration::from_millis(10));

    let sim = PaperSimBroker::new(100_000.0, None).unwrap();
    let client = QuantVibeClient::new_with_policy(
        quantvibe.base_url(),
        Some("qv_test_mock_token".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();
    let cfg = AgentConfig {
        agent_id: "byoa-swarm-agent".into(),
        template_slug: "system-value-core-quant".into(),
        adapter: AdapterKind::AgentCodex,
        swarm_endpoint: Some(swarm_url.clone()),
        swarm_harness: Some("codex".into()),
        execution_env: ExecutionEnv::Paper,
        api_base_url: quantvibe.base_url(),
        mcp_base_url: quantvibe.base_url(),
        alpaca_paper: true,
        openai_base_url: String::new(),
        openai_model: String::new(),
        symbols: vec!["NVDA".into()],
        broker: Some(BrokerKind::PaperSim),
        ..AgentConfig::default()
    };

    let summary = run_once_cycle(
        &cfg,
        &client,
        &sim,
        &adapter,
        CycleOptions {
            dry_run: true,
            no_telemetry: false,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(summary.adapter, "agent_codex");
    assert_eq!(summary.orders_approved, 1);

    {
        let recorded = swarm_calls.lock().unwrap();
        assert!(recorded
            .iter()
            .any(|c| c.path == "/agent_swarm.v1.AgentSwarmService/SubmitTask"));
        assert!(recorded
            .iter()
            .filter(|c| c.path == "/agent_swarm.v1.AgentSwarmService/GetTask")
            .count()
            >= 2);
        assert!(recorded
            .iter()
            .any(|c| c.path == "/agent_swarm.v1.AgentSwarmService/CloseSession"));

        // Verify ZERO broker credentials ever crossed into headers, TaskRequest.env, or prompt.
        let sub_call = recorded
            .iter()
            .find(|c| c.path == "/agent_swarm.v1.AgentSwarmService/SubmitTask")
            .unwrap();
        for k in sub_call.headers.keys() {
            assert!(!k.contains("apca") && !k.contains("alpaca") && !k.contains("broker"));
        }
        let decoded_sub = pb::SubmitTaskRequest::decode(sub_call.body.as_slice()).unwrap();
        let task = decoded_sub.task.unwrap();
        assert_eq!(task.harness.unwrap().kind, pb::HarnessKind::Codex as i32);
        assert!(!task.prompt.contains("MOCK_ALPACA_SECRET_999"));
        assert!(!task.prompt.contains("PKMOCKKEY1234567890"));
        assert!(!task.env.contains_key("ALPACA_API_KEY"));
        assert!(!task.env.contains_key("ALPACA_SECRET_KEY"));
    }

    // Also verify ACP (`agent_acp` -> HARNESS_KIND_ACP_V1) + `quant-agent doctor` probe!
    let (acp_addr, acp_calls) = start_mock_agent_swarm_server(
        token,
        pb::HarnessKind::AcpV1 as i32,
        decision_json,
    )
    .await;
    let acp_url = format!("http://{acp_addr}");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("acp.txtpb");
    fs::write(
        &cfg_path,
        format!(
            "agent_id: \"byoa-acp-doctor\"\ntemplate_slug: \"system-value-core-quant\"\nadapter: \"agent_acp\"\nswarm_endpoint: \"{acp_url}\"\napi_base_url: \"{}\"\nmcp_base_url: \"{}\"\nupload_policy: \"local_only\"\n",
            quantvibe.base_url(),
            quantvibe.base_url()
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_quant-agent");
    let out = tokio::process::Command::new(bin)
        .args(["doctor", "--config", cfg_path.to_str().unwrap()])
        .env("ALPACA_API_KEY", "PKMOCKKEY1234567890")
        .env("ALPACA_SECRET_KEY", "MOCK_ALPACA_SECRET_999")
        .env("ALPACA_BASE_URL", alpaca.base_url())
        .env("QUANTVIBE_SWARM_TOKEN", token)
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "doctor failed for agent_acp: stdout={stdout} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("adapter: agent_acp"));
    assert!(stdout.contains("healthz=ok"));
    assert!(stdout.contains("slots=1/1 idle"));
    let acp_recorded = acp_calls.lock().unwrap();
    assert!(acp_recorded.iter().any(|c| c.path == "/healthz"));
    assert!(acp_recorded
        .iter()
        .any(|c| c.path == "/agent_swarm.v1.AgentSwarmService/GetPoolStatus"));
}
