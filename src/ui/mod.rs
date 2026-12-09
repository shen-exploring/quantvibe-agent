//! Pure-Rust local Web UI HTTP server for `quant-agent`.
//!
//! Architecture & Security Guarantees:
//! - Served natively on localhost (`127.0.0.1:8787` by default, configurable via
//!   `--ui-bind` / `QUANTVIBE_UI_BIND`).
//! - Zero-Control platform boundary: QuantVibe only supplies read-only market &
//!   research info; the user's local agent owns all prompts, strategies, and
//!   broker execution calls.
//! - STRICT WRITE-ONLY SECRET VAULT: No `GET` endpoint, HTML render, config dump,
//!   or error response may EVER reveal any saved API key or secret value (not
//!   even masked tails) — ONLY boolean `configured`, `source`, and `updated_at_utc`.
//! - Localhost-only `Host` check (anti-DNS-rebinding), CSRF/Origin/Sec-Fetch-Site
//!   write fence (`X-Quant-Agent-UI: 1`), strict CSP, and 256 KiB request body cap.

use crate::adapters::build_capital_deployment;
use crate::approvals::{ApprovalQueue, PendingApprovalStatus};
use crate::broker::gateway::TradeGatewayBroker;
use crate::broker::Broker;
use crate::config::{
    AdapterKind, AgentConfig, BrokerKind, ExecutionEnv, RiskOverrides, UploadPolicy,
    FORBIDDEN_SECRET_FIELDS,
};
use crate::dlp::redact_secrets;
use crate::engine::{
    build_adapter_from_config_with_secrets, build_broker_from_config_with_secrets,
    build_config_sync_request, is_kill_switch_active, resolve_template, run_once_cycle,
    CycleOptions,
};
use crate::exit_manager::{handle_order_filled_http_request, FillCallbackHandlerContext};
use crate::permission::{
    infer_us_market_session_with_mode, resolve_effective_schedule_mode, MarketSession, ScheduleMode,
    TurboModeKind,
};
use crate::quantvibe_client::{is_loopback_host, QuantVibeClient};
use crate::risk::RiskPolicy;
use crate::secrets::{SecretKeyName, SecretStore};
use crate::state::{candidate_sentinel_paths, RuntimeStateStore};
use crate::symbols::canonicalize_symbol;
use crate::templates::{get_bundled_template, list_bundled_templates};
use crate::ui_config::{
    apply_ui_overrides, compose_effective_template, PromptMode, UiConfigOverrides, UiHistoryStore,
    UiOverridesStore, PROMPT_MODULES,
};
use bytes::Bytes;
use chrono::Utc;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, RwLock};
use tokio::task::JoinHandle;
use url::Url;

const INDEX_HTML: &str = include_str!("assets/index.html");
const APP_CSS: &str = include_str!("assets/app.css");
const APP_JS: &str = include_str!("assets/app.js");

const MAX_UI_BODY_BYTES: usize = 256 * 1024;
const LIVE_CONFIRM_PHRASE: &str = "ENABLE LIVE TRADING";

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiRuntimeStatus {
    /// `"active"` | `"running_cycle"` | `"paused"` | `"awaiting_credentials"` | `"idle"`
    pub state: String,
    pub last_cycle_utc: Option<String>,
    pub last_error: Option<String>,
    pub cycles_completed: u64,
}

impl Default for UiRuntimeStatus {
    fn default() -> Self {
        Self {
            state: "active".to_string(),
            last_cycle_utc: None,
            last_error: None,
            cycles_completed: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UiCloudConfigSyncStatus {
    pub last_synced_at_utc: Option<String>,
    pub last_config_sha256: Option<String>,
    pub last_source: Option<String>,
    pub last_error: Option<String>,
}

pub struct UiControlState {
    pub base_config: AgentConfig,
    pub ui_bind_display: String,
    pub allow_live: bool,
    pub no_telemetry: bool,
    pub scheduler_enabled: bool,
    pub secret_store: SecretStore,
    pub overrides_store: UiOverridesStore,
    pub history_store: UiHistoryStore,
    pub approval_queue: ApprovalQueue,
    pub runtime_status: RwLock<UiRuntimeStatus>,
    pub cloud_config_sync: RwLock<UiCloudConfigSyncStatus>,
    pub run_now_notify: Arc<Notify>,
    pub config_changed_notify: Notify,
    /// Optional opt-in remote hostname (e.g. `trader.example.com`) allowed in addition to
    /// localhost when fronted by an authenticated SSO reverse proxy. `None` enforces strict
    /// localhost-only `Host` and `Origin` checks (the default).
    pub allowed_host: Option<String>,
    /// Optional opt-in trusted SSO email (matched in constant time against `X-Auth-Request-Email`
    /// injected by `oauth2-proxy` / `ingress-nginx` on every route except `/api/health`).
    pub trusted_email: Option<String>,
    /// Optional opt-in SSO sign-out URL (populated from `QUANTVIBE_UI_SIGN_OUT_URL`, e.g.
    /// `/oauth2/sign_out?rd=...`). `None` by default so standalone local runs keep Sign Out hidden.
    pub sign_out_url: Option<String>,
    /// When `true` (`QUANTVIBE_STRICT_SWARM_ONLY=1`), blocks direct `openai_compatible` LLM API
    /// selection in favor of isolated `agent_acp` / `agent_codex` / `agent_swarm` or `$0 deterministic`.
    pub strict_swarm_only: bool,
}

fn read_non_empty_env_lower(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
}

fn read_env_truthy(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn sanitize_sign_out_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains('\\') {
            return None;
        }
        return Some(trimmed.to_string());
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn read_sign_out_url_env() -> Option<String> {
    std::env::var("QUANTVIBE_UI_SIGN_OUT_URL")
        .ok()
        .as_deref()
        .and_then(sanitize_sign_out_url)
}

impl UiControlState {
    pub fn from_config(
        base_config: AgentConfig,
        ui_bind_display: String,
        allow_live: bool,
        no_telemetry: bool,
        scheduler_enabled: bool,
    ) -> Self {
        let overrides_store = UiOverridesStore::from_config(&base_config);
        let history_store = UiHistoryStore::from_config(&base_config);
        let approval_queue = ApprovalQueue::from_config(&base_config);
        let allowed_host = read_non_empty_env_lower("QUANTVIBE_UI_ALLOWED_HOST");
        let trusted_email = read_non_empty_env_lower("QUANTVIBE_UI_TRUSTED_EMAIL");
        let sign_out_url = read_sign_out_url_env();
        let strict_swarm_only = read_env_truthy("QUANTVIBE_STRICT_SWARM_ONLY");
        Self {
            base_config,
            ui_bind_display,
            allow_live,
            no_telemetry,
            scheduler_enabled,
            secret_store: SecretStore::default_store(),
            overrides_store,
            history_store,
            approval_queue,
            runtime_status: RwLock::new(UiRuntimeStatus::default()),
            cloud_config_sync: RwLock::new(UiCloudConfigSyncStatus::default()),
            run_now_notify: Arc::new(Notify::new()),
            config_changed_notify: Notify::new(),
            allowed_host,
            trusted_email,
            sign_out_url,
            strict_swarm_only,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_stores(
        base_config: AgentConfig,
        ui_bind_display: String,
        allow_live: bool,
        no_telemetry: bool,
        scheduler_enabled: bool,
        secret_store: SecretStore,
        overrides_store: UiOverridesStore,
        history_store: UiHistoryStore,
        approval_queue: ApprovalQueue,
    ) -> Self {
        Self {
            base_config,
            ui_bind_display,
            allow_live,
            no_telemetry,
            scheduler_enabled,
            secret_store,
            overrides_store,
            history_store,
            approval_queue,
            runtime_status: RwLock::new(UiRuntimeStatus::default()),
            cloud_config_sync: RwLock::new(UiCloudConfigSyncStatus::default()),
            run_now_notify: Arc::new(Notify::new()),
            config_changed_notify: Notify::new(),
            allowed_host: None,
            trusted_email: None,
            sign_out_url: None,
            strict_swarm_only: read_env_truthy("QUANTVIBE_STRICT_SWARM_ONLY"),
        }
    }

    /// Loads the live effective config (`base_config` + local UI overrides) and whether paused.
    pub fn effective_config_and_overrides(&self) -> (AgentConfig, UiConfigOverrides) {
        let overrides = self.overrides_store.load().unwrap_or_default();
        let mut cfg = self.base_config.clone();
        apply_ui_overrides(&mut cfg, &overrides);
        (cfg, overrides)
    }

    /// Scrubs all known secret values (stored in vault or env) from an error string.
    fn scrub_error(&self, raw: &str) -> String {
        let stored = self.secret_store.stored_values_for_redaction();
        let refs: Vec<&str> = stored.iter().map(String::as_str).collect();
        redact_secrets(raw, &refs)
    }
}

pub struct UiServerHandle {
    pub local_addr: SocketAddr,
    pub join_handle: JoinHandle<()>,
}

/// Spawns the pure-Rust HTTP/1.1 local Web UI server bound to `bind_addr`.
pub async fn spawn_ui_server(
    bind_addr: &str,
    control: Arc<UiControlState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<UiServerHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind local Web UI on `{bind_addr}`: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to resolve Web UI local_addr: {e}"))?;

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let ctl = Arc::clone(&control);
                            let io = TokioIo::new(stream);
                            tokio::spawn(async move {
                                let svc = service_fn(move |req| {
                                    let ctl = Arc::clone(&ctl);
                                    async move { Ok::<_, std::convert::Infallible>(handle_request(req, ctl).await) }
                                });
                                if let Err(err) = http1::Builder::new().serve_connection(io, svc).await {
                                    tracing::debug!(error = %err, "Web UI HTTP connection closed");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Web UI accept error");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(UiServerHandle {
        local_addr,
        join_handle,
    })
}

fn is_loopback_host_header(raw_host: &str) -> bool {
    let h = raw_host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if let Some(rest) = h.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            if addr != "::1" {
                return false;
            }
            return after.is_empty()
                || after
                    .strip_prefix(':')
                    .is_some_and(|p| p.parse::<u16>().is_ok());
        }
        return false;
    }
    let host_only = match h.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        _ => h.as_str(),
    };
    matches!(host_only, "localhost" | "127.0.0.1")
}

fn is_same_loopback_origin(raw_origin: &str, raw_host: &str) -> bool {
    let trimmed = raw_origin.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let host_ok = matches!(
        parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1")
    );
    if !host_ok {
        return false;
    }
    let host_norm = raw_host.trim().to_ascii_lowercase();
    if host_norm.is_empty() {
        return false;
    }
    let origin_norm = trimmed.trim_end_matches('/').to_ascii_lowercase();
    origin_norm == format!("http://{host_norm}") || origin_norm == format!("https://{host_norm}")
}

fn strip_host_port(raw_host: &str) -> &str {
    let h = raw_host.trim();
    if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        match h.rsplit_once(':') {
            Some((name, port)) if port.parse::<u16>().is_ok() => name,
            _ => h,
        }
    }
}

fn is_allowed_host_header(raw_host: &str, allowed_host: Option<&str>) -> bool {
    if is_loopback_host_header(raw_host) {
        return true;
    }
    let Some(expected) = allowed_host.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    strip_host_port(raw_host).eq_ignore_ascii_case(strip_host_port(expected))
}

fn is_private_lan_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let oct = v4.octets();
                // RFC1918 private LAN (10/8, 172.16/12, 192.168/16) or Tailscale/CGNAT (100.64/10).
                // Explicitly excludes link-local/IMDS (169.254.0.0/16) and public IPs.
                v4.is_private() || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
            }
            std::net::IpAddr::V6(v6) => {
                // RFC4193 Unique Local Address (fc00::/7).
                (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        };
    }
    let lower = bare.to_ascii_lowercase();
    if let Some(stem) = lower.strip_suffix(".local") {
        !stem.is_empty()
            && !stem.starts_with('-')
            && !stem.ends_with('-')
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    } else {
        false
    }
}

fn is_same_allowed_origin(raw_origin: &str, raw_host: &str, allowed_host: Option<&str>) -> bool {
    if is_same_loopback_origin(raw_origin, raw_host) {
        return true;
    }
    let Some(expected) = allowed_host.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let trimmed = raw_origin.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    let expected_host = strip_host_port(expected);
    let scheme = parsed.scheme();
    let allow_http_lan = scheme == "http" && is_private_lan_host(expected_host);
    if scheme != "https" && !allow_http_lan {
        return false;
    }
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let origin_host_clean = origin_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(origin_host);
    let expected_host_clean = expected_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(expected_host);
    if !origin_host_clean.eq_ignore_ascii_case(expected_host_clean) {
        return false;
    }
    let host_norm = raw_host.trim().to_ascii_lowercase();
    let origin_norm = trimmed.trim_end_matches('/').to_ascii_lowercase();
    if scheme == "https" {
        origin_norm == format!("https://{host_norm}")
            || origin_norm == format!("https://{}", expected_host.to_ascii_lowercase())
    } else {
        origin_norm == format!("http://{host_norm}")
    }
}

fn check_host_header(
    req: &Request<Incoming>,
    ctl: &UiControlState,
) -> Result<(), Response<Full<Bytes>>> {
    // Allow kubelet HTTP probes on `/api/health` (which send pod IP as Host).
    if req.method() == Method::GET && req.uri().path() == "/api/health" {
        return Ok(());
    }
    let Some(host) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "missing Host header (localhost only)",
        ));
    };
    if !is_allowed_host_header(host, ctl.allowed_host.as_deref()) {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "rejected non-loopback Host header (DNS rebinding protection)",
        ));
    }
    Ok(())
}

fn check_trusted_sso_email(
    req: &Request<Incoming>,
    ctl: &UiControlState,
) -> Result<(), Response<Full<Bytes>>> {
    if req.method() == Method::GET && req.uri().path() == "/api/health" {
        return Ok(());
    }
    let Some(expected) = ctl
        .trusted_email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let mut all_hdrs = req.headers().get_all("x-auth-request-email").iter();
    let Some(first_hdr) = all_hdrs.next() else {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "missing authenticated SSO user header",
        ));
    };
    if all_hdrs.next().is_some() {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "ambiguous duplicate X-Auth-Request-Email headers rejected",
        ));
    }
    let email = first_hdr
        .to_str()
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let Some(email) = email else {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "missing authenticated SSO user header",
        ));
    };
    let eb = expected.to_ascii_lowercase();
    if email.len() != eb.len() || !bool::from(email.as_bytes().ct_eq(eb.as_bytes())) {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "authenticated user is not authorized for this live trade control UI",
        ));
    }
    Ok(())
}

fn check_write_csrf_fence(
    req: &Request<Incoming>,
    ctl: &UiControlState,
    require_json_ct: bool,
) -> Result<(), Response<Full<Bytes>>> {
    let ui_hdr = req
        .headers()
        .get("x-quant-agent-ui")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if ui_hdr != Some("1") {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "missing required X-Quant-Agent-UI: 1 header",
        ));
    }
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !is_same_allowed_origin(origin, host, ctl.allowed_host.as_deref()) {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "rejected cross-origin write request",
            ));
        }
    }
    if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
    {
        if sfs != "same-origin" && sfs != "none" {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "rejected cross-site write request (Sec-Fetch-Site)",
            ));
        }
    }
    if require_json_ct {
        let ct = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !ct.starts_with("application/json") {
            return Err(json_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json",
            ));
        }
    }
    Ok(())
}

async fn read_json_body<T: for<'de> Deserialize<'de>>(
    req: Request<Incoming>,
    ctl: &UiControlState,
) -> Result<T, Response<Full<Bytes>>> {
    let limited = Limited::new(req.into_body(), MAX_UI_BODY_BYTES);
    let bytes = limited
        .collect()
        .await
        .map_err(|_| {
            json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeded 256 KiB limit",
            )
        })?
        .to_bytes();
    serde_json::from_slice::<T>(&bytes).map_err(|e| {
        json_error(
            StatusCode::BAD_REQUEST,
            &ctl.scrub_error(&format!("invalid JSON body: {e}")),
        )
    })
}

async fn read_json_value(
    req: Request<Incoming>,
    ctl: &UiControlState,
) -> Result<Value, Response<Full<Bytes>>> {
    read_json_body::<Value>(req, ctl).await
}

fn with_security_headers(
    status: StatusCode,
    content_type: &'static str,
    cache_control: &'static str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, cache_control)
        .header("Content-Security-Policy", CSP_HEADER)
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .header("Referrer-Policy", "no-referrer")
        .header("Cross-Origin-Resource-Policy", "same-origin")
        .body(Full::new(body))
        .expect("static HTTP headers must build")
}

fn json_ok(val: &impl Serialize) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    with_security_headers(
        StatusCode::OK,
        "application/json; charset=utf-8",
        "no-store",
        Bytes::from(body),
    )
}

fn json_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_else(|_| b"{}".to_vec());
    with_security_headers(
        status,
        "application/json; charset=utf-8",
        "no-store",
        Bytes::from(body),
    )
}

async fn handle_order_filled_callback_via_ui(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let (cfg, _) = ctl.effective_config_and_overrides();
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: ctl.no_telemetry,
        allow_live: ctl.allow_live,
    };
    let broker_box =
        match build_broker_from_config_with_secrets(&cfg, opts, &ctl.secret_store) {
            Ok(b) => b,
            Err(err) => {
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &format!("broker unavailable for fill callback: {err}"),
                );
            }
        };
    let broker: Arc<dyn Broker> = Arc::from(broker_box);
    let tpl_profile = get_bundled_template(&cfg.normalized_template_slug())
        .map(|t| t.risk_profile)
        .unwrap_or_default();
    let policy = RiskPolicy::from_template_and_overrides(&tpl_profile, &cfg.risk_overrides)
        .unwrap_or_default();
    let handler_ctx = Arc::new(FillCallbackHandlerContext {
        broker,
        state_store: RuntimeStateStore::from_config(&cfg),
        policy,
        secret_store: ctl.secret_store.clone(),
        priority_review_notify: Some(Arc::clone(&ctl.run_now_notify)),
    });
    handle_order_filled_http_request(req, handler_ctx).await
}

async fn handle_request(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    // Programmatic HMAC-SHA256 authenticated fill callback from `quantvibe-trade-gateway`:
    // bypasses browser Host/SSO/CSRF checks and enforces strict X-Gateway-Timestamp (<=300s)
    // + constant-time HMAC-SHA256 X-Gateway-Signature authentication fail-closed!
    if req.method() == Method::POST && req.uri().path() == "/v1/callbacks/order-filled" {
        return handle_order_filled_callback_via_ui(req, ctl).await;
    }
    if let Err(resp) = check_host_header(&req, &ctl) {
        return resp;
    }
    if let Err(resp) = check_trusted_sso_email(&req, &ctl) {
        return resp;
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    // Enforce strict CSRF/Origin write fence on all mutating methods.
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let require_json_ct = method != Method::DELETE;
        if let Err(resp) = check_write_csrf_fence(&req, &ctl, require_json_ct) {
            return resp;
        }
    }

    match (method, path.as_str()) {
        (Method::GET, "/") | (Method::GET, "/index.html") => with_security_headers(
            StatusCode::OK,
            "text/html; charset=utf-8",
            "no-store",
            Bytes::from_static(INDEX_HTML.as_bytes()),
        ),
        (Method::GET, "/assets/app.css") => with_security_headers(
            StatusCode::OK,
            "text/css; charset=utf-8",
            "no-cache",
            Bytes::from_static(APP_CSS.as_bytes()),
        ),
        (Method::GET, "/assets/app.js") => with_security_headers(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            "no-cache",
            Bytes::from_static(APP_JS.as_bytes()),
        ),
        (Method::GET, "/favicon.ico") => with_security_headers(
            StatusCode::NO_CONTENT,
            "image/x-icon",
            "public, max-age=86400",
            Bytes::new(),
        ),
        (Method::GET, "/api/health") => json_ok(&json!({
            "status": "ok",
            "service": "quant-agent-ui",
            "timestamp_utc": Utc::now().to_rfc3339(),
        })),
        (Method::GET, "/api/secrets") => {
            // HARD INVARIANT: ONLY metadata (configured/source/updated_at_utc). NEVER values or tails!
            let statuses = ctl.secret_store.status_all();
            json_ok(&json!({ "secrets": statuses }))
        }
        (Method::POST, "/api/secrets") => handle_save_secret(req, ctl).await,
        (Method::DELETE, p) if p.starts_with("/api/secrets/") => {
            let raw_key = p.trim_start_matches("/api/secrets/");
            handle_delete_secret(raw_key, ctl).await
        }
        (Method::GET, "/api/state") => handle_get_state(ctl).await,
        (Method::GET, "/api/status") => handle_get_status(ctl).await,
        (Method::GET, "/api/gateway/governance") => handle_get_gateway_governance(ctl).await,
        (Method::PUT, "/api/gateway/preferences") => handle_put_gateway_preferences(req, ctl).await,
        (Method::POST, p) if p.starts_with("/api/gateway/approvals/") && p.ends_with("/approve") => {
            let id = p
                .trim_start_matches("/api/gateway/approvals/")
                .trim_end_matches("/approve");
            handle_gateway_approval(id, true, req, ctl).await
        }
        (Method::POST, p) if p.starts_with("/api/gateway/approvals/") && p.ends_with("/reject") => {
            let id = p
                .trim_start_matches("/api/gateway/approvals/")
                .trim_end_matches("/reject");
            handle_gateway_approval(id, false, req, ctl).await
        }
        (Method::POST, "/api/config") => handle_update_config(req, ctl).await,
        (Method::POST, "/api/control/pause") => handle_pause_toggle(true, ctl).await,
        (Method::POST, "/api/control/resume") => handle_pause_toggle(false, ctl).await,
        (Method::POST, "/api/control/kill-switch") => handle_kill_switch(req, ctl).await,
        (Method::POST, "/api/control/run-now") => handle_run_now(ctl).await,
        (Method::POST, "/api/control/sync-config") => handle_sync_config_now(ctl).await,
        (Method::POST, "/api/control/test-notification") => {
            handle_test_notification(req, ctl).await
        }
        (Method::POST, p) if p.starts_with("/api/approvals/") && p.ends_with("/approve") => {
            let id = p
                .trim_start_matches("/api/approvals/")
                .trim_end_matches("/approve");
            handle_approve_order(id, req, ctl).await
        }
        (Method::POST, p) if p.starts_with("/api/approvals/") && p.ends_with("/reject") => {
            let id = p
                .trim_start_matches("/api/approvals/")
                .trim_end_matches("/reject");
            handle_reject_order(id, req, ctl).await
        }
        _ => json_error(StatusCode::NOT_FOUND, "endpoint not found"),
    }
}

#[derive(Deserialize)]
struct SaveSecretPayload {
    key: String,
    value: String,
}

async fn handle_save_secret(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let limited = Limited::new(req.into_body(), MAX_UI_BODY_BYTES);
    let bytes = match limited.collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeded 256 KiB limit",
            );
        }
    };
    // Never include serde_json parser details on secret endpoints so submitted bytes can never echo.
    let payload: SaveSecretPayload = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid JSON payload for secret save (expected {\"key\": ..., \"value\": ...})",
            );
        }
    };
    let key = match SecretKeyName::parse(&payload.key) {
        Ok(k) => k,
        Err(err) => {
            let safe = redact_secrets(&err.to_string(), &[payload.value.as_str()]);
            return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&safe));
        }
    };
    match ctl.secret_store.save_secret(key, &payload.value) {
        Ok(status) => {
            ctl.config_changed_notify.notify_waiters();
            json_ok(&json!({ "ok": true, "status": status }))
        }
        Err(err) => {
            // Scrub any accidental echo of the submitted value!
            let safe = redact_secrets(&err.to_string(), &[payload.value.as_str()]);
            json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&safe))
        }
    }
}

async fn handle_delete_secret(
    raw_key: &str,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let decoded = raw_key
        .replace("%20", " ")
        .replace("%5F", "_")
        .replace("%5f", "_");
    let key = match SecretKeyName::parse(&decoded) {
        Ok(k) => k,
        Err(_) => {
            return json_error(StatusCode::BAD_REQUEST, "unsupported secret key name");
        }
    };
    match ctl.secret_store.delete_secret(key) {
        Ok(status) => {
            ctl.config_changed_notify.notify_waiters();
            json_ok(&json!({ "ok": true, "status": status }))
        }
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &ctl.scrub_error(&err.to_string()),
        ),
    }
}

async fn handle_get_state(ctl: Arc<UiControlState>) -> Response<Full<Bytes>> {
    let (cfg, overrides) = ctl.effective_config_and_overrides();
    let secrets = ctl.secret_store.status_all();
    let history = ctl.history_store.load();
    let pending_approvals = ctl
        .approval_queue
        .list(Utc::now())
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.status == PendingApprovalStatus::Pending)
        .collect::<Vec<_>>();
    let kill_switch_active = is_kill_switch_active(&cfg);
    let runtime = ctl.runtime_status.read().await.clone();

    let bundled_templates: Vec<Value> = list_bundled_templates()
        .into_iter()
        .map(|t| {
            json!({
                "slug": t.slug,
                "name": t.name,
                "summary": t.summary,
                "category": t.category,
                "version": t.version,
                "recommended_adapter": t.recommended_adapter.as_str(),
            })
        })
        .collect();

    let prompt_modules: Vec<Value> = PROMPT_MODULES
        .iter()
        .map(|m| {
            json!({
                "id": m.id,
                "title": m.name,
                "description": m.summary,
                "default_enabled": m.default_enabled,
            })
        })
        .collect();

    let bundled_tpl = get_bundled_template(&cfg.normalized_template_slug());
    let effective_risk_policy = bundled_tpl
        .as_ref()
        .and_then(|tpl| RiskPolicy::from_template_and_overrides(&tpl.risk_profile, &cfg.risk_overrides).ok())
        .unwrap_or_else(|| {
            let mut rp = RiskPolicy::default();
            if let Some(allow_options) = cfg.risk_overrides.allow_options {
                rp.allow_options = allow_options;
            }
            if let Some(allow_short) = cfg.risk_overrides.allow_short {
                rp.allow_short = allow_short;
            }
            if let Some(allow_market) = cfg.risk_overrides.allow_market_orders {
                rp.allow_market_orders = allow_market;
            }
            if let Some(allow_ext) = cfg.risk_overrides.allow_extended_hours {
                rp.allow_extended_hours = allow_ext;
            }
            if let Some(req_bracket) = cfg.risk_overrides.require_bracket_on_entry {
                rp.require_bracket_on_entry = req_bracket;
            }
            if let Some(auto_exit) = cfg.risk_overrides.auto_place_exit_orders {
                rp.auto_place_exit_orders = auto_exit;
            }
            if let Some(ws) = cfg.risk_overrides.wash_sale_policy {
                rp.wash_sale_policy = ws;
            }
            rp
        });
    let effective_prompt_markdown = bundled_tpl
        .map(|tpl| compose_effective_template(tpl, &cfg).body_markdown)
        .unwrap_or_else(|| cfg.custom_system_prompt.clone().unwrap_or_default());

    // Best-effort live broker snapshot, market session clock, Trade Gateway health, & gateway
    // governance (preferences, alerts, approvals) fetched CONCURRENTLY so latency stays bounded.
    let (account_snapshot, market_session, gateway_health, gateway_governance) = tokio::join!(
        fetch_ui_account_snapshot(&cfg, ctl.allow_live, &ctl.secret_store),
        fetch_ui_market_session(
            &cfg,
            ctl.allow_live,
            &ctl.secret_store,
            effective_risk_policy.allow_extended_hours,
        ),
        fetch_ui_gateway_health(&cfg, ctl.allow_live, &ctl.secret_store),
        fetch_ui_gateway_governance(&cfg, ctl.allow_live, &ctl.secret_store),
    );
    let diagnostics = build_ui_diagnostics(
        &ctl,
        &cfg,
        &overrides,
        &runtime,
        &effective_risk_policy,
        kill_switch_active,
        pending_approvals.len(),
        &gateway_health,
        &gateway_governance,
        account_snapshot.as_ref(),
    )
    .await;

    let broker_str = match cfg.broker {
        Some(BrokerKind::TradeGateway) => "trade_gateway",
        Some(BrokerKind::Alpaca) => "alpaca",
        Some(BrokerKind::PaperSim) => "paper_sim",
        None => "trade_gateway",
    };
    let ui_adapter_str = match cfg.adapter {
        AdapterKind::Deterministic => "deterministic",
        AdapterKind::OpenAiCompatible => {
            if ctl.strict_swarm_only {
                "agent_acp"
            } else {
                "openai_compatible"
            }
        }
        AdapterKind::AgentCodex | AdapterKind::CodexCli => "agent_codex",
        AdapterKind::AgentAcp | AdapterKind::McpExternal => "agent_acp",
        AdapterKind::AgentSwarm => "agent_swarm",
    };

    let autonomy_mode = match (cfg.execution_env, cfg.permission_policy.as_ref()) {
        (ExecutionEnv::Paper, _) => "PAPER_AUTONOMOUS",
        (ExecutionEnv::Live, Some(pol))
            if pol.turbo_mode.mode == TurboModeKind::Full && pol.turbo_mode.confirm_full_turbo =>
        {
            "FULL_AGENT_CONTROL"
        }
        (ExecutionEnv::Live, Some(pol)) if pol.turbo_mode.mode == TurboModeKind::Limited => {
            "LIMITED_TURBO"
        }
        (ExecutionEnv::Live, _) => "HUMAN_REVIEW",
    };

    let bark_cfg = crate::notify::BarkConfig::from_env();
    let config_json = json!({
        "agent_id": cfg.agent_id,
        "template_slug": cfg.normalized_template_slug(),
        "prompt_mode": cfg.prompt_mode,
        "enabled_prompt_modules": cfg.enabled_prompt_modules,
        "custom_system_prompt": cfg.custom_system_prompt,
        "adapter": ui_adapter_str,
        "openai_base_url": cfg.openai_base_url,
        "openai_model": cfg.openai_model,
        "swarm_endpoint": cfg.swarm_endpoint,
        "swarm_harness": cfg.swarm_harness,
        "swarm_model": cfg.swarm_model,
        "broker": broker_str,
        "trade_gateway_url": cfg.trade_gateway_url,
        "execution_env": cfg.execution_env.as_str().to_ascii_lowercase(),
        "alpaca_paper": cfg.alpaca_paper,
        "confirm_live_trading": cfg.confirm_live_trading,
        "interval_seconds": cfg.interval_seconds,
        "symbols": cfg.symbols,
        "benchmark_symbol": cfg.benchmark_symbol,
        "api_base_url": cfg.api_base_url,
        "upload_policy": cfg.upload_policy.as_str(),
        "manage_only_configured_symbols": cfg.manage_only_configured_symbols,
        "sync_all_account_fills": cfg.sync_all_account_fills,
        "schedule_mode": cfg.schedule_mode,
        "effective_allow_options": effective_risk_policy.allow_options,
        "effective_allow_short": effective_risk_policy.allow_short,
        "effective_allow_market_orders": effective_risk_policy.allow_market_orders,
        "effective_allow_extended_hours": effective_risk_policy.allow_extended_hours,
        "effective_require_bracket_on_entry": effective_risk_policy.require_bracket_on_entry,
        "effective_auto_place_exit_orders": effective_risk_policy.auto_place_exit_orders,
        "effective_wash_sale_policy": effective_risk_policy.wash_sale_policy.as_str(),
        "risk_overrides": cfg.risk_overrides,
    });
    let cloud_config_sync = ctl.cloud_config_sync.read().await.clone();
    let payload = json!({
        "ui_bind": ctl.ui_bind_display,
        "sign_out_url": ctl.sign_out_url,
        "autonomy_mode": autonomy_mode,
        "notify_hub_configured": crate::notify::NotifyHubConfig::from_env().is_some(),
        "bark_configured": bark_cfg.is_some(),
        "bark_preview": bark_cfg.as_ref().map(|b| b.preview.as_str()),
        "paused": overrides.paused,
        "kill_switch_active": kill_switch_active,
        "allow_live_flag": ctl.allow_live,
        "scheduler_enabled": ctl.scheduler_enabled,
        "strict_swarm_only": ctl.strict_swarm_only,
        "runtime": runtime,
        "cloud_config_sync": cloud_config_sync,
        "architecture": {
            "mode": if ctl.strict_swarm_only { "three_tier_isolated" } else { "two_tier_gateway_isolated" },
            "agent_secrets": ["QUANTVIBE_API_KEY", "TRADE_GATEWAY_TOKEN", "AGENT_AI_API_KEY", "QUANTVIBE_SWARM_TOKEN"],
            "broker_keys_location": "quantvibe-trade-gateway (external Protobuf gateway)",
            "ai_execution": if ctl.strict_swarm_only {
                "isolated agent-acp / agent-codex sandboxes via agent-swarm (QUANTVIBE_STRICT_SWARM_ONLY=1)"
            } else {
                "BYOK openai_compatible, $0 deterministic, or optional isolated agent-acp / agent-codex sidecars"
            }
        },
        "gateway_health": gateway_health,
        "gateway_governance": gateway_governance,
        "diagnostics": diagnostics,
        "market_session": market_session,
        "config": config_json,
        "effective_prompt_markdown": effective_prompt_markdown,
        "bundled_templates": bundled_templates,
        "prompt_modules": prompt_modules,
        "secrets": secrets,
        "account_snapshot": account_snapshot,
        "pending_approvals": pending_approvals,
        "recent_runs": history.recent_runs,
        "recent_fills": history.recent_fills,
    });
    json_ok(&payload)
}

async fn handle_get_gateway_governance(ctl: Arc<UiControlState>) -> Response<Full<Bytes>> {
    let (cfg, _) = ctl.effective_config_and_overrides();
    let gov = fetch_ui_gateway_governance(&cfg, ctl.allow_live, &ctl.secret_store).await;
    json_ok(&gov)
}

async fn handle_get_status(ctl: Arc<UiControlState>) -> Response<Full<Bytes>> {
    let (cfg, overrides) = ctl.effective_config_and_overrides();
    let runtime = ctl.runtime_status.read().await.clone();
    let kill_switch_active = is_kill_switch_active(&cfg);
    let pending_approvals = ctl
        .approval_queue
        .list(Utc::now())
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.status == PendingApprovalStatus::Pending)
        .collect::<Vec<_>>();
    let bundled_tpl = get_bundled_template(&cfg.normalized_template_slug());
    let effective_risk_policy = bundled_tpl
        .as_ref()
        .and_then(|tpl| RiskPolicy::from_template_and_overrides(&tpl.risk_profile, &cfg.risk_overrides).ok())
        .unwrap_or_default();
    let (account_snapshot, gateway_health, gateway_governance) = tokio::join!(
        fetch_ui_account_snapshot(&cfg, ctl.allow_live, &ctl.secret_store),
        fetch_ui_gateway_health(&cfg, ctl.allow_live, &ctl.secret_store),
        fetch_ui_gateway_governance(&cfg, ctl.allow_live, &ctl.secret_store),
    );
    let diagnostics = build_ui_diagnostics(
        &ctl,
        &cfg,
        &overrides,
        &runtime,
        &effective_risk_policy,
        kill_switch_active,
        pending_approvals.len(),
        &gateway_health,
        &gateway_governance,
        account_snapshot.as_ref(),
    )
    .await;
    json_ok(&diagnostics)
}

async fn probe_swarm_sidecar_health(endpoint: &str) -> Result<u16, String> {
    let base = endpoint.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("swarm_endpoint is not configured".to_string());
    }
    let parsed = Url::parse(base).map_err(|e| format!("invalid swarm_endpoint URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("swarm_endpoint must use http:// or https://".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "swarm_endpoint is missing a host".to_string())?;
    let host_clean = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let allowed = is_loopback_host(&parsed)
        || is_private_lan_host(host_clean)
        || (!host_clean.contains('.') && !host_clean.is_empty());
    if !allowed {
        return Err("swarm_endpoint host must be loopback, private LAN, or internal Compose service".to_string());
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(2000))
        .build()
        .map_err(|e| format!("failed to build probe client: {e}"))?;
    let url = format!("{base}/healthz");
    match client.get(&url).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if resp.status().is_success() {
                Ok(code)
            } else {
                Err(format!("GET {url} returned HTTP {code}"))
            }
        }
        Err(err) => Err(format!("unreachable ({err})")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_ui_diagnostics(
    ctl: &UiControlState,
    cfg: &AgentConfig,
    overrides: &UiConfigOverrides,
    runtime: &UiRuntimeStatus,
    effective_risk: &RiskPolicy,
    kill_switch_active: bool,
    local_pending_approvals: usize,
    gateway_health: &Value,
    gateway_governance: &Value,
    account_snapshot: Option<&Value>,
) -> Value {
    let gw_reachable = gateway_health
        .get("reachable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let gw_token_configured = ctl
        .secret_store
        .resolve_runtime_secret(SecretKeyName::TradeGatewayToken)
        .is_some();
    let qv_key_configured = ctl
        .secret_store
        .resolve_runtime_secret(SecretKeyName::QuantvibeApiKey)
        .is_some();
    let ai_key_configured = ctl
        .secret_store
        .resolve_runtime_secret(SecretKeyName::AgentAiApiKey)
        .is_some();

    // Fetch read-only gateway callback, exit-plan, and wash-sale statuses concurrently when reachable.
    let (cb_res, exit_res, ws_res) = if gw_reachable {
        if let Ok((_, broker)) = build_gateway_client_for_ui(cfg, ctl.allow_live, &ctl.secret_store) {
            let (c, e, w) = tokio::join!(
                broker.fetch_gateway_callbacks_status(),
                broker.fetch_gateway_exit_plans(),
                broker.fetch_gateway_wash_sale_status(),
            );
            (c.ok(), e.ok(), w.ok())
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    let mut checks: Vec<Value> = Vec::with_capacity(6);
    let mut err_count = 0usize;
    let mut warn_count = 0usize;

    // 1. Trade Gateway & Broker
    let (gw_status, gw_detail, gw_hint): (&str, String, Option<String>) = if gw_reachable {
        let eq = account_snapshot
            .and_then(|s| s.get("equity_nav"))
            .and_then(Value::as_f64)
            .map(|v| format!(" · Equity ${v:.2}"))
            .unwrap_or_default();
        let summary = gateway_health
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("Connected");
        if account_snapshot.is_none() {
            (
                "warn",
                format!("Gateway reachable, but broker account snapshot failed ({summary})"),
                Some(
                    "Open your Trade Gateway UI (:8788) and save valid Alpaca Paper (PK...) or Live (AK...) API keys in the write-only vault."
                        .to_string(),
                ),
            )
        } else {
            ("ok", format!("{summary}{eq}"), None)
        }
    } else if !gw_token_configured {
        (
            "error",
            "TRADE_GATEWAY_TOKEN is not configured in quant-agent.".to_string(),
            Some(
                "Open the API Keys (Write-Only) tab and save the same TRADE_GATEWAY_TOKEN configured on quantvibe-trade-gateway."
                    .to_string(),
            ),
        )
    } else {
        let raw_summary = gateway_health
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("Trade Gateway unreachable");
        (
            "error",
            format!("Trade Gateway unreachable: {}", ctl.scrub_error(raw_summary)),
            Some(
                "Confirm the quantvibe-trade-gateway container is running, TRADE_GATEWAY_TOKEN matches both containers, and Alpaca keys are saved in the Trade Gateway UI (:8788)."
                    .to_string(),
            ),
        )
    };
    if gw_status == "error" {
        err_count += 1;
    } else if gw_status == "warn" {
        warn_count += 1;
    }
    checks.push(json!({
        "id": "trade_gateway",
        "title": "Trade Gateway & Broker",
        "status": gw_status,
        "detail": gw_detail,
        "hint": gw_hint,
    }));

    // 2. Order-Fill Callbacks & Auto-Exits
    let (cb_status, cb_detail, cb_hint): (&str, String, Option<String>) = if !gw_reachable {
        (
            "warn",
            format!(
                "Cannot inspect fill callbacks while Trade Gateway is offline (local fill monitor: {}s).",
                cfg.exit_monitor_interval_secs
            ),
            Some("Restore Trade Gateway connectivity first; exit monitoring will resume automatically.".to_string()),
        )
    } else {
        let registered_urls = cb_res
            .as_ref()
            .and_then(|v| {
                v.get("registered_count")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        v.get("callback_urls")
                            .and_then(Value::as_array)
                            .map(|a| a.len() as u64)
                    })
                    .or_else(|| {
                        v.get("callbacks")
                            .and_then(Value::as_array)
                            .map(|a| a.len() as u64)
                    })
                    .or_else(|| v.get("urls").and_then(Value::as_array).map(|a| a.len() as u64))
            })
            .unwrap_or(0);
        let active_plans = exit_res
            .as_ref()
            .and_then(|v| {
                v.get("plans")
                    .and_then(Value::as_array)
                    .or_else(|| v.as_array())
                    .map(|a| a.len())
            })
            .unwrap_or(0);
        if registered_urls > 0 {
            (
                "ok",
                format!(
                    "{registered_urls} signed callback URL active · {active_plans} gateway exit plan(s) · {}s backup monitor",
                    cfg.exit_monitor_interval_secs
                ),
                None,
            )
        } else {
            (
                "warn",
                format!(
                    "No programmatic fill callback URL registered yet · {active_plans} exit plan(s) · {}s backup monitor active",
                    cfg.exit_monitor_interval_secs
                ),
                Some(
                    "Set QUANTVIBE_FILL_CALLBACK_URL=http://quant-agent:8787/v1/callbacks/order-filled (and matching QUANT_GATEWAY_FILL_CALLBACK_URL) in Docker Compose, or upgrade quantvibe-trade-gateway to the latest image."
                        .to_string(),
                ),
            )
        }
    };
    if cb_status == "error" {
        err_count += 1;
    } else if cb_status == "warn" {
        warn_count += 1;
    }
    checks.push(json!({
        "id": "fill_callbacks_and_exits",
        "title": "Order-Fill Callbacks & Auto-Exits",
        "status": cb_status,
        "detail": cb_detail,
        "hint": cb_hint,
    }));

    // 3. AI Decision Engine / Sidecar
    let (ai_status, ai_detail, ai_hint): (&str, String, Option<String>) = match cfg.adapter {
        AdapterKind::Deterministic => (
            "ok",
            "Deterministic rules engine ($0 LLM cost — no AI API key or sidecar required).".to_string(),
            None,
        ),
        AdapterKind::OpenAiCompatible => {
            let base = cfg.openai_base_url.trim();
            let model = cfg.openai_model.trim();
            let is_local_llm = Url::parse(base)
                .ok()
                .map(|u| is_loopback_host(&u) || u.host_str().is_some_and(is_private_lan_host))
                .unwrap_or(false);
            if !ai_key_configured && !is_local_llm {
                (
                    "error",
                    "openai_compatible selected, but no AI API key is saved.".to_string(),
                    Some(
                        "Open the API Keys (Write-Only) tab and save your OpenAI-compatible API key (AGENT_AI_API_KEY), or switch to $0 deterministic / OAuth-backed agent_acp."
                            .to_string(),
                    ),
                )
            } else if model.is_empty() {
                (
                    "warn",
                    "OpenAI-compatible key configured, but openai_model is blank.".to_string(),
                    Some("Set OpenAI-Compatible Model (e.g. gpt-5-mini) in the Strategy & Prompts tab.".to_string()),
                )
            } else {
                (
                    "ok",
                    format!(
                        "openai_compatible ready (model: {model}{}).",
                        if base.is_empty() { "" } else { ", custom endpoint" }
                    ),
                    None,
                )
            }
        }
        AdapterKind::AgentAcp | AdapterKind::AgentCodex | AdapterKind::AgentSwarm | AdapterKind::McpExternal => {
            let ep = cfg.swarm_endpoint.as_deref().unwrap_or("").trim();
            if ep.is_empty() {
                (
                    "error",
                    format!("Adapter {:?} selected, but swarm_endpoint is empty.", cfg.adapter),
                    Some(
                        "Set Isolated AI Sidecar Endpoint (e.g. http://agent-acp:7777 or http://agent-codex:7778) in Strategy & Prompts or QUANTVIBE_SWARM_ENDPOINT in .env."
                            .to_string(),
                    ),
                )
            } else {
                match probe_swarm_sidecar_health(ep).await {
                    Ok(code) => (
                        "ok",
                        format!("Isolated sidecar healthy at {ep} (HTTP {code} /healthz)."),
                        None,
                    ),
                    Err(reason) => {
                        let hint = if matches!(cfg.adapter, AdapterKind::AgentCodex) {
                            "Check that your agent-codex container is running on agent-llm-net and configured with OPENAI_API_KEY and matching AGENT_SWARM_TOKEN."
                        } else {
                            "Check that your agent-acp sidecar container is running on agent-llm-net with your logged-in ACP CLI OAuth JSON mounted (chmod 0600) and matching AGENT_SWARM_TOKEN. No cloud studio API key is needed."
                        };
                        (
                            "error",
                            format!("AI sidecar probe failed at {ep}: {}", ctl.scrub_error(&reason)),
                            Some(hint.to_string()),
                        )
                    }
                }
            }
        }
        AdapterKind::CodexCli => {
            if ai_key_configured {
                ("ok", "codex_cli adapter configured with API key.".to_string(), None)
            } else {
                (
                    "error",
                    "codex_cli selected, but no AI API key is saved.".to_string(),
                    Some("Save your OpenAI API key (AGENT_AI_API_KEY) in the API Keys tab.".to_string()),
                )
            }
        }
    };
    if ai_status == "error" {
        err_count += 1;
    } else if ai_status == "warn" {
        warn_count += 1;
    }
    checks.push(json!({
        "id": "ai_engine",
        "title": "AI Decision Engine",
        "status": ai_status,
        "detail": ai_detail,
        "hint": ai_hint,
    }));

    // 4. QuantVibe Platform Sync (Optional)
    let (plat_status, plat_detail, plat_hint): (&str, String, Option<String>) = if qv_key_configured {
        (
            "ok",
            format!(
                "QUANTVIBE_API_KEY configured · endpoint {} (policy: {})",
                cfg.api_base_url,
                cfg.upload_policy.as_str()
            ),
            None,
        )
    } else {
        (
            "info",
            "Running in standalone local mode (no QUANTVIBE_API_KEY configured).".to_string(),
            Some(
                "Optional: create an Agent API Key at https://quantvibe.app/terminal/account?tab=agents and save it in API Keys (Write-Only) to enable Desk Cards, GroundTruthPacks, and My Traders Arena tracking."
                    .to_string(),
            ),
        )
    };
    checks.push(json!({
        "id": "platform_telemetry",
        "title": "QuantVibe Platform Sync",
        "status": plat_status,
        "detail": plat_detail,
        "hint": plat_hint,
    }));

    // 5. Safety Guardrails & Wash-Sale Protection
    let gw_pending_approvals = gateway_governance
        .get("approvals")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let total_pending = local_pending_approvals + gw_pending_approvals;
    let active_ws_cooldowns = ws_res
        .as_ref()
        .and_then(|v| v.get("cooldowns").and_then(Value::as_array).map(|a| a.len()))
        .unwrap_or(0);
    let gw_ws_policy = gateway_governance
        .get("preferences")
        .and_then(|p| p.get("wash_sale_policy"))
        .and_then(Value::as_str)
        .unwrap_or(effective_risk.wash_sale_policy.as_str());
    let (guard_status, guard_detail, guard_hint): (&str, String, Option<String>) =
        if kill_switch_active {
            (
                "error",
                "Emergency Kill Switch is ACTIVE — all new opening trades are halted.".to_string(),
                Some("Review your open positions and click Clear Kill Switch in the header when ready to resume.".to_string()),
            )
        } else if overrides.paused {
            (
                "warn",
                "Scheduler is PAUSED — automated cycles will not run until resumed.".to_string(),
                Some("Click Resume in the top header bar to re-enable scheduled cycles.".to_string()),
            )
        } else if total_pending > 0 {
            (
                "warn",
                format!(
                    "{total_pending} order(s) awaiting Stage B human approval · GTC brackets {} · 30d Wash-Sale: {} ({active_ws_cooldowns} cooldown(s))",
                    if effective_risk.require_bracket_on_entry { "ON" } else { "OFF" },
                    gw_ws_policy.to_ascii_uppercase()
                ),
                Some("Review pending orders on the Overview tab to approve or reject them before TTL expiry.".to_string()),
            )
        } else {
            (
                "ok",
                format!(
                    "GTC brackets {} · Auto-exits {} · 30d IRS Wash-Sale: {} ({active_ws_cooldowns} active cooldown(s))",
                    if effective_risk.require_bracket_on_entry { "ON" } else { "OFF" },
                    if effective_risk.auto_place_exit_orders { "ON" } else { "OFF" },
                    gw_ws_policy.to_ascii_uppercase()
                ),
                None,
            )
        };
    if guard_status == "error" {
        err_count += 1;
    } else if guard_status == "warn" {
        warn_count += 1;
    }
    checks.push(json!({
        "id": "safety_guardrails",
        "title": "Safety Guardrails & Wash-Sale Guard",
        "status": guard_status,
        "detail": guard_detail,
        "hint": guard_hint,
    }));

    // 6. Scheduler & Last Cycle
    let (sched_status, sched_detail, sched_hint): (&str, String, Option<String>) =
        if let Some(ref err) = runtime.last_error {
            let clean_err = ctl.scrub_error(err);
            (
                "error",
                format!(
                    "Last cycle failed ({} completed): {clean_err}",
                    runtime.cycles_completed
                ),
                Some(
                    "Fix the issue reported above (commonly broker keys, AI engine/sidecar auth, or network access), then click Run Cycle Now to re-test."
                        .to_string(),
                ),
            )
        } else if matches!(
            runtime.state.as_str(),
            "awaiting_credentials" | "waiting_for_setup"
        ) {
            (
                "warn",
                "Waiting for initial credential setup before starting cycles.".to_string(),
                Some(
                    "Save TRADE_GATEWAY_TOKEN in the API Keys tab (and Alpaca keys in Trade Gateway UI :8788), then click Run Cycle Now."
                        .to_string(),
                ),
            )
        } else if !ctl.scheduler_enabled {
            (
                "warn",
                format!(
                    "UI-only mode (background scheduler disabled) · {} cycle(s) completed.",
                    runtime.cycles_completed
                ),
                Some("Launch with quant-agent daemon (default in Docker Compose) for automatic scheduled cycles.".to_string()),
            )
        } else {
            let last_str = runtime
                .last_cycle_utc
                .as_deref()
                .map(|t| format!("last cycle {t}"))
                .unwrap_or_else(|| "awaiting first cycle".to_string());
            (
                "ok",
                format!(
                    "Active (every {}s) · {} cycle(s) completed · {last_str}",
                    cfg.interval_seconds, runtime.cycles_completed
                ),
                None,
            )
        };
    if sched_status == "error" {
        err_count += 1;
    } else if sched_status == "warn" {
        warn_count += 1;
    }
    checks.push(json!({
        "id": "scheduler_and_cycles",
        "title": "Scheduler & Last Cycle",
        "status": sched_status,
        "detail": sched_detail,
        "hint": sched_hint,
    }));

    let (overall, summary) = if matches!(
        runtime.state.as_str(),
        "awaiting_credentials" | "waiting_for_setup"
    ) && !gw_token_configured
    {
        (
            "setup_required",
            "Setup required: save TRADE_GATEWAY_TOKEN and broker keys to start trading.".to_string(),
        )
    } else if err_count > 0 {
        (
            "error",
            format!(
                "{err_count} error(s) and {warn_count} warning(s) need attention — see hints below."
            ),
        )
    } else if warn_count > 0 {
        (
            "degraded",
            format!(
                "Operational with {warn_count} warning(s) — review hints below."
            ),
        )
    } else {
        (
            "healthy",
            format!(
                "All {} checks healthy ({} mode, {} adapter).",
                checks.len(),
                cfg.execution_env.as_str().to_ascii_lowercase(),
                cfg.adapter.as_str()
            ),
        )
    };

    json!({
        "overall": overall,
        "summary": summary,
        "checked_at_utc": Utc::now().to_rfc3339(),
        "error_count": err_count,
        "warning_count": warn_count,
        "checks": checks,
    })
}

fn market_session_display_label(session: MarketSession, mode: ScheduleMode) -> &'static str {
    match session {
        MarketSession::Regular => "Regular Market · Equities + Options",
        MarketSession::PreMarket => "Pre-Market (04:00–09:30 ET) · Equities Only",
        MarketSession::AfterHours => "After-Hours (16:00–20:00 ET) · Equities Only",
        MarketSession::Overnight => match mode {
            ScheduleMode::Hours23_5 => "Overnight 23/5 (21:00–04:00 ET) · Equities Only",
            ScheduleMode::Ats24_5 => "Overnight ATS 24/5 (20:00–04:00 ET) · Equities Only",
            ScheduleMode::Legacy16h => "Overnight · Equities Only",
        },
        MarketSession::MaintenanceBreak => "Daily Maintenance Break (20:00–21:00 ET)",
        MarketSession::Closed => "Market Closed (Weekend / Holiday)",
    }
}

async fn fetch_ui_market_session(
    cfg: &AgentConfig,
    allow_live: bool,
    secret_store: &SecretStore,
    allow_extended_hours: bool,
) -> Value {
    let now = Utc::now();
    let cfg_mode = cfg.effective_schedule_mode();
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live,
    };
    let clock_opt = match build_broker_from_config_with_secrets(cfg, opts, secret_store) {
        Ok(broker) => tokio::time::timeout(Duration::from_millis(1500), broker.get_market_clock())
            .await
            .ok()
            .and_then(Result::ok),
        Err(_) => None,
    };

    let (session, effective_mode, timestamp_utc, next_open_utc, next_close_utc, source) =
        if let Some(clk) = clock_opt {
            let mode = resolve_effective_schedule_mode(cfg_mode, Some(&clk));
            let sess = infer_us_market_session_with_mode(now, Some(&clk), mode);
            let ts = if clk.timestamp_utc.trim().is_empty() {
                now.to_rfc3339()
            } else {
                clk.timestamp_utc
            };
            (sess, mode, ts, clk.next_open_utc, clk.next_close_utc, "gateway_clock")
        } else {
            let sess = infer_us_market_session_with_mode(now, None, cfg_mode);
            (
                sess,
                cfg_mode,
                now.to_rfc3339(),
                String::new(),
                String::new(),
                "local_calendar",
            )
        };

    json!({
        "session_phase": session.as_phase_str(),
        "session": session.as_str(),
        "label": market_session_display_label(session, effective_mode),
        "is_open": session == MarketSession::Regular,
        "can_trade_equities": session.can_trade_equities() && (session == MarketSession::Regular || allow_extended_hours),
        "can_trade_options": session.can_trade_options(),
        "is_extended_hours": session.is_extended_hours(),
        "schedule_mode": effective_mode.as_str(),
        "allow_extended_hours": allow_extended_hours,
        "timestamp_utc": timestamp_utc,
        "next_open_utc": next_open_utc,
        "next_close_utc": next_close_utc,
        "source": source,
    })
}

async fn fetch_ui_account_snapshot(
    cfg: &AgentConfig,
    allow_live: bool,
    secret_store: &SecretStore,
) -> Option<Value> {
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live,
    };
    let broker = build_broker_from_config_with_secrets(cfg, opts, secret_store).ok()?;
    let snap = tokio::time::timeout(Duration::from_millis(2500), broker.get_account_snapshot())
        .await
        .ok()?
        .ok()?;
    let cap = build_capital_deployment(&snap, &[]);
    let positions: Vec<Value> = snap
        .positions
        .iter()
        .map(|p| {
            json!({
                "symbol": p.symbol,
                "asset_type": p.asset_type.as_wire_str(),
                "quantity": p.quantity.to_f64(),
                "avg_cost": p.avg_cost.to_f64(),
                "mark_price": p.mark_price.to_f64(),
                "market_value": p.market_value.to_f64(),
                "unrealized_pnl": p.unrealized_pnl.to_f64(),
            })
        })
        .collect();
    Some(json!({
        "as_of_utc": snap.as_of_utc,
        "equity_nav": snap.equity_nav.to_f64(),
        "cash": snap.cash.to_f64(),
        "buying_power": snap.buying_power.to_f64(),
        "realized_pnl": snap.realized_pnl.to_f64(),
        "unrealized_pnl": snap.unrealized_pnl.to_f64(),
        "roi_pct": snap.roi_pct.to_f64(),
        "drawdown_pct": snap.drawdown_pct.to_f64(),
        "invested_pct": cap.invested_pct,
        "cash_pct": cap.cash_pct,
        "positions": positions,
    }))
}

fn resolve_configured_gateway_url(cfg: &AgentConfig) -> Option<String> {
    cfg.trade_gateway_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("TRADE_GATEWAY_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            std::env::var("QUANTVIBE_TRADE_GATEWAY_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

/// Computes a safe browser-accessible local console URL for `quantvibe-trade-gateway`
/// (maps Docker Compose internal service host `quantvibe-trade-gateway` -> `127.0.0.1` for the host browser).
fn browser_gateway_console_url(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    if host.eq_ignore_ascii_case("quantvibe-trade-gateway")
        || host.eq_ignore_ascii_case("trade-gateway")
    {
        return Some(format!("http://127.0.0.1{port_part}/"));
    }
    Some(format!("{scheme}://{host}{port_part}/"))
}

fn build_gateway_client_for_ui(
    cfg: &AgentConfig,
    allow_live: bool,
    secret_store: &SecretStore,
) -> Result<(String, TradeGatewayBroker), String> {
    let Some(gw_url) = resolve_configured_gateway_url(cfg) else {
        return Err("trade_gateway_url not configured".into());
    };
    let token = secret_store.resolve_runtime_secret(SecretKeyName::TradeGatewayToken);
    let confirm_live = cfg.confirm_live_trading
        || std::env::var("QUANTVIBE_CONFIRM_LIVE_TRADING")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let broker = TradeGatewayBroker::new(
        gw_url.clone(),
        token,
        cfg.execution_env,
        cfg.alpaca_paper,
        allow_live,
        confirm_live,
    )
    .map_err(|e| redact_secrets(&e.to_string(), &[]))?
    .with_retry_config(0, 50);
    Ok((gw_url, broker))
}

async fn fetch_ui_gateway_health(
    cfg: &AgentConfig,
    allow_live: bool,
    secret_store: &SecretStore,
) -> Value {
    let Some(gw_url) = resolve_configured_gateway_url(cfg) else {
        return json!({
            "configured": false,
            "reachable": false,
            "url": null,
            "console_url": null,
            "summary": "Configure trade_gateway_url (e.g. http://quantvibe-trade-gateway:8788)"
        });
    };
    let console_url = browser_gateway_console_url(&gw_url);
    match build_gateway_client_for_ui(cfg, allow_live, secret_store) {
        Ok((_, broker)) => match tokio::time::timeout(
            Duration::from_millis(1500),
            crate::broker::Broker::health_check(&broker),
        )
        .await
        {
            Ok(Ok(summary)) => json!({
                "configured": true,
                "reachable": true,
                "url": gw_url,
                "console_url": console_url,
                "summary": summary
            }),
            Ok(Err(err)) => json!({
                "configured": true,
                "reachable": false,
                "url": gw_url,
                "console_url": console_url,
                "summary": redact_secrets(&err.to_string(), &[])
            }),
            Err(_) => json!({
                "configured": true,
                "reachable": false,
                "url": gw_url,
                "console_url": console_url,
                "summary": "gateway health check timed out"
            }),
        },
        Err(summary) => json!({
            "configured": true,
            "reachable": false,
            "url": gw_url,
            "console_url": console_url,
            "summary": summary
        }),
    }
}

/// Forwards read-only inspection of gateway-enforced User Trading Preferences, secret-redacted
/// Trade Alerts, and Gateway Stage B Pending Approvals via binary Protobuf (`quantvibe.trade_gateway.v1`).
async fn fetch_ui_gateway_governance(
    cfg: &AgentConfig,
    allow_live: bool,
    secret_store: &SecretStore,
) -> Value {
    let Some(gw_url) = resolve_configured_gateway_url(cfg) else {
        return json!({
            "configured": false,
            "reachable": false,
            "console_url": null,
            "preferences": null,
            "alerts": [],
            "approvals": [],
            "error": "trade_gateway_url is not configured"
        });
    };
    let console_url = browser_gateway_console_url(&gw_url);
    let broker = match build_gateway_client_for_ui(cfg, allow_live, secret_store) {
        Ok((_, b)) => b,
        Err(err) => {
            return json!({
                "configured": true,
                "reachable": false,
                "console_url": console_url,
                "preferences": null,
                "alerts": [],
                "approvals": [],
                "error": err
            });
        }
    };

    let timeout = Duration::from_millis(2000);
    let (prefs_res, alerts_res, approvals_res) = tokio::join!(
        tokio::time::timeout(timeout, broker.get_gateway_preferences()),
        tokio::time::timeout(timeout, broker.list_gateway_alerts(25)),
        tokio::time::timeout(timeout, broker.list_gateway_approvals()),
    );

    let preferences = prefs_res.ok().and_then(Result::ok);
    let alerts = alerts_res.ok().and_then(Result::ok).unwrap_or_default();
    let approvals = approvals_res.ok().and_then(Result::ok).unwrap_or_default();
    let reachable = preferences.is_some() || !alerts.is_empty() || !approvals.is_empty();

    json!({
        "configured": true,
        "reachable": reachable,
        "console_url": console_url,
        "preferences": preferences,
        "alerts": alerts,
        "approvals": approvals,
    })
}

async fn handle_update_config(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let body = match read_json_value(req, &ctl).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(obj) = body.as_object() else {
        return json_error(StatusCode::BAD_REQUEST, "config update must be a JSON object");
    };

    // Never accept secret fields in /api/config — secrets MUST go through write-only /api/secrets.
    for key in obj.keys() {
        let lower = key.trim().to_ascii_lowercase();
        if FORBIDDEN_SECRET_FIELDS.contains(&lower.as_str()) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "API keys and secrets must be saved exclusively via the write-only /api/secrets endpoint",
            );
        }
    }

    let (current_cfg, mut ov) = ctl.effective_config_and_overrides();

    if let Some(slug) = obj.get("template_slug").and_then(Value::as_str) {
        let trimmed = slug.trim();
        if !trimmed.is_empty() {
            ov.template_slug = Some(AgentConfig::normalize_template_slug(trimmed));
        }
    }
    if let Some(mode_val) = obj.get("prompt_mode") {
        let parsed_mode = mode_val
            .as_str()
            .ok_or_else(|| "prompt_mode must be a string".to_string())
            .and_then(PromptMode::parse);
        match parsed_mode {
            Ok(m) => ov.prompt_mode = Some(m),
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, &err);
            }
        }
    }
    if let Some(mods) = obj.get("enabled_prompt_modules").and_then(Value::as_array) {
        let allowed: Vec<&str> = PROMPT_MODULES.iter().map(|m| m.id).collect();
        let mut clean = Vec::new();
        for item in mods {
            let Some(id) = item.as_str() else {
                continue;
            };
            let trimmed = id.trim();
            if !allowed.contains(&trimmed) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("unknown prompt module `{trimmed}`"),
                );
            }
            if !clean.iter().any(|x| x == trimmed) {
                clean.push(trimmed.to_string());
            }
        }
        ov.enabled_prompt_modules = Some(clean);
    }
    if let Some(prompt) = obj.get("custom_system_prompt").and_then(Value::as_str) {
        ov.custom_system_prompt = Some(prompt.to_string());
    }
    if let Some(adapter_str) = obj.get("adapter").and_then(Value::as_str) {
        match AdapterKind::parse(adapter_str) {
            Ok(AdapterKind::OpenAiCompatible) => {
                if ctl.strict_swarm_only {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "direct LLM API adapter (`openai_compatible`) is disabled when QUANTVIBE_STRICT_SWARM_ONLY=1; select `agent_acp`, `agent_codex`, `agent_swarm`, or `deterministic`",
                    );
                }
                ov.adapter = Some(AdapterKind::OpenAiCompatible);
            }
            Ok(AdapterKind::CodexCli) => ov.adapter = Some(AdapterKind::AgentCodex),
            Ok(AdapterKind::McpExternal) => ov.adapter = Some(AdapterKind::AgentAcp),
            Ok(a) => ov.adapter = Some(a),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid adapter `{adapter_str}` (expected deterministic | openai_compatible | agent_acp | agent_codex | agent_swarm)"),
                );
            }
        }
    }
    if obj.contains_key("openai_base_url") || obj.contains_key("openai_model") {
        if ctl.strict_swarm_only {
            return json_error(
                StatusCode::BAD_REQUEST,
                "LLM API endpoints/models belong exclusively inside your isolated AI sidecar when QUANTVIBE_STRICT_SWARM_ONLY=1",
            );
        }
        if let Some(url) = obj.get("openai_base_url").and_then(Value::as_str) {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                if let Err(err) = crate::adapters::openai::validate_openai_base_url(trimmed) {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid openai_base_url: {err}"),
                    );
                }
            }
            ov.openai_base_url = Some(trimmed.to_string());
        }
        if let Some(model) = obj.get("openai_model").and_then(Value::as_str) {
            ov.openai_model = Some(model.trim().to_string());
        }
    }
    if let Some(ep) = obj.get("swarm_endpoint").and_then(Value::as_str) {
        ov.swarm_endpoint = Some(ep.trim().to_string());
    }
    if let Some(h) = obj.get("swarm_harness").and_then(Value::as_str) {
        ov.swarm_harness = Some(h.trim().to_string());
    }
    if let Some(m) = obj.get("swarm_model").and_then(Value::as_str) {
        ov.swarm_model = Some(m.trim().to_string());
    }
    if let Some(broker_str) = obj.get("broker").and_then(Value::as_str) {
        match BrokerKind::parse(broker_str) {
            Ok(BrokerKind::TradeGateway) => ov.broker = Some(BrokerKind::TradeGateway),
            Ok(BrokerKind::Alpaca) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "direct broker execution (`alpaca`) is disabled in quant-agent; all trades must route via `trade_gateway` (quantvibe-trade-gateway) so broker keys, user preferences, guardrails, and alerts are enforced in the gateway",
                );
            }
            Ok(BrokerKind::PaperSim) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "paper_sim cannot be selected as runtime broker (all trades route via trade_gateway)",
                );
            }
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid broker `{broker_str}` (expected trade_gateway)"),
                );
            }
        }
    }
    if let Some(gw_url) = obj.get("trade_gateway_url").and_then(Value::as_str) {
        ov.trade_gateway_url = Some(gw_url.trim().to_string());
    }
    if let Some(env_str) = obj.get("execution_env").and_then(Value::as_str) {
        let parsed_env = match env_str.trim().to_ascii_lowercase().as_str() {
            "paper" => ExecutionEnv::Paper,
            "live" => ExecutionEnv::Live,
            other => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid execution_env `{other}` (expected paper | live)"),
                );
            }
        };
        if parsed_env == ExecutionEnv::Live && current_cfg.execution_env != ExecutionEnv::Live {
            let phrase = obj
                .get("confirm_live_phrase")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if phrase != LIVE_CONFIRM_PHRASE {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "switching to LIVE real-money trading requires explicit confirm_live_phrase == \"ENABLE LIVE TRADING\"",
                );
            }
        }
        ov.execution_env = Some(parsed_env);
        ov.alpaca_paper = Some(parsed_env != ExecutionEnv::Live);
        ov.confirm_live_trading = Some(parsed_env == ExecutionEnv::Live);
    }
    if let Some(interval) = obj.get("interval_seconds").and_then(Value::as_u64) {
        if !(10..=86_400).contains(&interval) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "interval_seconds must be between 10 and 86400",
            );
        }
        ov.interval_seconds = Some(interval);
    }
    if let Some(syms) = obj.get("symbols").and_then(Value::as_array) {
        let mut clean = Vec::new();
        for item in syms {
            if let Some(s) = item.as_str() {
                let canon = canonicalize_symbol(s);
                if !canon.is_empty() && !clean.contains(&canon) {
                    clean.push(canon);
                }
            }
        }
        ov.symbols = Some(clean);
    }
    if let Some(bench) = obj.get("benchmark_symbol").and_then(Value::as_str) {
        let canon = canonicalize_symbol(bench);
        if !canon.is_empty() {
            ov.benchmark_symbol = Some(canon);
        }
    }
    if let Some(api_base) = obj.get("api_base_url").and_then(Value::as_str) {
        ov.api_base_url = Some(api_base.trim().to_string());
    }
    if let Some(up_str) = obj.get("upload_policy").and_then(Value::as_str) {
        match UploadPolicy::parse(up_str) {
            Ok(p) => ov.upload_policy = Some(p),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid upload_policy `{up_str}`"),
                );
            }
        }
    }
    if let Some(v) = obj
        .get("manage_only_configured_symbols")
        .and_then(Value::as_bool)
    {
        ov.manage_only_configured_symbols = Some(v);
    }
    if let Some(v) = obj.get("sync_all_account_fills").and_then(Value::as_bool) {
        ov.sync_all_account_fills = Some(v);
    }
    if let Some(mode_str) = obj.get("schedule_mode").and_then(Value::as_str) {
        match ScheduleMode::parse(mode_str) {
            Ok(parsed) => ov.schedule_mode = Some(parsed.as_str().to_string()),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "invalid schedule_mode `{mode_str}` (expected 23_5 | 24_5_ats | legacy_16h)"
                    ),
                );
            }
        }
    }
    if let Some(risk_val) = obj.get("risk_overrides") {
        match serde_json::from_value::<RiskOverrides>(risk_val.clone()) {
            Ok(r) => ov.risk_overrides = Some(r),
            Err(e) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &ctl.scrub_error(&format!("invalid risk_overrides: {e}")),
                );
            }
        }
    }

    // Validate the resulting merged AgentConfig before persisting!
    let mut candidate = ctl.base_config.clone();
    apply_ui_overrides(&mut candidate, &ov);
    if let Err(err) = candidate.validate() {
        return json_error(
            StatusCode::BAD_REQUEST,
            &ctl.scrub_error(&format!("invalid configuration: {err}")),
        );
    }
    if candidate.broker == Some(BrokerKind::TradeGateway)
        && candidate
            .trade_gateway_url
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "trade_gateway_url is required when broker is set to trade_gateway",
        );
    }

    // Also block persisting any exact currently-stored vault secret value (even custom non-prefixed tokens).
    if let Ok(serialized_ov) = serde_json::to_string(&ov) {
        let stored_vals = ctl.secret_store.stored_values_for_redaction();
        if stored_vals
            .iter()
            .any(|s| s.len() >= 6 && serialized_ov.contains(s.as_str()))
        {
            return json_error(
                StatusCode::BAD_REQUEST,
                "refused to save configuration: detected a stored secret value inside non-secret settings",
            );
        }
    }

    if let Err(err) = ctl.overrides_store.save(&ov) {
        return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err));
    }
    ctl.config_changed_notify.notify_waiters();
    let (cloud_synced, cloud_sync_error) = match sync_config_to_cloud(&ctl, "local_ui_save").await {
        Ok(Some(_)) => (true, None),
        Ok(None) => (false, None),
        Err(err) => (false, Some(err)),
    };
    json_ok(&json!({
        "ok": true,
        "cloud_synced": cloud_synced,
        "cloud_sync_error": cloud_sync_error
    }))
}

/// Immediately pushes a strictly non-secret local configuration snapshot to QuantVibe Cloud
/// (`POST /api/v1/platform/agents/{agent_id}/telemetry/config`) when Cloud telemetry is active.
///
/// Returns `Ok(None)` when telemetry is disabled or no `QUANTVIBE_API_KEY` is configured so
/// standalone local-only runs stay quiet and zero-latency.
pub async fn sync_config_to_cloud(
    ctl: &UiControlState,
    source: &str,
) -> Result<Option<crate::wire::TelemetryConfigSyncResponse>, String> {
    let (cfg, ov) = ctl.effective_config_and_overrides();
    if ctl.no_telemetry || !cfg.push_telemetry {
        return Ok(None);
    }
    let api_key = ctl
        .secret_store
        .resolve_runtime_secret(SecretKeyName::QuantvibeApiKey);
    if api_key.is_none() {
        return Ok(None);
    }
    let client = QuantVibeClient::from_config(&cfg, api_key)
    .map_err(|e| ctl.scrub_error(&e.to_string()))?
    .with_retry_config(1, 150);

    let req = build_config_sync_request(
        &cfg,
        ov.paused,
        is_kill_switch_active(&cfg),
        ctl.strict_swarm_only,
        (!ov.updated_at_utc.trim().is_empty()).then_some(ov.updated_at_utc.as_str()),
        source,
    );
    let local_sha = req.config.config_sha256.clone();

    match tokio::time::timeout(
        Duration::from_secs(4),
        client.push_config(&cfg.agent_id, &req),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let synced_ts = if resp.server_ingested_at_utc.trim().is_empty() {
                Utc::now().to_rfc3339()
            } else {
                resp.server_ingested_at_utc.clone()
            };
            let mut st = ctl.cloud_config_sync.write().await;
            st.last_synced_at_utc = Some(synced_ts);
            st.last_config_sha256 = Some(if resp.config_sha256.trim().is_empty() {
                local_sha
            } else {
                resp.config_sha256.clone()
            });
            st.last_source = Some(source.to_string());
            st.last_error = None;
            Ok(Some(resp))
        }
        Ok(Err(err)) => {
            let msg = ctl.scrub_error(&err.to_string());
            let mut st = ctl.cloud_config_sync.write().await;
            st.last_source = Some(source.to_string());
            st.last_error = Some(msg.clone());
            Err(msg)
        }
        Err(_) => {
            let msg = "cloud config sync timed out after 4s".to_string();
            let mut st = ctl.cloud_config_sync.write().await;
            st.last_source = Some(source.to_string());
            st.last_error = Some(msg.clone());
            Err(msg)
        }
    }
}

async fn handle_sync_config_now(ctl: Arc<UiControlState>) -> Response<Full<Bytes>> {
    match sync_config_to_cloud(&ctl, "manual_sync").await {
        Ok(Some(resp)) => json_ok(&json!({
            "ok": true,
            "synced": true,
            "config_sha256": resp.config_sha256,
            "server_ingested_at_utc": resp.server_ingested_at_utc
        })),
        Ok(None) => json_ok(&json!({
            "ok": true,
            "synced": false,
            "message": "Cloud config sync skipped (QUANTVIBE_API_KEY not configured or telemetry disabled)."
        })),
        Err(err) => json_error(StatusCode::BAD_GATEWAY, &err),
    }
}

async fn handle_pause_toggle(paused: bool, ctl: Arc<UiControlState>) -> Response<Full<Bytes>> {
    let mut ov = ctl.overrides_store.load().unwrap_or_default();
    ov.paused = paused;
    if let Err(err) = ctl.overrides_store.save(&ov) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, &ctl.scrub_error(&err));
    }
    {
        let mut rt = ctl.runtime_status.write().await;
        rt.state = if paused {
            "paused".to_string()
        } else {
            "active".to_string()
        };
    }
    ctl.config_changed_notify.notify_waiters();
    let cloud_synced = matches!(
        sync_config_to_cloud(&ctl, "local_ui_pause").await,
        Ok(Some(_))
    );
    json_ok(&json!({ "ok": true, "paused": paused, "cloud_synced": cloud_synced }))
}

#[derive(Deserialize)]
struct KillSwitchPayload {
    active: bool,
}

async fn handle_kill_switch(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let payload: KillSwitchPayload = match read_json_body(req, &ctl).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (cfg, _) = ctl.effective_config_and_overrides();
    let paths = candidate_sentinel_paths(
        &cfg,
        cfg.kill_switch_file.as_deref(),
        "QUANTVIBE_KILL_SWITCH_FILE",
        "kill_switch",
    );
    let primary = paths
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("./.quant-agent-kill_switch"));

    if payload.active {
        if let Some(parent) = primary.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(err) = fs::create_dir_all(parent) {
                    return json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ctl.scrub_error(&format!("failed to create kill-switch dir: {err}")),
                    );
                }
            }
        }
        let content = format!("engaged_via_ui_utc={}\n", Utc::now().to_rfc3339());
        if let Err(err) = fs::write(&primary, content) {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &ctl.scrub_error(&format!("failed to write kill-switch sentinel: {err}")),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&primary, fs::Permissions::from_mode(0o600));
        }
    } else {
        for p in &paths {
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let active_now = is_kill_switch_active(&cfg);
    // Also propagate emergency kill switch state to the isolated Trade Gateway when connected.
    let mut gateway_synced = false;
    if let Ok((_, broker)) = build_gateway_client_for_ui(&cfg, ctl.allow_live, &ctl.secret_store) {
        if broker
            .set_gateway_kill_switch(
                payload.active,
                if payload.active {
                    "engaged via quant-agent Live Control UI"
                } else {
                    "cleared via quant-agent Live Control UI"
                },
            )
            .await
            .is_ok()
        {
            gateway_synced = true;
        }
    }
    let cloud_synced = matches!(
        sync_config_to_cloud(&ctl, "local_ui_kill_switch").await,
        Ok(Some(_))
    );
    json_ok(&json!({
        "ok": true,
        "kill_switch_active": active_now,
        "gateway_synced": gateway_synced,
        "cloud_synced": cloud_synced
    }))
}

async fn handle_put_gateway_preferences(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let body = match read_json_value(req, &ctl).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (cfg, _) = ctl.effective_config_and_overrides();
    let (_, broker) = match build_gateway_client_for_ui(&cfg, ctl.allow_live, &ctl.secret_store) {
        Ok(pair) => pair,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err)),
    };
    match broker.put_gateway_preferences(&body).await {
        Ok(updated) => json_ok(&json!({ "ok": true, "preferences": updated })),
        Err(err) => json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    }
}

async fn handle_gateway_approval(
    approval_id: &str,
    approve: bool,
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let body = read_json_value(req, &ctl).await.unwrap_or_else(|_| json!({}));
    let note = body.get("note").and_then(Value::as_str);
    let (cfg, _) = ctl.effective_config_and_overrides();
    let (_, broker) = match build_gateway_client_for_ui(&cfg, ctl.allow_live, &ctl.secret_store) {
        Ok(pair) => pair,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err)),
    };
    match broker.resolve_gateway_approval(approval_id, approve, note).await {
        Ok(res) => json_ok(&json!({ "ok": true, "approval": res })),
        Err(err) => json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    }
}

async fn handle_test_notification(
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let body = read_json_value(req, &ctl).await.unwrap_or_else(|_| json!({}));
    let custom_msg = body
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let (cfg, _) = ctl.effective_config_and_overrides();
    let msg = custom_msg.unwrap_or_else(|| {
        format!(
            "Live Trade Control test notification for {} ({})",
            cfg.agent_id,
            cfg.execution_env.as_str().to_ascii_uppercase()
        )
    });

    let ev = crate::notify::NotifyEvent {
        idempotency_key: format!(
            "qv-agent:test:{}:{}",
            cfg.agent_id,
            uuid::Uuid::new_v4()
        ),
        event_type: crate::notify::NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE.to_string(),
        sub_event: "agent.test".to_string(),
        category: crate::notify::NOTIFY_HUB_AUTO_TRADE_CATEGORY.to_string(),
        severity: "high".to_string(),
        title: format!("[TEST] {} Live Control Alert", cfg.agent_id),
        body: msg.clone(),
        symbols: Vec::new(),
        bypass_quiet_hours: true,
    };
    let agent_receipts = crate::notify::dispatch_all_configured(&ev).await;
    let agent_receipt = agent_receipts.first().cloned();

    let gateway_receipt =
        if let Ok((_, broker)) = build_gateway_client_for_ui(&cfg, ctl.allow_live, &ctl.secret_store)
        {
            broker.send_gateway_test_alert(Some(&msg)).await.ok()
        } else {
            None
        };

    let ok = agent_receipts.iter().any(|r| r.ok)
        || gateway_receipt
            .as_ref()
            .and_then(|v| v.get("sent").and_then(Value::as_bool))
            .unwrap_or(false);
    json_ok(&json!({
        "ok": ok,
        "agent_receipt": agent_receipt,
        "agent_receipts": agent_receipts,
        "gateway_receipt": gateway_receipt,
    }))
}

async fn handle_run_now(ctl: Arc<UiControlState>) -> Response<Full<Bytes>> {
    if ctl.scheduler_enabled {
        ctl.run_now_notify.notify_one();
        return json_ok(&json!({
            "ok": true,
            "message": "Triggered immediate trading cycle on local scheduler."
        }));
    }

    // Standalone `--no-scheduler` mode: run one cycle on demand.
    let (cfg, _) = ctl.effective_config_and_overrides();
    let api_key = ctl
        .secret_store
        .resolve_runtime_secret(SecretKeyName::QuantvibeApiKey);
    let client = match QuantVibeClient::from_config(&cfg, api_key) {
        Ok(c) => c,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: ctl.no_telemetry,
        allow_live: ctl.allow_live,
    };
    let broker = match build_broker_from_config_with_secrets(&cfg, opts, &ctl.secret_store) {
        Ok(b) => b,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };
    let adapter = match build_adapter_from_config_with_secrets(&cfg, &ctl.secret_store) {
        Ok(a) => a,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };

    {
        let mut rt = ctl.runtime_status.write().await;
        rt.state = "running_cycle".to_string();
    }
    let res = run_once_cycle(&cfg, &client, broker.as_ref(), adapter.as_ref(), opts).await;
    match res {
        Ok(summary) => {
            {
                let mut rt = ctl.runtime_status.write().await;
                rt.state = "active".to_string();
                rt.last_cycle_utc = Some(Utc::now().to_rfc3339());
                rt.last_error = None;
                rt.cycles_completed += 1;
            }
            json_ok(&json!({
                "ok": true,
                "message": format!(
                    "Cycle {} completed (proposed={}, approved={}, fills={})",
                    summary.run_id,
                    summary.orders_proposed,
                    summary.orders_approved,
                    summary.fills_executed.len()
                ),
            }))
        }
        Err(err) => {
            let safe = ctl.scrub_error(&err.to_string());
            {
                let mut rt = ctl.runtime_status.write().await;
                rt.state = "active".to_string();
                rt.last_error = Some(safe.clone());
            }
            json_error(StatusCode::INTERNAL_SERVER_ERROR, &safe)
        }
    }
}

#[derive(Deserialize)]
struct ApprovePayload {
    sha256: String,
    #[serde(default)]
    confirm_live: bool,
}

async fn handle_approve_order(
    intent_id: &str,
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let payload: ApprovePayload = match read_json_body(req, &ctl).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (cfg, _) = ctl.effective_config_and_overrides();
    let api_key = ctl
        .secret_store
        .resolve_runtime_secret(SecretKeyName::QuantvibeApiKey);
    let client = match QuantVibeClient::from_config(&cfg, api_key) {
        Ok(c) => c,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: ctl.no_telemetry,
        allow_live: ctl.allow_live && payload.confirm_live,
    };
    let broker = match build_broker_from_config_with_secrets(&cfg, opts, &ctl.secret_store) {
        Ok(b) => b,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };
    let template = match resolve_template(&cfg, &client).await {
        Ok(t) => t,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };
    let risk_policy = match RiskPolicy::from_template_and_overrides(
        &template.risk_profile,
        &cfg.risk_overrides,
    ) {
        Ok(r) => r,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    };
    match ctl
        .approval_queue
        .approve_and_execute(
            intent_id,
            &payload.sha256,
            payload.confirm_live && ctl.allow_live,
            &cfg,
            &client,
            broker.as_ref(),
            &risk_policy,
            Utc::now(),
        )
        .await
    {
        Ok((rec, _sub)) => json_ok(&json!({ "ok": true, "record": rec })),
        Err(err) => json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    }
}

#[derive(Deserialize)]
struct RejectPayload {
    #[serde(default)]
    reason: Option<String>,
}

async fn handle_reject_order(
    intent_id: &str,
    req: Request<Incoming>,
    ctl: Arc<UiControlState>,
) -> Response<Full<Bytes>> {
    let payload: RejectPayload = match read_json_body(req, &ctl).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match ctl
        .approval_queue
        .reject(intent_id, payload.reason.as_deref(), Utc::now())
    {
        Ok(rec) => json_ok(&json!({ "ok": true, "record": rec })),
        Err(err) => json_error(StatusCode::BAD_REQUEST, &ctl.scrub_error(&err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_origin_validators_enforce_loopback_only() {
        assert!(is_loopback_host_header("127.0.0.1:8787"));
        assert!(is_loopback_host_header("localhost:8787"));
        assert!(is_loopback_host_header("localhost"));
        assert!(is_loopback_host_header("[::1]:8787"));
        assert!(!is_loopback_host_header("evil.example:8787"));
        assert!(!is_loopback_host_header("127.0.0.1.evil.com:8787"));
        assert!(!is_loopback_host_header(""));

        assert!(is_same_loopback_origin("http://127.0.0.1:8787", "127.0.0.1:8787"));
        assert!(is_same_loopback_origin("http://localhost:8787", "localhost:8787"));

        // Opt-in remote host (default None rejects remote hosts)
        assert!(!is_allowed_host_header("trader.example.com", None));
        assert!(is_allowed_host_header(
            "trader.example.com",
            Some("trader.example.com")
        ));
        assert!(!is_allowed_host_header(
            "evil.example.com",
            Some("trader.example.com")
        ));
        assert!(is_same_allowed_origin(
            "https://trader.example.com",
            "trader.example.com",
            Some("trader.example.com")
        ));
        assert!(!is_same_allowed_origin(
            "http://trader.example.com",
            "trader.example.com",
            Some("trader.example.com")
        ));
        assert!(!is_same_allowed_origin(
            "https://evil.example.com",
            "trader.example.com",
            Some("trader.example.com")
        ));
        assert!(is_same_loopback_origin("http://[::1]:8787", "[::1]:8787"));
        // Cross-port localhost CSRF MUST be rejected!
        assert!(!is_same_loopback_origin("http://127.0.0.1:3000", "127.0.0.1:8787"));
        assert!(!is_same_loopback_origin("http://localhost:9999", "localhost:8787"));
        assert!(!is_same_loopback_origin("https://evil.example", "127.0.0.1:8787"));
        assert!(!is_same_loopback_origin("http://evil.example:8787", "127.0.0.1:8787"));
        assert!(!is_same_loopback_origin("javascript:alert(1)", "127.0.0.1:8787"));
    }

    #[test]
    fn embedded_frontend_assets_enforce_strict_no_innerhtml_and_no_secret_storage() {
        assert!(!APP_JS.contains("innerHTML"));
        assert!(!APP_JS.contains("outerHTML"));
        assert!(!APP_JS.contains("document.write"));
        assert!(!APP_JS.contains("localStorage"));
        assert!(!APP_JS.contains("sessionStorage"));
        assert!(!APP_JS.contains("eval("));
        assert!(!INDEX_HTML.contains("onclick="));
        assert!(!INDEX_HTML.contains("onsubmit="));
        assert!(INDEX_HTML.contains("system-long-term-player"));
        assert!(INDEX_HTML.contains("Write-Only"));
        assert!(!INDEX_HTML.contains("OPENAI_API_KEY"));
        assert!(!INDEX_HTML.contains("ALPACA_API_KEY"));
        assert!(!INDEX_HTML.contains("ALPACA_SECRET_KEY"));
        assert!(!INDEX_HTML.to_ascii_lowercase().contains("llmapi"));
        assert!(!APP_JS.contains("ALPACA_API_KEY"));
        assert!(!APP_JS.contains("ALPACA_SECRET_KEY"));
        assert!(!APP_JS.to_ascii_lowercase().contains("llmapi"));
    }

    #[test]
    fn embedded_frontend_uses_browser_local_time_and_renders_fill_rationale() {
        assert!(
            !INDEX_HTML.contains("(UTC)"),
            "index.html must not hardcode (UTC) column headers or labels"
        );
        assert!(INDEX_HTML.contains("<th scope=\"col\">Completed</th>"));
        assert!(INDEX_HTML.contains("<th scope=\"col\">Executed</th>"));
        assert!(INDEX_HTML.contains("<th scope=\"col\">Time</th>"));
        assert!(INDEX_HTML.contains("<th scope=\"col\">Rationale</th>"));

        assert!(APP_JS.contains("Intl.DateTimeFormat"));
        assert!(APP_JS.contains("calendar: \"gregory\""));
        assert!(APP_JS.contains("new Date("));
        assert!(
            !APP_JS.contains(".slice(0, 19)"),
            "fmtShortTime must format local time rather than slicing raw UTC ISO strings"
        );
        assert!(APP_JS.contains("f.rationale"));
        assert!(APP_JS.contains("makeCell(rationaleText"));
        assert!(APP_JS.contains("fmtShortTime(snap.as_of_utc)"));
        assert!(APP_JS.contains("fmtShortTime(rtLast)"));
        assert!(APP_JS.contains("fmtShortTime(diag.checked_at_utc)"));
        assert!(
            !APP_JS.contains("fmtTimestamp"),
            "app.js must use defined fmtShortTime rather than undefined fmtTimestamp"
        );
    }

    #[test]
    fn risk_checkboxes_inherit_effective_template_policy_when_overrides_null() {
        assert!(APP_JS.contains("cfg.effective_allow_options"));
        assert!(APP_JS.contains("cfg.effective_allow_short"));
        assert!(APP_JS.contains("cfg.effective_allow_market_orders"));
        assert!(APP_JS.contains("cfg.effective_allow_extended_hours"));
        assert!(APP_JS.contains("cfg.effective_require_bracket_on_entry"));
        assert!(APP_JS.contains("cfg.effective_wash_sale_policy"));
        assert!(INDEX_HTML.contains("id=\"risk-wash-sale-policy\""));
        assert!(INDEX_HTML.contains("for=\"risk-wash-sale-policy\""));
        assert!(INDEX_HTML.contains("id=\"gw-pref-wash-sale-policy\""));
        assert!(INDEX_HTML.contains("for=\"gw-pref-wash-sale-policy\""));
        assert!(INDEX_HTML.contains("id=\"tab-status\""));
        assert!(INDEX_HTML.contains("id=\"panel-status\""));
        assert!(INDEX_HTML.contains("id=\"status-checks-grid\""));
        assert!(!APP_JS.contains("$(\"risk-allow-options\").checked = Boolean(r.allow_options)"));

        let tpl = get_bundled_template("system-short-term-alpha").expect("bundled template");
        let policy = RiskPolicy::from_template_and_overrides(
            &tpl.risk_profile,
            &crate::config::RiskOverrides::default(),
        )
        .expect("effective policy");
        assert!(policy.allow_options);
        assert!(policy.allow_short);
        assert!(policy.allow_extended_hours);
        assert!(policy.require_bracket_on_entry);
        assert!(policy.auto_place_exit_orders);
        assert_eq!(policy.wash_sale_policy, crate::wash_sale::WashSalePolicy::Block);
        assert!(!policy.allow_market_orders);
    }

    #[tokio::test]
    async fn remote_sso_middleware_enforces_exact_trusted_email_and_keeps_health_probe_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = AgentConfig::default();
        let mut ctl = UiControlState::with_stores(
            cfg,
            "127.0.0.1:0".to_string(),
            false,
            true,
            false,
            SecretStore::new(dir.path().join("secrets.json")),
            UiOverridesStore::new(dir.path().join("overrides.json")),
            UiHistoryStore::new(dir.path().join("history.json")),
            ApprovalQueue::new(dir.path().join("approvals.json")),
        );
        ctl.allowed_host = Some("trader.example.com".to_string());
        ctl.trusted_email = Some("owner@example.com".to_string());

        let (tx, rx) = watch::channel(false);
        let handle = spawn_ui_server("127.0.0.1:0", Arc::new(ctl), rx)
            .await
            .expect("spawn ui server");
        let base = format!("http://{}", handle.local_addr);
        let client = reqwest::Client::new();

        // 1. /api/health remains probe-only (pod IP host, no SSO header) with zero sensitive data.
        let health = client
            .get(format!("{base}/api/health"))
            .header(header::HOST, "10.42.0.15:8787")
            .send()
            .await
            .expect("health req");
        assert_eq!(health.status(), StatusCode::OK);
        let health_body = health.text().await.expect("health text");
        assert!(health_body.contains("\"status\":\"ok\""));
        assert!(!health_body.contains("owner@example.com"));

        // 2. Missing X-Auth-Request-Email on `/` and `/api/state` -> 401 Unauthorized.
        for path in ["/", "/api/state", "/assets/app.js"] {
            let resp = client
                .get(format!("{base}{path}"))
                .header(header::HOST, "trader.example.com")
                .send()
                .await
                .expect("missing email req");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path={path}");
        }

        // 3. Spoofed X-Forwarded-Email alone (without X-Auth-Request-Email) -> 401 Unauthorized.
        let spoof = client
            .get(format!("{base}/api/state"))
            .header(header::HOST, "trader.example.com")
            .header("X-Forwarded-Email", "owner@example.com")
            .send()
            .await
            .expect("spoof req");
        assert_eq!(spoof.status(), StatusCode::UNAUTHORIZED);

        // 4. Authenticated wrong user (`other@example.com`) -> 403 Forbidden on ALL `/` and `/api/*` routes.
        for path in ["/", "/api/state", "/api/secrets"] {
            let resp = client
                .get(format!("{base}{path}"))
                .header(header::HOST, "trader.example.com")
                .header("X-Auth-Request-Email", "other@example.com")
                .send()
                .await
                .expect("other user req");
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path={path}");
        }

        // 5. Wrong Host header with valid email -> 403 Forbidden (DNS rebinding protection).
        let bad_host = client
            .get(format!("{base}/api/state"))
            .header(header::HOST, "evil.example.com")
            .header("X-Auth-Request-Email", "owner@example.com")
            .send()
            .await
            .expect("bad host req");
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // 6. Exact case-insensitive match on trusted email -> 200 OK on `/`, `/api/state`, `/api/status`.
        for path in ["/", "/api/state", "/api/status"] {
            let ok = client
                .get(format!("{base}{path}"))
                .header(header::HOST, "trader.example.com")
                .header("X-Auth-Request-Email", "Owner@Example.COM")
                .send()
                .await
                .expect("trusted user req");
            assert_eq!(ok.status(), StatusCode::OK, "path={path}");
        }

        let _ = tx.send(true);
        handle.join_handle.abort();
    }

    #[tokio::test]
    async fn strict_swarm_only_blocks_openai_compatible_in_ui_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = AgentConfig::default();
        let mut ctl = UiControlState::with_stores(
            cfg,
            "127.0.0.1:0".to_string(),
            false,
            true,
            false,
            SecretStore::new(dir.path().join("secrets.json")),
            UiOverridesStore::new(dir.path().join("overrides.json")),
            UiHistoryStore::new(dir.path().join("history.json")),
            ApprovalQueue::new(dir.path().join("approvals.json")),
        );
        ctl.strict_swarm_only = true;

        let (tx, rx) = watch::channel(false);
        let handle = spawn_ui_server("127.0.0.1:0", Arc::new(ctl), rx)
            .await
            .expect("spawn ui server");
        let base = format!("http://{}", handle.local_addr);
        let client = reqwest::Client::new();

        for bad in [
            json!({ "adapter": "openai_compatible" }),
            json!({ "openai_base_url": "https://api.openai.com/v1" }),
            json!({ "openai_model": "gpt-5-mini" }),
        ] {
            let resp = client
                .post(format!("{base}/api/config"))
                .header("X-Quant-Agent-UI", "1")
                .json(&bad)
                .send()
                .await
                .expect("post /api/config");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "payload={bad}");
        }

        let ok = client
            .post(format!("{base}/api/config"))
            .header("X-Quant-Agent-UI", "1")
            .json(&json!({ "adapter": "agent_acp", "swarm_endpoint": "http://agent-acp:7777" }))
            .send()
            .await
            .expect("post agent_acp");
        assert_eq!(ok.status(), StatusCode::OK);

        let _ = tx.send(true);
        handle.join_handle.abort();
    }

    #[test]
    fn sanitize_sign_out_url_accepts_relative_and_https_and_rejects_unsafe() {
        let rel = "/oauth2/sign_out?rd=https%3A%2F%2Fsso.example.com%2Flogout";
        assert_eq!(sanitize_sign_out_url(&format!("  {rel}  ")), Some(rel.to_string()));
        let https_url = "https://sso.example.com/realms/infra/protocol/openid-connect/logout";
        assert_eq!(sanitize_sign_out_url(https_url), Some(https_url.to_string()));

        for rejected in [
            "",
            "   ",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "http://sso.example.com/logout",
            "//evil.example.com/logout",
            "/\\evil.example.com",
            "https://user:pass@sso.example.com/logout",
            "/oauth2/sign_out\nSet-Cookie: a=b",
            "/oauth2/sign out",
        ] {
            assert_eq!(
                sanitize_sign_out_url(rejected),
                None,
                "expected rejection for {rejected:?}"
            );
        }
        let too_long = format!("/oauth2/sign_out?pad={}", "a".repeat(2050));
        assert_eq!(sanitize_sign_out_url(&too_long), None);
    }

    #[tokio::test]
    async fn sign_out_url_is_exposed_in_state_only_when_configured_and_ui_renders_button() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = AgentConfig::default();
        let make_ctl = |sign_out: Option<String>| {
            let mut ctl = UiControlState::with_stores(
                cfg.clone(),
                "127.0.0.1:0".to_string(),
                false,
                true,
                false,
                SecretStore::new(dir.path().join("secrets.json")),
                UiOverridesStore::new(dir.path().join("overrides.json")),
                UiHistoryStore::new(dir.path().join("history.json")),
                ApprovalQueue::new(dir.path().join("approvals.json")),
            );
            ctl.sign_out_url = sign_out;
            Arc::new(ctl)
        };

        let client = reqwest::Client::new();

        // 1. Standalone default (`sign_out_url = None`) exposes `null`.
        let (tx1, rx1) = watch::channel(false);
        let h1 = spawn_ui_server("127.0.0.1:0", make_ctl(None), rx1)
            .await
            .expect("spawn ui server 1");
        let state1: Value = client
            .get(format!("http://{}/api/state", h1.local_addr))
            .send()
            .await
            .expect("get state 1")
            .json()
            .await
            .expect("json 1");
        assert!(state1["sign_out_url"].is_null());
        let _ = tx1.send(true);
        h1.join_handle.abort();

        // 2. Configured sign-out URL exposes exact URL and UI HTML/JS include the Sign Out wiring.
        let configured = "/oauth2/sign_out?rd=https%3A%2F%2Fsso.example.com%2Flogout".to_string();
        let (tx2, rx2) = watch::channel(false);
        let h2 = spawn_ui_server("127.0.0.1:0", make_ctl(Some(configured.clone())), rx2)
            .await
            .expect("spawn ui server 2");
        let base2 = format!("http://{}", h2.local_addr);
        let state2: Value = client
            .get(format!("{base2}/api/state"))
            .send()
            .await
            .expect("get state 2")
            .json()
            .await
            .expect("json 2");
        assert_eq!(state2["sign_out_url"].as_str(), Some(configured.as_str()));

        let html = client
            .get(format!("{base2}/"))
            .send()
            .await
            .expect("get index")
            .text()
            .await
            .expect("index text");
        assert!(html.contains("id=\"btn-sign-out\""));

        let js = client
            .get(format!("{base2}/assets/app.js"))
            .send()
            .await
            .expect("get app.js")
            .text()
            .await
            .expect("app.js text");
        assert!(js.contains("btn-sign-out"));
        assert!(js.contains("isSafeSignOutUrl"));

        let _ = tx2.send(true);
        h2.join_handle.abort();
    }

    #[test]
    fn private_lan_http_origin_allowed_only_for_private_hosts_not_imds_or_public() {
        assert!(is_private_lan_host("192.168.1.50"));
        assert!(is_private_lan_host("10.0.0.12"));
        assert!(is_private_lan_host("172.16.4.8"));
        assert!(is_private_lan_host("100.88.1.2"));
        assert!(is_private_lan_host("[fd00::1]"));
        assert!(is_private_lan_host("my-nas.local"));
        assert!(!is_private_lan_host("169.254.169.254"));
        assert!(!is_private_lan_host("8.8.8.8"));
        assert!(!is_private_lan_host("trader.example.com"));

        // Private LAN IP allows same-origin HTTP when configured in QUANTVIBE_UI_ALLOWED_HOST.
        assert!(is_same_allowed_origin(
            "http://192.168.1.50:8787",
            "192.168.1.50:8787",
            Some("192.168.1.50")
        ));
        assert!(is_same_allowed_origin(
            "https://192.168.1.50:8787",
            "192.168.1.50:8787",
            Some("192.168.1.50")
        ));
        // Cross-origin LAN IP or mismatched port is rejected.
        assert!(!is_same_allowed_origin(
            "http://192.168.1.99:8787",
            "192.168.1.50:8787",
            Some("192.168.1.50")
        ));
        assert!(!is_same_allowed_origin(
            "http://192.168.1.50:9999",
            "192.168.1.50:8787",
            Some("192.168.1.50")
        ));
        // IMDS link-local and public hostnames still reject plaintext http://.
        assert!(!is_same_allowed_origin(
            "http://169.254.169.254:8787",
            "169.254.169.254:8787",
            Some("169.254.169.254")
        ));
        assert!(!is_same_allowed_origin(
            "http://trader.example.com",
            "trader.example.com",
            Some("trader.example.com")
        ));
        assert!(is_same_allowed_origin(
            "https://trader.example.com",
            "trader.example.com",
            Some("trader.example.com")
        ));
    }

    #[tokio::test]
    async fn api_status_returns_structured_diagnostics_and_actionable_hints() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = AgentConfig {
            adapter: AdapterKind::AgentAcp,
            swarm_endpoint: Some("http://127.0.0.1:1".to_string()),
            trade_gateway_url: Some("http://127.0.0.1:1".to_string()),
            ..Default::default()
        };
        let ctl = UiControlState::with_stores(
            cfg,
            "127.0.0.1:0".to_string(),
            false,
            true,
            true,
            SecretStore::new(dir.path().join("secrets.json")),
            UiOverridesStore::new(dir.path().join("overrides.json")),
            UiHistoryStore::new(dir.path().join("history.json")),
            ApprovalQueue::new(dir.path().join("approvals.json")),
        );
        let (tx, rx) = watch::channel(false);
        let handle = spawn_ui_server("127.0.0.1:0", Arc::new(ctl), rx)
            .await
            .expect("spawn ui server");
        let base = format!("http://{}", handle.local_addr);
        let client = reqwest::Client::new();
        let diag: Value = client
            .get(format!("{base}/api/status"))
            .send()
            .await
            .expect("get /api/status")
            .json()
            .await
            .expect("status json");
        assert_eq!(diag["overall"].as_str(), Some("error"));
        let checks = diag["checks"].as_array().expect("checks array");
        assert_eq!(checks.len(), 6);
        let ai_check = checks
            .iter()
            .find(|c| c["id"].as_str() == Some("ai_engine"))
            .expect("ai_engine check");
        assert_eq!(ai_check["status"].as_str(), Some("error"));
        assert!(
            ai_check["hint"]
                .as_str()
                .unwrap_or("")
                .contains("OAuth JSON"),
            "agent_acp hint should guide OAuth JSON mount: {ai_check:?}"
        );
        let _ = tx.send(true);
        handle.join_handle.abort();
    }

    #[tokio::test]
    async fn ui_app_js_loads_live_api_state_and_status_without_reference_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = AgentConfig {
            adapter: AdapterKind::AgentAcp,
            swarm_endpoint: Some("http://127.0.0.1:1".to_string()),
            trade_gateway_url: Some("http://127.0.0.1:1".to_string()),
            ..Default::default()
        };
        let ctl = UiControlState::with_stores(
            cfg,
            "127.0.0.1:0".to_string(),
            false,
            true,
            true,
            SecretStore::new(dir.path().join("secrets.json")),
            UiOverridesStore::new(dir.path().join("overrides.json")),
            UiHistoryStore::new(dir.path().join("history.json")),
            ApprovalQueue::new(dir.path().join("approvals.json")),
        );
        let (tx, rx) = watch::channel(false);
        let handle = spawn_ui_server("127.0.0.1:0", Arc::new(ctl), rx)
            .await
            .expect("spawn ui server");
        let base = format!("http://{}", handle.local_addr);
        let client = reqwest::Client::new();
        let state_json = client
            .get(format!("{base}/api/state"))
            .send()
            .await
            .expect("get /api/state")
            .text()
            .await
            .expect("state text");
        let status_json = client
            .get(format!("{base}/api/status"))
            .send()
            .await
            .expect("get /api/status")
            .text()
            .await
            .expect("status text");
        let _ = tx.send(true);
        handle.join_handle.abort();

        // Execute the real embedded app.js against the real /api/state and /api/status payloads
        // whenever Node.js is available so undefined helper regressions (e.g. fmtTimestamp) fail fast.
        let node_check = std::process::Command::new("node").arg("--version").output();
        if !matches!(node_check, Ok(out) if out.status.success()) {
            return;
        }

        let harness = r#"
const vm = require("vm");
const html = process.env.QV_INDEX_HTML || "";
const js = process.env.QV_APP_JS || "";
const stateBody = process.env.QV_STATE_JSON || "{}";
const statusBody = process.env.QV_STATUS_JSON || "{}";

function makeEl(tag, id) {
  const attrs = {};
  const listeners = {};
  const classes = new Set();
  const el = {
    tagName: String(tag || "DIV").toUpperCase(),
    id: id || "",
    className: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    open: false,
    children: [],
    dataset: {},
    style: {},
    parentNode: null,
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) {
          classes.add(c);
        } else {
          classes.delete(c);
        }
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    removeAttribute: (k) => { delete attrs[k]; },
    appendChild: (child) => { child.parentNode = el; el.children.push(child); return child; },
    removeChild: (child) => {
      const i = el.children.indexOf(child);
      if (i >= 0) el.children.splice(i, 1);
      child.parentNode = null;
      return child;
    },
    replaceChildren: (...nodes) => {
      el.children = [];
      nodes.forEach((n) => { n.parentNode = el; el.children.push(n); });
    },
    addEventListener: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); },
    dispatchEvent: async (ev) => {
      for (const fn of (listeners[ev.type] || [])) {
        await fn(ev);
      }
    },
    querySelector: () => null,
    querySelectorAll: () => [],
    focus: () => {},
    showModal: () => { el.open = true; },
    close: () => { el.open = false; },
  };
  return el;
}

const byId = new Map();
for (const m of html.matchAll(/<([a-zA-Z0-9-]+)\b[^>]*\bid="([^"]+)"[^>]*>/g)) {
  const el = makeEl(m[1], m[2]);
  const tabMatch = m[0].match(/\bdata-tab="([^"]+)"/);
  if (tabMatch) el.dataset.tab = tabMatch[1];
  byId.set(m[2], el);
}
const docListeners = {};
const doc = {
  hidden: false,
  getElementById: (id) => byId.get(id) || null,
  querySelectorAll: (sel) => {
    if (sel === ".tab-btn") return [...byId.values()].filter((e) => e.id.startsWith("tab-"));
    if (sel === ".tab-panel") return [...byId.values()].filter((e) => e.id.startsWith("panel-"));
    return [];
  },
  createElement: (tag) => makeEl(tag, ""),
  createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt), parentNode: null }),
  addEventListener: (ev, fn) => { (docListeners[ev] = docListeners[ev] || []).push(fn); },
};

const ctx = {
  document: doc,
  window: { setTimeout: () => 1, setInterval: () => 1, location: { origin: "http://127.0.0.1:8787" } },
  fetch: async (url) => ({
    ok: true,
    status: 200,
    text: async () => (url === "/api/status" ? statusBody : stateBody),
  }),
  Intl, URL, Date, Number, String, Boolean, Array, Object, JSON, Math, Error, RegExp, Promise, encodeURIComponent, console,
};
ctx.globalThis = ctx;

vm.runInNewContext(js, ctx, { filename: "app.js" });
(async () => {
  for (const fn of (docListeners.DOMContentLoaded || [])) {
    await fn();
  }
  await new Promise((r) => setTimeout(r, 30));
  const errToasts1 = byId.get("toast-region").children
    .filter((c) => String(c.className).includes("toast-err"))
    .map((c) => c.textContent);
  if (errToasts1.length > 0) {
    throw new Error("Initial refreshState emitted error toast(s): " + JSON.stringify(errToasts1));
  }
  const checkedAt = byId.get("status-checked-at").textContent;
  if (!/^Checked: \d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(checkedAt)) {
    throw new Error("Expected formatted local timestamp in #status-checked-at, got: " + JSON.stringify(checkedAt));
  }
  const cards = byId.get("status-checks-grid").children;
  if (cards.length !== 6) {
    throw new Error("Expected 6 diagnostic cards, got: " + cards.length);
  }
  await byId.get("btn-recheck-status").dispatchEvent({ type: "click" });
  await new Promise((r) => setTimeout(r, 30));
  const errToasts2 = byId.get("toast-region").children
    .filter((c) => String(c.className).includes("toast-err"))
    .map((c) => c.textContent);
  if (errToasts2.length > 0) {
    throw new Error("Re-check status emitted error toast(s): " + JSON.stringify(errToasts2));
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"#;

        let output = std::process::Command::new("node")
            .arg("-e")
            .arg(harness)
            .env("QV_INDEX_HTML", INDEX_HTML)
            .env("QV_APP_JS", APP_JS)
            .env("QV_STATE_JSON", state_json)
            .env("QV_STATUS_JSON", status_json)
            .output()
            .expect("spawn node for app.js runtime regression check");
        assert!(
            output.status.success(),
            "app.js runtime regression failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn local_config_save_pause_and_manual_sync_push_zero_secret_snapshot_to_cloud() {
        use std::sync::Mutex;

        let captured: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);

        // Minimal local mock Cloud telemetry server capturing POST /api/v1/platform/agents/{id}/telemetry/config
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock cloud");
        let cloud_addr = listener.local_addr().expect("cloud addr");
        let cloud_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let cap_req = Arc::clone(&cap_clone);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let cap_inner = Arc::clone(&cap_req);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let auth = req
                                        .headers()
                                        .get(header::AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_string();
                                    let bytes = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|b| b.to_bytes())
                                        .unwrap_or_default();
                                    let body: Value =
                                        serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                                    let sha = body["config"]["config_sha256"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_string();
                                    let aid = body["agent_id"].as_str().unwrap_or("").to_string();
                                    cap_inner.lock().unwrap().push((path, auth, body));
                                    let resp = json!({
                                        "ok": true,
                                        "agent_id": aid,
                                        "config_sha256": sha,
                                        "server_ingested_at_utc": "2026-12-08T07:35:00Z"
                                    });
                                    Ok::<_, std::convert::Infallible>(json_ok(&resp))
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let secret_store = SecretStore::new(dir.path().join("secrets.json"));
        secret_store
            .save_secret(SecretKeyName::QuantvibeApiKey, "qv_agent_sync_secret_9988776655")
            .expect("save api key");
        secret_store
            .save_secret(SecretKeyName::TradeGatewayToken, "gw_top_secret_token_do_not_leak")
            .expect("save gw token");

        let cfg = AgentConfig {
            agent_id: "ag_sync_test_01".to_string(),
            api_base_url: format!("http://{cloud_addr}"),
            push_telemetry: true,
            broker: Some(BrokerKind::TradeGateway),
            trade_gateway_url: Some("http://127.0.0.1:8788".to_string()),
            ..Default::default()
        };
        let ctl = UiControlState::with_stores(
            cfg,
            "127.0.0.1:0".to_string(),
            false,
            false,
            true,
            secret_store,
            UiOverridesStore::new(dir.path().join("overrides.json")),
            UiHistoryStore::new(dir.path().join("history.json")),
            ApprovalQueue::new(dir.path().join("approvals.json")),
        );
        let (tx, rx) = watch::channel(false);
        let handle = spawn_ui_server("127.0.0.1:0", Arc::new(ctl), rx)
            .await
            .expect("spawn ui server");
        let base = format!("http://{}", handle.local_addr);
        let http = reqwest::Client::new();

        // 1. Save config via POST /api/config -> immediately syncs to Cloud
        let save_resp: Value = http
            .post(format!("{base}/api/config"))
            .header("X-Quant-Agent-UI", "1")
            .header("Origin", &base)
            .json(&json!({
                "template_slug": "system-short-term-alpha",
                "interval_seconds": 600,
                "symbols": ["NVDA", "MSFT"],
                "benchmark_symbol": "QQQ",
                "schedule_mode": "23_5",
                "risk_overrides": {
                    "max_single_position_pct": 0.15,
                    "allow_options": true,
                    "wash_sale_policy": "warn"
                }
            }))
            .send()
            .await
            .expect("post /api/config")
            .json()
            .await
            .expect("save json");
        assert_eq!(save_resp["ok"], true);
        assert_eq!(save_resp["cloud_synced"], true);

        // 2. Pause via POST /api/control/pause -> immediately syncs paused=true to Cloud
        let pause_resp: Value = http
            .post(format!("{base}/api/control/pause"))
            .header("X-Quant-Agent-UI", "1")
            .header("Origin", &base)
            .json(&json!({}))
            .send()
            .await
            .expect("post /api/control/pause")
            .json()
            .await
            .expect("pause json");
        assert_eq!(pause_resp["paused"], true);
        assert_eq!(pause_resp["cloud_synced"], true);

        // 3. Manual sync via POST /api/control/sync-config
        let sync_resp: Value = http
            .post(format!("{base}/api/control/sync-config"))
            .header("X-Quant-Agent-UI", "1")
            .header("Origin", &base)
            .json(&json!({}))
            .send()
            .await
            .expect("post /api/control/sync-config")
            .json()
            .await
            .expect("sync json");
        assert_eq!(sync_resp["synced"], true);

        // 4. Verify captured Cloud payloads: accurate fields + ZERO leaked secrets!
        let rows = captured.lock().unwrap().clone();
        assert_eq!(rows.len(), 3, "expected 3 config sync pushes (save, pause, manual)");
        for (path, auth, body) in &rows {
            assert_eq!(path, "/api/v1/platform/agents/ag_sync_test_01/telemetry/config");
            assert_eq!(auth, "Bearer qv_agent_sync_secret_9988776655");
            let raw = serde_json::to_string(body).unwrap();
            assert!(!raw.contains("qv_agent_sync_secret_9988776655"));
            assert!(!raw.contains("gw_top_secret_token_do_not_leak"));
            assert!(!raw.contains("trade_gateway_url"));
            assert_eq!(body["config"]["template_slug"], "system-short-term-alpha");
            assert_eq!(body["config"]["interval_seconds"], 600);
            assert_eq!(body["config"]["benchmark_symbol"], "QQQ");
            assert_eq!(body["config"]["symbols"], json!(["MSFT", "NVDA"]));
            assert_eq!(body["config"]["risk_policy"]["allow_options"], true);
            assert_eq!(body["config"]["risk_policy"]["wash_sale_policy"], "warn");
        }
        assert_eq!(rows[0].2["source"], "local_ui_save");
        assert_eq!(rows[0].2["config"]["paused"], false);
        assert_eq!(rows[1].2["source"], "local_ui_pause");
        assert_eq!(rows[1].2["config"]["paused"], true);
        assert_eq!(rows[2].2["source"], "manual_sync");

        // 5. Verify /api/state exposes cloud_config_sync metadata
        let state: Value = http
            .get(format!("{base}/api/state"))
            .send()
            .await
            .expect("get /api/state")
            .json()
            .await
            .expect("state json");
        assert_eq!(
            state["cloud_config_sync"]["last_synced_at_utc"],
            "2026-12-08T07:35:00Z"
        );
        assert!(state["cloud_config_sync"]["last_error"].is_null());

        let _ = tx.send(true);
        handle.join_handle.abort();
        cloud_task.abort();
    }

    #[tokio::test]
    async fn ui_csp_zero_inline_styles_favicon_and_humanized_labels() {
        // Strict `style-src 'self'` CSP compliance: zero inline `style=` attributes in index.html.
        assert!(
            !INDEX_HTML.contains("style=\""),
            "index.html must not contain inline style= attributes under strict style-src 'self' CSP"
        );
        assert!(
            INDEX_HTML.contains("rel=\"icon\""),
            "index.html should declare an inline data-URI favicon"
        );
        assert!(
            APP_JS.contains("fmtScheduleMode")
                && APP_JS.contains("Extended (23/5)")
                && APP_JS.contains("cancelLiveConfirmDialog")
                && APP_JS.contains("see System Status tab."),
            "app.js must humanize schedule modes, revert live select on cancel, and clarify overview health strip"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = AgentConfig {
            agent_id: "ag_ui_csp_test".to_string(),
            ..Default::default()
        };
        let ctl = UiControlState::with_stores(
            cfg,
            "127.0.0.1:0".to_string(),
            false,
            true,
            false,
            SecretStore::new(dir.path().join("secrets.json")),
            UiOverridesStore::new(dir.path().join("overrides.json")),
            UiHistoryStore::new(dir.path().join("history.json")),
            ApprovalQueue::new(dir.path().join("approvals.json")),
        );
        let (tx, rx) = watch::channel(false);
        let handle = spawn_ui_server("127.0.0.1:0", Arc::new(ctl), rx)
            .await
            .expect("spawn ui server");
        let base = format!("http://{}", handle.local_addr);
        let http = reqwest::Client::new();

        let fav = http
            .get(format!("{base}/favicon.ico"))
            .send()
            .await
            .expect("get /favicon.ico");
        assert_eq!(fav.status(), reqwest::StatusCode::NO_CONTENT);

        let status: Value = http
            .get(format!("{base}/api/status"))
            .send()
            .await
            .expect("get /api/status")
            .json()
            .await
            .expect("status json");
        let checks = status["checks"].as_array().expect("checks array");
        for chk in checks {
            if let Some(hint) = chk.get("hint").and_then(Value::as_str) {
                assert!(
                    !hint.contains('`'),
                    "diagnostic hint must not leak raw markdown backticks: {hint}"
                );
            }
        }

        let _ = tx.send(true);
        handle.join_handle.abort();
    }
}
