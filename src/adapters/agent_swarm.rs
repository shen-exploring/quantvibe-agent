use crate::adapters::codex::build_sanitized_child_env;
use crate::adapters::{
    compact_desk_cards_for_prompt, decision_output_contract_prompt,
    effective_buy_funds_prompt_banner, hydrated_options_prompt_banner, parse_adapter_decision_json,
    unprotected_holdings_prompt_banner, wash_sale_cooldown_prompt_banner,
    watched_symbols_prompt_banner, AdapterDecision, AdapterError, CycleContext, DecisionAdapter,
};
use crate::dlp::{redact_secrets, scan_text, DlpScanMode};
use crate::quantvibe_client::assert_no_broker_headers;
use agent_swarm_client::{AgentSwarmClient, SwarmClientConfig, SwarmClientError};
use agent_swarm_core::{
    HarnessKind, IsolationMode, PayerMode, SandboxTier, SessionPolicy, TaskId, TaskRequest,
    WorkspaceIsolation,
};
use agent_swarm_proto::{rpc_paths, task_request_to_pb};
use async_trait::async_trait;
use prost::Message;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};
use url::Url;

pub use agent_swarm_proto::{pb, PROTOBUF_CONTENT_TYPE};
pub const DEFAULT_CODEX_SWARM_ENDPOINT: &str = "http://agent-codex:7778";
pub const DEFAULT_ACP_SWARM_ENDPOINT: &str = "http://agent-acp:7777";
const DEFAULT_SWARM_TIMEOUT_SECS: u64 = 180;
const DEFAULT_POLL_INTERVAL_MS: u64 = 250;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SwarmHarness {
    #[default]
    Auto,
    Codex,
    Acp,
    ClaudeCode,
    OpenCode,
    Goose,
    Custom(String),
}

impl SwarmHarness {
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "" | "auto" => Ok(Self::Auto),
            "codex" => Ok(Self::Codex),
            "acp" | "acp_v1" | "acp-v1" => Ok(Self::Acp),
            "claude_code" | "claude-code" => Ok(Self::ClaudeCode),
            "open_code" | "open-code" | "opencode" => Ok(Self::OpenCode),
            "goose" => Ok(Self::Goose),
            _ if lower.starts_with("custom:") => {
                let name = trimmed[7..].trim();
                if name.is_empty() {
                    return Err(AdapterError::Configuration(
                        "swarm_harness `custom:<name>` requires a non-empty name".into(),
                    ));
                }
                Ok(Self::Custom(name.to_string()))
            }
            other => Err(AdapterError::Configuration(format!(
                "unsupported swarm_harness `{other}`; expected one of auto, codex, acp, claude_code, open_code, goose, custom:<name>"
            ))),
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Codex => "codex".to_string(),
            Self::Acp => "acp_v1".to_string(),
            Self::ClaudeCode => "claude_code".to_string(),
            Self::OpenCode => "open_code".to_string(),
            Self::Goose => "goose".to_string(),
            Self::Custom(name) => format!("custom:{name}"),
        }
    }

    pub fn to_core_harness(&self) -> HarnessKind {
        match self {
            Self::Auto | Self::Codex => HarnessKind::Codex,
            Self::Acp => HarnessKind::AcpV1,
            Self::ClaudeCode => HarnessKind::ClaudeCode,
            Self::OpenCode => HarnessKind::OpenCode,
            Self::Goose => HarnessKind::Goose,
            Self::Custom(name) => HarnessKind::Custom(name.clone()),
        }
    }

    pub fn from_core_harness(kind: HarnessKind) -> Self {
        match kind {
            HarnessKind::AcpV1 => Self::Acp,
            HarnessKind::Codex => Self::Codex,
            HarnessKind::ClaudeCode => Self::ClaudeCode,
            HarnessKind::OpenCode => Self::OpenCode,
            HarnessKind::Goose => Self::Goose,
            HarnessKind::Custom(name) => Self::Custom(name),
        }
    }

    pub fn to_pb_harness(&self) -> pb::Harness {
        agent_swarm_proto::harness_to_pb(&self.to_core_harness())
    }

    fn from_pb_harness(pb_h: &pb::Harness) -> Option<Self> {
        agent_swarm_proto::harness_from_pb(pb_h.clone())
            .ok()
            .map(Self::from_core_harness)
    }
}

/// Validates `swarm_endpoint` against local/private-network SSRF policy via
/// [`agent_swarm_client::validate_swarm_endpoint`]: permits ONLY `http://` or `https://` to
/// loopback (`127.0.0.1`, `::1`, `localhost`), RFC1918 / IPv6 ULA subnets, or internal/Compose
/// hosts. Public internet domains, link-local IMDS (`169.254.0.0/16`), unspecified (`0.0.0.0`),
/// embedded credentials, query strings, fragments, and non-root paths are rejected fail-closed.
pub fn validate_swarm_endpoint(raw_url: &str) -> Result<Url, AdapterError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(AdapterError::Configuration(
            "swarm_endpoint is required for agent_swarm adapter".into(),
        ));
    }
    let normalized = agent_swarm_client::validate_swarm_endpoint(trimmed, false)
        .map_err(|e| AdapterError::Configuration(redact_secrets(&e.to_string(), &[])))?;
    Url::parse(&normalized).map_err(|e| {
        AdapterError::Configuration(format!(
            "invalid swarm_endpoint: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })
}

/// Strictly sanitized environment forwarded inside `TaskRequest.env` to `agent-swarm` sidecars.
/// Uses `build_sanitized_child_env` first and additionally strips local OS paths and all API tokens/keys
/// so broker credentials (`ALPACA_*`, `APCA_*`, `*BROKER*`) and host secrets never cross container boundaries.
pub fn build_sanitized_swarm_env(parent_env: &[(String, String)]) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    for (k, v) in build_sanitized_child_env(parent_env) {
        let upper = k.to_ascii_uppercase();
        if upper != "QUANTVIBE_API_BASE_URL" && upper != "QUANTVIBE_MCP_BASE_URL" {
            continue;
        }
        let report = scan_text(&v, DlpScanMode::ConfigFile);
        if report.passed && !v.trim().is_empty() {
            env_map.insert(k, v);
        }
    }
    env_map
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmHealthReport {
    pub endpoint: String,
    pub configured_harness: String,
    pub healthz_status: String,
    pub slots_total: usize,
    pub idle_slots: usize,
    pub busy_slots: usize,
    pub queue_depth: u64,
    pub live_sessions: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwarmIsolationPolicy {
    /// Warm sandbox pool reuse with clean scratch workspace (`FreshSession`).
    #[default]
    SharedSandbox,
    /// Ephemeral per-session MicroVM torn down on completion (`FreshSandbox` with `SandboxTier::MicroVm`).
    PerSessionMicroVm,
}

impl SwarmIsolationPolicy {
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "shared_sandbox" | "shared-sandbox" | "shared" | "warm" | "fresh_session" => {
                Ok(Self::SharedSandbox)
            }
            "per_session_microvm"
            | "per-session-microvm"
            | "microvm"
            | "micro_vm"
            | "fresh_sandbox" => Ok(Self::PerSessionMicroVm),
            other => Err(AdapterError::Configuration(format!(
                "unsupported swarm_isolation_policy `{other}`; expected shared_sandbox or per_session_microvm"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SharedSandbox => "shared_sandbox",
            Self::PerSessionMicroVm => "per_session_microvm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmAdapterMode {
    Swarm,
    Codex,
    Acp,
}

impl SwarmAdapterMode {
    pub fn adapter_name(self) -> &'static str {
        match self {
            Self::Swarm => "agent_swarm",
            Self::Codex => "agent_codex",
            Self::Acp => "agent_acp",
        }
    }
}

/// Local BYOA `agent-swarm` Protobuf orchestrator adapter talking to `agent-codex` and/or
/// `agent-acp` sidecars (or on-demand ephemeral sandboxes via `agent-swarm`) over HTTP
/// `application/x-protobuf` (`agent_swarm.v1.AgentSwarmService`).
/// Sidecar containers hold ZERO broker credentials (`ALPACA_*` / `APCA_*` never transmitted).
pub struct AgentSwarmAdapter {
    mode: SwarmAdapterMode,
    endpoint: String,
    harness: SwarmHarness,
    model: Option<String>,
    auth_token: Option<String>,
    agent_ai_api_key: Option<String>,
    api_base_url: Option<String>,
    mcp_base_url: Option<String>,
    isolation_policy: SwarmIsolationPolicy,
    timeout: Duration,
    poll_interval: Duration,
    swarm_client: Option<AgentSwarmClient>,
    http: reqwest::Client,
}

impl fmt::Debug for AgentSwarmAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSwarmAdapter")
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("harness", &self.harness)
            .field("model", &self.model)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "agent_ai_api_key",
                &self.agent_ai_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AgentSwarmAdapter {
    fn build_swarm_client(
        endpoint: &str,
        auth_token: Option<&str>,
        timeout: Duration,
        poll_interval: Duration,
    ) -> Option<AgentSwarmClient> {
        if endpoint.starts_with("https://") {
            return None;
        }
        let mut cfg = SwarmClientConfig::new(endpoint)
            .with_request_timeout(timeout.min(Duration::from_secs(300)))
            .with_poll_interval(poll_interval);
        if let Some(tok) = auth_token {
            cfg = cfg.with_bearer_token(tok);
        }
        AgentSwarmClient::new(cfg).ok()
    }

    fn rebuild_swarm_client(&mut self) {
        self.swarm_client = Self::build_swarm_client(
            &self.endpoint,
            self.auth_token.as_deref(),
            self.timeout,
            self.poll_interval,
        );
    }

    pub fn new(
        mode: SwarmAdapterMode,
        endpoint: impl Into<String>,
        harness: SwarmHarness,
        model: Option<String>,
        auth_token: Option<String>,
    ) -> Result<Self, AdapterError> {
        let raw_endpoint = endpoint.into();
        let parsed = validate_swarm_endpoint(&raw_endpoint)?;
        let normalized = parsed.as_str().trim_end_matches('/').to_string();
        let cleaned_model = model
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cleaned_token = auth_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let effective_harness = match (mode, harness) {
            (SwarmAdapterMode::Codex, SwarmHarness::Auto) => SwarmHarness::Codex,
            (SwarmAdapterMode::Acp, SwarmHarness::Auto) => SwarmHarness::Acp,
            (_, other) => other,
        };

        let timeout_secs = std::env::var("QUANTVIBE_SWARM_TIMEOUT_SECS")
            .ok()
            .or_else(|| std::env::var("QUANT_AGENT_SWARM_TIMEOUT_SECS").ok())
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_SWARM_TIMEOUT_SECS);
        let timeout = Duration::from_secs(timeout_secs);
        let poll_interval = Duration::from_millis(DEFAULT_POLL_INTERVAL_MS);
        let swarm_client = Self::build_swarm_client(
            &normalized,
            cleaned_token.as_deref(),
            timeout,
            poll_interval,
        );

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.min(300)))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            mode,
            endpoint: normalized,
            harness: effective_harness,
            model: cleaned_model,
            auth_token: cleaned_token,
            agent_ai_api_key: None,
            api_base_url: None,
            mcp_base_url: None,
            isolation_policy: SwarmIsolationPolicy::SharedSandbox,
            timeout,
            poll_interval,
            swarm_client,
            http,
        })
    }

    pub fn with_quantvibe_endpoints(
        mut self,
        api_base_url: impl Into<String>,
        mcp_base_url: impl Into<String>,
    ) -> Self {
        let api = api_base_url.into().trim().to_string();
        let mcp = mcp_base_url.into().trim().to_string();
        if !api.is_empty() {
            self.api_base_url = Some(api);
        }
        if !mcp.is_empty() {
            self.mcp_base_url = Some(mcp);
        }
        self
    }

    /// Attaches the user's write-only Agent AI API key to be forwarded strictly to the
    /// local/private `agent-swarm` orchestrator (which injects it into ephemeral `agent-acp` /
    /// `agent-codex` sandboxes). Never logged, never sent to QuantVibe Cloud or broker gateways.
    pub fn with_agent_ai_api_key(mut self, api_key: Option<String>) -> Self {
        self.agent_ai_api_key = api_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Configures sandbox isolation policy (`shared_sandbox` vs `per_session_microvm`).
    pub fn with_isolation_policy(mut self, policy: SwarmIsolationPolicy) -> Self {
        self.isolation_policy = policy;
        self
    }

    pub fn isolation_policy(&self) -> SwarmIsolationPolicy {
        self.isolation_policy
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self.rebuild_swarm_client();
        self
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(5));
        self.rebuild_swarm_client();
        self
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn configured_harness(&self) -> &SwarmHarness {
        &self.harness
    }

    fn extra_secrets(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(2);
        if let Some(ref tok) = self.auth_token {
            out.push(tok.as_str());
        }
        if let Some(ref key) = self.agent_ai_api_key {
            out.push(key.as_str());
        }
        out
    }

    fn build_rpc_headers(&self) -> Result<HeaderMap, AdapterError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(PROTOBUF_CONTENT_TYPE),
        );
        headers.insert(ACCEPT, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        if let Some(ref token) = self.auth_token {
            let mut val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| {
                AdapterError::Configuration(format!("invalid swarm auth token header: {e}"))
            })?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
        if let Some(ref ai_key) = self.agent_ai_api_key {
            let mut val = HeaderValue::from_str(ai_key).map_err(|e| {
                AdapterError::Configuration(format!("invalid agent AI API key header: {e}"))
            })?;
            val.set_sensitive(true);
            headers.insert("x-agent-ai-api-key", val);
        }
        assert_no_broker_headers(&headers)
            .map_err(|e| AdapterError::Configuration(e.to_string()))?;
        Ok(headers)
    }

    fn map_swarm_client_error(&self, err: SwarmClientError) -> AdapterError {
        let extra = self.extra_secrets();
        match err {
            SwarmClientError::InvalidEndpoint(msg) => {
                AdapterError::Configuration(redact_secrets(&msg, &extra))
            }
            SwarmClientError::Transport(msg) => AdapterError::Process(format!(
                "agent-swarm transport error: {}",
                redact_secrets(&msg, &extra)
            )),
            SwarmClientError::HttpStatus {
                status,
                code,
                message,
            } => {
                let body = if code == "HTTP_ERROR" || code == "HEALTHZ_FAILED" {
                    redact_secrets(&message, &extra)
                } else {
                    redact_secrets(&format!("{code}: {message}"), &extra)
                };
                AdapterError::HttpStatus { status, body }
            }
            SwarmClientError::Decode(msg) => AdapterError::Parse(redact_secrets(&msg, &extra)),
            SwarmClientError::Timeout(dur) => {
                AdapterError::Timeout(format!("agent-swarm request exceeded {dur:?}"))
            }
        }
    }

    async fn call_protobuf<Req: Message, Resp: Message + Default>(
        &self,
        rpc_path: &str,
        req_msg: &Req,
    ) -> Result<Resp, AdapterError> {
        let headers = self.build_rpc_headers()?;
        if self.agent_ai_api_key.is_none() {
            if let Some(ref client) = self.swarm_client {
                return client
                    .call_rpc::<Req, Resp>(rpc_path, req_msg)
                    .await
                    .map_err(|e| self.map_swarm_client_error(e));
            }
        }

        let url = format!("{}{}", self.endpoint, rpc_path);
        let body_bytes = req_msg.encode_to_vec();
        let req = self
            .http
            .post(&url)
            .headers(headers)
            .body(body_bytes)
            .build()?;
        assert_no_broker_headers(req.headers())
            .map_err(|e| AdapterError::Configuration(e.to_string()))?;

        let resp = self
            .http
            .execute(req)
            .await
            .map_err(|e| AdapterError::Transport(e.without_url()))?;
        let status = resp.status();
        let is_pb = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.to_ascii_lowercase().starts_with(PROTOBUF_CONTENT_TYPE)
                    || ct.to_ascii_lowercase().starts_with("application/protobuf")
            });
        let raw_bytes = resp.bytes().await.unwrap_or_default();

        if !status.is_success() {
            let extra = self.extra_secrets();
            if is_pb {
                if let Ok(api_err) = pb::ApiError::decode(raw_bytes.as_ref()) {
                    let msg =
                        redact_secrets(&format!("{}: {}", api_err.code, api_err.message), &extra);
                    return Err(AdapterError::HttpStatus {
                        status: status.as_u16(),
                        body: msg,
                    });
                }
            }
            let text = String::from_utf8_lossy(&raw_bytes);
            return Err(AdapterError::HttpStatus {
                status: status.as_u16(),
                body: redact_secrets(&text, &extra),
            });
        }

        Resp::decode(raw_bytes.as_ref()).map_err(|e| {
            AdapterError::Parse(format!(
                "failed to decode protobuf `{rpc_path}` response: {e}"
            ))
        })
    }

    pub async fn get_pool_status(&self) -> Result<pb::PoolStatus, AdapterError> {
        if self.agent_ai_api_key.is_none() {
            if let Some(ref client) = self.swarm_client {
                let _ = self.build_rpc_headers()?;
                return client
                    .get_pool_status()
                    .await
                    .map_err(|e| self.map_swarm_client_error(e));
            }
        }
        self.call_protobuf(rpc_paths::GET_POOL_STATUS, &pb::GetPoolStatusRequest {})
            .await
    }

    /// Probes `/healthz` AND `/agent_swarm.v1.AgentSwarmService/GetPoolStatus` for `quant-agent doctor`.
    pub async fn probe_health(&self) -> Result<SwarmHealthReport, AdapterError> {
        let healthz_status = if let Some(ref client) = self.swarm_client {
            client
                .healthz()
                .await
                .map_err(|e| self.map_swarm_client_error(e))?
                .status
        } else {
            let healthz_url = format!("{}/healthz", self.endpoint);
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            assert_no_broker_headers(&headers)
                .map_err(|e| AdapterError::Configuration(e.to_string()))?;
            let resp = self
                .http
                .get(&healthz_url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| AdapterError::Transport(e.without_url()))?;
            let status = resp.status();
            let body_text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                let extra = self.extra_secrets();
                return Err(AdapterError::HttpStatus {
                    status: status.as_u16(),
                    body: redact_secrets(&body_text, &extra),
                });
            }
            serde_json::from_str::<serde_json::Value>(&body_text)
                .ok()
                .and_then(|v| {
                    v.get("status")
                        .and_then(|s| s.as_str())
                        .map(ToString::to_string)
                })
                .unwrap_or_else(|| "ok".to_string())
        };

        let pool = self.get_pool_status().await?;
        let slots_total = pool.slots.len();
        let idle_slots = pool
            .slots
            .iter()
            .filter(|s| s.state == pb::SlotState::Idle as i32)
            .count();
        let busy_slots = pool
            .slots
            .iter()
            .filter(|s| s.state == pb::SlotState::Busy as i32)
            .count();

        Ok(SwarmHealthReport {
            endpoint: self.endpoint.clone(),
            configured_harness: self.harness.as_str(),
            healthz_status,
            slots_total,
            idle_slots,
            busy_slots,
            queue_depth: pool.queue_depth,
            live_sessions: pool.live_sessions,
        })
    }

    async fn resolve_effective_harness(&self) -> (HarnessKind, Vec<HarnessKind>) {
        if self.harness != SwarmHarness::Auto {
            return (self.harness.to_core_harness(), Vec::new());
        }
        if let Ok(pool) = self.get_pool_status().await {
            if let Some(idle_h) = pool
                .slots
                .iter()
                .filter(|s| s.state == pb::SlotState::Idle as i32)
                .filter_map(|s| s.harness.as_ref())
                .filter_map(SwarmHarness::from_pb_harness)
                .next()
            {
                return (idle_h.to_core_harness(), Vec::new());
            }
            if let Some(any_h) = pool
                .slots
                .iter()
                .filter_map(|s| s.harness.as_ref())
                .filter_map(SwarmHarness::from_pb_harness)
                .next()
            {
                return (any_h.to_core_harness(), Vec::new());
            }
        }
        let lower_ep = self.endpoint.to_ascii_lowercase();
        if lower_ep.contains("acp") {
            (HarnessKind::AcpV1, vec![HarnessKind::Codex])
        } else {
            (HarnessKind::Codex, vec![HarnessKind::AcpV1])
        }
    }

    async fn best_effort_close_session(&self, session_id: &str) {
        if session_id.trim().is_empty() {
            return;
        }
        let res = match (self.agent_ai_api_key.as_ref(), self.swarm_client.as_ref()) {
            (None, Some(client)) => client
                .close_session(&agent_swarm_core::SessionId::new(session_id))
                .await
                .map(|_| ())
                .map_err(|e| self.map_swarm_client_error(e)),
            _ => {
                let req = pb::CloseSessionRequest {
                    session_id: session_id.to_string(),
                };
                self.call_protobuf::<_, pb::CloseSessionResponse>(rpc_paths::CLOSE_SESSION, &req)
                    .await
                    .map(|_| ())
            }
        };
        if let Err(err) = res {
            let extra = self.extra_secrets();
            let cleaned = redact_secrets(&err.to_string(), &extra);
            tracing::debug!(
                session_id = session_id,
                error = %cleaned,
                "best-effort agent-swarm CloseSession failed"
            );
        }
    }

    async fn best_effort_cancel_task(&self, task_id: &str) {
        if task_id.trim().is_empty() {
            return;
        }
        match (self.agent_ai_api_key.as_ref(), self.swarm_client.as_ref()) {
            (None, Some(client)) => {
                let _ = client.cancel_task(&TaskId::new(task_id)).await;
            }
            _ => {
                let req = pb::CancelTaskRequest {
                    task_id: task_id.to_string(),
                };
                let _ = self
                    .call_protobuf::<_, pb::CancelResponse>(rpc_paths::CANCEL_TASK, &req)
                    .await;
            }
        }
    }

    async fn await_task_completion(
        &self,
        task_id: &str,
        initial_result: Option<pb::TaskResult>,
    ) -> Result<pb::TaskResult, AdapterError> {
        if let Some(res) = initial_result {
            return Ok(res);
        }
        let deadline = Instant::now() + self.timeout;
        loop {
            let status_resp: pb::TaskStatusResponse =
                match (self.agent_ai_api_key.as_ref(), self.swarm_client.as_ref()) {
                    (None, Some(client)) => {
                        let _ = self.build_rpc_headers()?;
                        client
                            .get_task(&TaskId::new(task_id))
                            .await
                            .map_err(|e| self.map_swarm_client_error(e))?
                    }
                    _ => {
                        self.call_protobuf(
                            rpc_paths::GET_TASK,
                            &pb::GetTaskRequest {
                                task_id: task_id.to_string(),
                            },
                        )
                        .await?
                    }
                };
            let state =
                pb::TaskState::try_from(status_resp.state).unwrap_or(pb::TaskState::Unspecified);
            match state {
                pb::TaskState::Completed => {
                    return status_resp.result.ok_or_else(|| {
                        AdapterError::Parse(format!(
                            "agent-swarm task `{task_id}` completed without result payload"
                        ))
                    });
                }
                pb::TaskState::Failed | pb::TaskState::Cancelled => {
                    if let Some(ref res) = status_resp.result {
                        self.best_effort_close_session(&res.session_id).await;
                    }
                    let extra = self.extra_secrets();
                    let detail = status_resp
                        .error
                        .map(|e| format!("{}: {}", e.code, e.message))
                        .or_else(|| status_resp.result.and_then(|r| r.error))
                        .unwrap_or_else(|| format!("task entered terminal state `{state:?}`"));
                    return Err(AdapterError::Process(format!(
                        "agent-swarm task `{task_id}` failed: {}",
                        redact_secrets(&detail, &extra)
                    )));
                }
                pb::TaskState::Queued | pb::TaskState::Running | pb::TaskState::Unspecified => {}
            }

            if Instant::now() >= deadline {
                self.best_effort_cancel_task(task_id).await;
                return Err(AdapterError::Timeout(format!(
                    "agent-swarm task `{task_id}` exceeded {:?}",
                    self.timeout
                )));
            }
            tokio::time::sleep(self.poll_interval).await;
        }
    }
}

pub fn build_swarm_prompt(ctx: &CycleContext, decision_mode: &str) -> Result<String, AdapterError> {
    let compact_cards = compact_desk_cards_for_prompt(&ctx.desk_cards);
    let effective_buy_funds = ctx.effective_buy_funds_summary();
    let context_json = serde_json::to_string(&json!({
        "run_id": ctx.run_id,
        "agent_id": ctx.agent_id,
        "symbols": ctx.symbols,
        "account": ctx.account,
        "effective_available_buy_funds": effective_buy_funds,
        "open_orders": ctx.open_orders,
        "unprotected_holdings": ctx.unprotected_holdings,
        "wash_sale_cooldowns": ctx.wash_sale_cooldowns,
        "market_session": ctx.market_session,
        "risk_policy": ctx.risk_policy,
        "permission_summary": ctx.permission_summary,
        "permission_feedback": ctx.permission_feedback,
        "quotes": ctx.quotes,
        "ground_truth": ctx.ground_truth,
        "option_chains": ctx.option_chains,
        "desk_cards": compact_cards,
    }))
    .map_err(|e| AdapterError::Parse(e.to_string()))?;

    let session_block = ctx
        .market_session
        .as_ref()
        .map(|ms| {
            format!(
                "{}\n\n",
                ms.prompt_guidance_with_bracket(
                    ctx.risk_policy.allow_extended_hours,
                    ctx.risk_policy.require_bracket_on_entry,
                )
            )
        })
        .unwrap_or_default();

    let buy_funds_block = format!("{}\n\n", effective_buy_funds_prompt_banner(&effective_buy_funds));
    let unprotected_block = unprotected_holdings_prompt_banner(&ctx.unprotected_holdings)
        .map(|b| format!("{b}\n\n"))
        .unwrap_or_default();
    let wash_sale_block = wash_sale_cooldown_prompt_banner(
        ctx.risk_policy.wash_sale_policy,
        &ctx.wash_sale_cooldowns,
    )
    .map(|b| format!("{b}\n\n"))
    .unwrap_or_default();
    let watchlist_block = watched_symbols_prompt_banner(&ctx.watched_symbols)
        .map(|b| format!("{b}\n\n"))
        .unwrap_or_default();
    let options_block =
        hydrated_options_prompt_banner(&ctx.option_chains, ctx.risk_policy.allow_options)
            .map(|b| format!("{b}\n\n"))
            .unwrap_or_default();
    let prompt = format!(
        "You are running inside an isolated BYOA `agent-swarm` sidecar orchestrated by `quant-agent`.\n\
         This worker container has ZERO broker credentials or execution access.\n\
         All required portfolio, quote, ground-truth, option-chain, desk-card, and market-session data is already provided inline below. Do NOT execute shell commands, read local files, or invoke tools — analyze the inline JSON directly and reply in a single turn with ONLY the single JSON decision object.\n\n\
         Strategy template (`{}`):\n{}\n\n\
         {}\
         {}\
         {}\
         {}\
         {}\
         {}\
         {}\n\n\
         Read-only cycle context JSON:\n{}",
        ctx.template.slug,
        ctx.template.body_markdown,
        session_block,
        buy_funds_block,
        unprotected_block,
        wash_sale_block,
        watchlist_block,
        options_block,
        decision_output_contract_prompt(decision_mode),
        context_json
    );

    let report = scan_text(&prompt, DlpScanMode::ConfigFile);
    if !report.passed {
        return Err(AdapterError::Configuration(format!(
            "pre-flight DLP scan blocked agent-swarm prompt ({} secret violation(s))",
            report.violations.len()
        )));
    }

    Ok(prompt)
}

#[async_trait]
impl DecisionAdapter for AgentSwarmAdapter {
    fn name(&self) -> &'static str {
        self.mode.adapter_name()
    }

    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let prompt = build_swarm_prompt(ctx, self.name())?;
        let parent_env: Vec<(String, String)> = std::env::vars().collect();
        let mut child_env = build_sanitized_swarm_env(&parent_env);
        if let Some(ref api_url) = self.api_base_url {
            if scan_text(api_url, DlpScanMode::ConfigFile).passed {
                child_env
                    .entry("QUANTVIBE_API_BASE_URL".to_string())
                    .or_insert_with(|| api_url.clone());
            }
        }
        if let Some(ref mcp_url) = self.mcp_base_url {
            if scan_text(mcp_url, DlpScanMode::ConfigFile).passed {
                child_env
                    .entry("QUANTVIBE_MCP_BASE_URL".to_string())
                    .or_insert_with(|| mcp_url.clone());
            }
        }

        let (primary_harness, fallback_harnesses) = self.resolve_effective_harness().await;
        let timeout_ms = self.timeout.as_millis().clamp(1_000, u64::MAX as u128) as u64;
        let mut metadata = BTreeMap::new();
        metadata.insert("run_id".to_string(), ctx.run_id.clone());
        metadata.insert("agent_id".to_string(), ctx.agent_id.clone());
        metadata.insert("adapter".to_string(), self.name().to_string());
        metadata.insert(
            "isolation_policy".to_string(),
            self.isolation_policy.as_str().to_string(),
        );
        if let Some(ref ms) = ctx.market_session {
            metadata.insert("market_session".to_string(), ms.session_phase.clone());
            metadata.insert("schedule_mode".to_string(), ms.schedule_mode.clone());
        }

        let mut task_req = TaskRequest::new(primary_harness, prompt);
        task_req.task_id = TaskId::new(String::new());
        task_req.tenant_id = Some(ctx.agent_id.clone());
        task_req.fallback_harnesses = fallback_harnesses;
        task_req.model = self.model.clone();
        task_req.env = child_env;
        task_req.timeout_ms = Some(timeout_ms);
        task_req.payer = PayerMode::ByokApi;
        task_req.metadata = metadata;
        match self.isolation_policy {
            SwarmIsolationPolicy::SharedSandbox => {
                task_req.policy = SessionPolicy::FreshSession {
                    reuse_warm_sandbox: true,
                    workspace_mode: WorkspaceIsolation::CleanScratch,
                };
                task_req.isolation_mode = Some(IsolationMode::SharedSandbox);
            }
            SwarmIsolationPolicy::PerSessionMicroVm => {
                task_req.policy = SessionPolicy::FreshSandbox {
                    min_tier: SandboxTier::MicroVm,
                    teardown_on_complete: true,
                };
                task_req.min_tier = Some(SandboxTier::MicroVm);
                task_req.isolation_mode = Some(IsolationMode::PerSessionMicroVm);
                task_req.sandbox_tier = Some(SandboxTier::MicroVm);
            }
        }

        let submitted: pb::SubmitTaskResponse =
            match (self.agent_ai_api_key.as_ref(), self.swarm_client.as_ref()) {
                (None, Some(client)) => {
                    let _ = self.build_rpc_headers()?;
                    client
                        .submit_task(&task_req, false)
                        .await
                        .map_err(|e| self.map_swarm_client_error(e))?
                }
                _ => {
                    let submit_req = pb::SubmitTaskRequest {
                        task: Some(task_request_to_pb(&task_req)),
                        wait: false,
                    };
                    self.call_protobuf(rpc_paths::SUBMIT_TASK, &submit_req)
                        .await?
                }
            };
        let task_result = self
            .await_task_completion(&submitted.task_id, submitted.result)
            .await?;
        let session_id = task_result.session_id.clone();

        let status =
            pb::TaskStatus::try_from(task_result.status).unwrap_or(pb::TaskStatus::Unspecified);
        let parsed_result = if status != pb::TaskStatus::Completed {
            let extra = self.extra_secrets();
            let err_msg = task_result
                .error
                .unwrap_or_else(|| format!("task finished with status `{status:?}`"));
            Err(AdapterError::Process(format!(
                "agent-swarm task `{}` failed: {}",
                submitted.task_id,
                redact_secrets(&err_msg, &extra)
            )))
        } else {
            parse_adapter_decision_json(&task_result.output, ctx, self.name())
        };

        self.best_effort_close_session(&session_id).await;
        parsed_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal::FixedDecimal;
    use crate::risk::{AccountSnapshot, RiskPolicy};
    use crate::templates::parse_template_markdown;

    #[test]
    fn swarm_endpoint_ssrf_guard_allows_local_private_and_compose_hosts_only() {
        for ok in [
            "http://agent-codex:7778",
            "http://agent-acp:7777",
            "http://quant-codex:7778",
            "http://localhost:7778",
            "http://127.0.0.1:7777",
            "http://[::1]:7777",
            "http://10.42.0.18:7778",
            "http://172.18.0.5:7777",
            "http://192.168.1.42:7778",
            "http://host.docker.internal:7778",
            "https://agent-swarm:8443/",
        ] {
            assert!(
                validate_swarm_endpoint(ok).is_ok(),
                "expected valid swarm_endpoint `{ok}`"
            );
        }

        for bad in [
            "",
            "http://169.254.169.254:80",
            "http://0.0.0.0:7778",
            "http://[fe80::1]:7778",
            "https://evil.example.com:7778",
            "https://api.openai.com/v1",
            "http://user:pass@agent-codex:7778",
            "http://agent-codex:7778/some/path",
            "http://agent-codex:7778?x=1",
            "ftp://agent-codex:7778",
        ] {
            assert!(
                validate_swarm_endpoint(bad).is_err(),
                "expected swarm_endpoint `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn sanitized_swarm_env_strips_broker_and_api_keys() {
        let dirty = vec![
            (
                "ALPACA_API_KEY".to_string(),
                "PK1234567890ABCDEFGH".to_string(),
            ),
            (
                "ALPACA_SECRET_KEY".to_string(),
                "super_secret_broker_key_1234567890".to_string(),
            ),
            ("APCA_API_KEY_ID".to_string(), "PK999".to_string()),
            ("BROKER_AUTH".to_string(), "secret".to_string()),
            (
                "OPENAI_API_KEY".to_string(),
                "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456".to_string(),
            ),
            (
                "QUANTVIBE_API_KEY".to_string(),
                "qv_live_SecretTokenValue987654321".to_string(),
            ),
            (
                "QUANTVIBE_API_BASE_URL".to_string(),
                "https://api.quantvibe.app".to_string(),
            ),
            (
                "QUANTVIBE_MCP_BASE_URL".to_string(),
                "http://quant-agent:8788".to_string(),
            ),
        ];

        let sanitized = build_sanitized_swarm_env(&dirty);
        assert_eq!(
            sanitized.get("QUANTVIBE_API_BASE_URL").map(String::as_str),
            Some("https://api.quantvibe.app")
        );
        assert_eq!(
            sanitized.get("QUANTVIBE_MCP_BASE_URL").map(String::as_str),
            Some("http://quant-agent:8788")
        );
        for forbidden in [
            "ALPACA_API_KEY",
            "ALPACA_SECRET_KEY",
            "APCA_API_KEY_ID",
            "BROKER_AUTH",
            "OPENAI_API_KEY",
            "QUANTVIBE_API_KEY",
        ] {
            assert!(!sanitized.contains_key(forbidden), "leaked {forbidden}");
        }
    }

    #[test]
    fn protobuf_roundtrip_matches_swarm_proto_wire_tags() {
        let mut domain_req = TaskRequest::new(HarnessKind::AcpV1, "decide");
        domain_req.task_id = TaskId::new("tsk_1");
        domain_req.tenant_id = Some("ag_1".to_string());
        domain_req.policy = SessionPolicy::FreshSession {
            reuse_warm_sandbox: true,
            workspace_mode: WorkspaceIsolation::CleanScratch,
        };
        domain_req.timeout_ms = Some(120_000);
        domain_req.payer = PayerMode::ByokApi;
        domain_req.isolation_mode = Some(IsolationMode::PerSessionMicroVm);
        domain_req.sandbox_tier = Some(SandboxTier::MicroVm);

        let req = pb::SubmitTaskRequest {
            task: Some(task_request_to_pb(&domain_req)),
            wait: false,
        };
        let encoded = req.encode_to_vec();
        let decoded = pb::SubmitTaskRequest::decode(encoded.as_slice()).unwrap();
        assert_eq!(req, decoded);
        let decoded_task = decoded.task.unwrap();
        assert_eq!(
            decoded_task.harness.clone().unwrap().kind,
            pb::HarnessKind::AcpV1 as i32
        );
        let roundtripped = agent_swarm_proto::task_request_from_pb(decoded_task).unwrap();
        assert_eq!(
            roundtripped.isolation_mode,
            Some(IsolationMode::PerSessionMicroVm)
        );
        assert_eq!(roundtripped.sandbox_tier, Some(SandboxTier::MicroVm));
        assert_eq!(roundtripped.payer, PayerMode::ByokApi);
    }

    #[test]
    fn debug_formatting_redacts_swarm_auth_token() {
        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Codex,
            "http://agent-codex:7778",
            SwarmHarness::Codex,
            Some("gpt-5".to_string()),
            Some("swarm_secret_token_0123456789".to_string()),
        )
        .unwrap();
        let dbg = format!("{adapter:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("swarm_secret_token_0123456789"));
    }

    #[test]
    fn agent_ai_api_key_is_redacted_in_debug_and_forwarded_as_sensitive_swarm_header_only() {
        let ai_canary = "sk-proj-SwarmOnlyAiKeyCanary9876543210";
        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Acp,
            "http://agent-acp:7777",
            SwarmHarness::Acp,
            None,
            Some("swarm_tok_12345".to_string()),
        )
        .unwrap()
        .with_agent_ai_api_key(Some(ai_canary.to_string()));

        let dbg = format!("{adapter:?}");
        assert!(!dbg.contains(ai_canary));
        assert!(!dbg.contains("3210"));

        let hdrs = adapter.build_rpc_headers().unwrap();
        let val = hdrs.get("x-agent-ai-api-key").expect("header present");
        assert!(val.is_sensitive());
        assert_eq!(val.to_str().unwrap(), ai_canary);
        // QuantVibe Cloud header guard MUST block x-agent-ai-api-key!
        assert!(crate::quantvibe_client::assert_no_platform_forbidden_headers(&hdrs).is_err());
    }

    #[test]
    fn build_swarm_prompt_blocks_embedded_secret_via_dlp() {
        let tpl = parse_template_markdown(
            "---\nname: Secret Test\nslug: secret-test\n---\nNever leak PK1234567890ABCDEFGH into prompt.",
        )
        .unwrap();
        let ctx = CycleContext {
            run_id: "run-1".into(),
            agent_id: "ag-1".into(),
            template: tpl,
            account: AccountSnapshot {
                equity_nav: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                cash: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                buying_power: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                ..AccountSnapshot::default()
            },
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
        let err = build_swarm_prompt(&ctx, "agent_codex").unwrap_err();
        assert!(matches!(err, AdapterError::Configuration(_)));
    }

    #[test]
    fn build_swarm_prompt_compacts_desk_cards_and_places_contract_before_context() {
        let tpl = parse_template_markdown(
            "---\nname: Compact Test\nslug: compact-test\n---\nEvaluate holdings cleanly.",
        )
        .unwrap();
        let mut desk_cards = BTreeMap::new();
        let mut symbols = Vec::new();
        let big_pad = "x".repeat(4000);
        for i in 0..20 {
            let sym = format!("SYM{i:02}");
            symbols.push(sym.clone());
            desk_cards.insert(
                sym.clone(),
                json!({
                    "symbol": sym,
                    "verdict": "BUY",
                    "headline": "High-conviction setup",
                    "price": { "last_close": 125.5 },
                    "valuation": { "margin_of_safety_pct": 22.0, "card_blob": { "dup": big_pad } },
                    "position_plan": { "target_weight_pct": 5.0 },
                    "why": ["w1", "w2", "w3", "w4", "w5", "w6"],
                    "risks": ["r1", "r2", "r3", "r4"],
                    "signals": ["s1", "s2", "s3", "s4", "s5", "s6"],
                    "card_blob": { "giant": big_pad },
                    "evidence_coverage": [{ "note": big_pad }],
                    "checklist": [{ "item": big_pad }],
                    "research_refs": [{ "url": big_pad }],
                    "qualitative": { "prose": big_pad },
                    "policy": { "raw": big_pad },
                    "scope": { "raw": big_pad },
                    "council": { "notes": big_pad },
                    "data_quality": { "notes": big_pad },
                    "thesis_ref": { "notes": big_pad },
                    "what_would_change_our_mind": [big_pad],
                    "kill_criteria": [big_pad]
                }),
            );
        }
        let ctx = CycleContext {
            run_id: "run-compact".into(),
            agent_id: "ag-compact".into(),
            template: tpl,
            account: AccountSnapshot {
                equity_nav: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                cash: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                buying_power: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                ..AccountSnapshot::default()
            },
            open_orders: vec![],
            quotes: BTreeMap::new(),
            ground_truth: BTreeMap::new(),
            desk_cards,
            symbols,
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

        let prompt = build_swarm_prompt(&ctx, "agent_acp").unwrap();
        assert!(
            prompt.len() < 64_000,
            "expected compact prompt < 64KB, got {} bytes",
            prompt.len()
        );
        let contract_idx = prompt
            .find("reviewed_investments")
            .expect("output contract missing");
        let context_idx = prompt
            .find("Read-only cycle context JSON:")
            .expect("context marker missing");
        assert!(
            contract_idx < context_idx,
            "output contract must appear before inline context JSON"
        );
        for stripped in [
            "\"card_blob\"",
            "\"evidence_coverage\"",
            "\"checklist\"",
            "\"research_refs\"",
            "\"qualitative\"",
            "\"kill_criteria\"",
        ] {
            assert!(
                !prompt.contains(stripped),
                "expected bloated key {stripped} to be stripped"
            );
        }
        assert!(prompt.contains("\"verdict\":\"BUY\""));
        assert!(prompt.contains("\"headline\":\"High-conviction setup\""));
        assert!(prompt.contains("\"target_weight_pct\":5.0"));
        assert!(prompt.contains("\"w4\"") && !prompt.contains("\"w5\""));
        assert!(prompt.contains("\"r3\"") && !prompt.contains("\"r4\""));
        assert!(prompt.contains("\"s5\"") && !prompt.contains("\"s6\""));
    }

    async fn spawn_test_pb_server<F>(handler: F) -> std::net::SocketAddr
    where
        F: Fn(String, BTreeMap<String, String>, Vec<u8>) -> (u16, &'static str, Vec<u8>)
            + Send
            + Sync
            + 'static,
    {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::body::Incoming;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        use std::sync::Arc;
        use tokio::net::TcpListener;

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
                            let path = req.uri().path().to_string();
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
                            let (status, ct, resp_body) = h(path, headers, body);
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
        });
        addr
    }

    fn minimal_cycle_context() -> CycleContext {
        let tpl = parse_template_markdown(
            "---\nname: Swarm Test\nslug: swarm-test\n---\nEvaluate NVDA cleanly.",
        )
        .unwrap();
        CycleContext {
            run_id: "run-swarm-reg".into(),
            agent_id: "ag-swarm-reg".into(),
            template: tpl,
            account: AccountSnapshot {
                equity_nav: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                cash: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                buying_power: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                ..AccountSnapshot::default()
            },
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
        }
    }

    #[tokio::test]
    async fn agent_swarm_client_path_probes_health_resolves_auto_harness_and_closes_session() {
        use std::sync::{Arc, Mutex};

        let recorded_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_tasks = Arc::new(Mutex::new(Vec::<pb::TaskRequest>::new()));
        let paths_ref = Arc::clone(&recorded_paths);
        let tasks_ref = Arc::clone(&recorded_tasks);
        let token = "swarm_client_token_0123456789";

        let decision_json = json!({
            "orders": [],
            "run_analysis": {
                "schema_version": 1,
                "decision_mode": "agent_swarm",
                "executive_summary": "Standing pat."
            },
            "cited_metrics": {},
            "ground_truth_snapshot_id": "gt-001"
        })
        .to_string();

        let addr = spawn_test_pb_server(move |path, headers, body| {
            paths_ref.lock().unwrap().push(path.clone());
            if path == "/healthz" {
                return (
                    200,
                    "application/json",
                    br#"{"status":"ok","version":"0.2.0"}"#.to_vec(),
                );
            }
            assert_eq!(
                headers.get("authorization").map(String::as_str),
                Some("Bearer swarm_client_token_0123456789")
            );
            assert!(!headers.contains_key("x-agent-ai-api-key"));
            if path == rpc_paths::GET_POOL_STATUS {
                let pool = pb::PoolStatus {
                    slots: vec![
                        pb::SlotStatus {
                            slot_id: "slot-idle".into(),
                            harness: Some(pb::Harness {
                                kind: pb::HarnessKind::AcpV1 as i32,
                                custom_name: String::new(),
                            }),
                            tier: pb::SandboxTier::Gvisor as i32,
                            state: pb::SlotState::Idle as i32,
                            session_id: None,
                            tasks_served: 2,
                            dedicated: false,
                        },
                        pb::SlotStatus {
                            slot_id: "slot-busy".into(),
                            harness: Some(pb::Harness {
                                kind: pb::HarnessKind::Codex as i32,
                                custom_name: String::new(),
                            }),
                            tier: pb::SandboxTier::Container as i32,
                            state: pb::SlotState::Busy as i32,
                            session_id: Some("ses-busy".into()),
                            tasks_served: 5,
                            dedicated: false,
                        },
                    ],
                    queue_depth: 1,
                    live_sessions: 1,
                };
                (200, PROTOBUF_CONTENT_TYPE, pool.encode_to_vec())
            } else if path == rpc_paths::SUBMIT_TASK {
                let sub = pb::SubmitTaskRequest::decode(body.as_slice()).unwrap();
                tasks_ref.lock().unwrap().push(sub.task.unwrap());
                let resp = pb::SubmitTaskResponse {
                    task_id: "tsk_client_1".into(),
                    events_url: String::new(),
                    status_url: String::new(),
                    result: None,
                };
                (200, PROTOBUF_CONTENT_TYPE, resp.encode_to_vec())
            } else if path == rpc_paths::GET_TASK {
                let req = pb::GetTaskRequest::decode(body.as_slice()).unwrap();
                assert_eq!(req.task_id, "tsk_client_1");
                let resp = pb::TaskStatusResponse {
                    task_id: "tsk_client_1".into(),
                    state: pb::TaskState::Completed as i32,
                    result: Some(pb::TaskResult {
                        task_id: "tsk_client_1".into(),
                        session_id: "ses_client_1".into(),
                        slot_id: "slot-idle".into(),
                        harness: Some(pb::Harness {
                            kind: pb::HarnessKind::AcpV1 as i32,
                            custom_name: String::new(),
                        }),
                        tier: pb::SandboxTier::Gvisor as i32,
                        status: pb::TaskStatus::Completed as i32,
                        output: decision_json.clone(),
                        error: None,
                        fence: 1,
                        usage: None,
                        auth_slot: None,
                        loss_report: None,
                        last_event_seq: 1,
                    }),
                    error: None,
                };
                (200, PROTOBUF_CONTENT_TYPE, resp.encode_to_vec())
            } else if path == rpc_paths::CLOSE_SESSION {
                let req = pb::CloseSessionRequest::decode(body.as_slice()).unwrap();
                assert_eq!(req.session_id, "ses_client_1");
                (
                    200,
                    PROTOBUF_CONTENT_TYPE,
                    pb::CloseSessionResponse { closed: true }.encode_to_vec(),
                )
            } else {
                (404, "text/plain", b"not found".to_vec())
            }
        })
        .await;

        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Swarm,
            format!("http://{addr}"),
            SwarmHarness::Auto,
            None,
            Some(token.to_string()),
        )
        .unwrap()
        .with_poll_interval(Duration::from_millis(5));
        assert!(adapter.swarm_client.is_some());

        let health = adapter.probe_health().await.unwrap();
        assert_eq!(health.healthz_status, "ok");
        assert_eq!(health.slots_total, 2);
        assert_eq!(health.idle_slots, 1);
        assert_eq!(health.busy_slots, 1);
        assert_eq!(health.queue_depth, 1);
        assert_eq!(health.live_sessions, 1);

        let ctx = minimal_cycle_context();
        let decision = adapter.decide(&ctx).await.unwrap();
        assert!(decision.orders.is_empty());

        let tasks = recorded_tasks.lock().unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(
            tasks[0].harness.as_ref().unwrap().kind,
            pb::HarnessKind::AcpV1 as i32
        );
        assert_eq!(
            tasks[0].isolation_mode,
            Some(pb::IsolationMode::SharedSandbox as i32)
        );
        assert!(recorded_paths
            .lock()
            .unwrap()
            .contains(&rpc_paths::CLOSE_SESSION.to_string()));
    }

    #[tokio::test]
    async fn agent_swarm_redacts_secrets_in_http_errors_closes_failed_sessions_and_cancels_timeouts(
    ) {
        use std::sync::{Arc, Mutex};

        let secret_tok = "swarm_canary_tok_ABCDEF123456";
        let closed_sessions = Arc::new(Mutex::new(Vec::<String>::new()));
        let cancelled_tasks = Arc::new(Mutex::new(Vec::<String>::new()));
        let mode = Arc::new(Mutex::new("http_err"));

        let closed_ref = Arc::clone(&closed_sessions);
        let cancel_ref = Arc::clone(&cancelled_tasks);
        let mode_ref = Arc::clone(&mode);

        let addr = spawn_test_pb_server(move |path, _headers, body| {
            let current = *mode_ref.lock().unwrap();
            if current == "http_err" && path == rpc_paths::GET_POOL_STATUS {
                let err = pb::ApiError {
                    code: "UNAUTHORIZED".into(),
                    message: format!("rejected token {secret_tok}"),
                };
                return (401, PROTOBUF_CONTENT_TYPE, err.encode_to_vec());
            }
            if path == rpc_paths::SUBMIT_TASK {
                let resp = pb::SubmitTaskResponse {
                    task_id: format!("tsk_{current}"),
                    events_url: String::new(),
                    status_url: String::new(),
                    result: None,
                };
                return (200, PROTOBUF_CONTENT_TYPE, resp.encode_to_vec());
            }
            if path == rpc_paths::GET_TASK {
                if current == "task_failed" {
                    let resp = pb::TaskStatusResponse {
                        task_id: "tsk_task_failed".into(),
                        state: pb::TaskState::Failed as i32,
                        result: Some(pb::TaskResult {
                            task_id: "tsk_task_failed".into(),
                            session_id: "ses_fail_cleanup".into(),
                            slot_id: "slot-0".into(),
                            harness: Some(pb::Harness {
                                kind: pb::HarnessKind::Codex as i32,
                                custom_name: String::new(),
                            }),
                            tier: pb::SandboxTier::Container as i32,
                            status: pb::TaskStatus::Failed as i32,
                            output: String::new(),
                            error: None,
                            fence: 1,
                            usage: None,
                            auth_slot: None,
                            loss_report: None,
                            last_event_seq: 1,
                        }),
                        error: Some(pb::ApiError {
                            code: "HARNESS_ERROR".into(),
                            message: format!("boom with {secret_tok}"),
                        }),
                    };
                    return (200, PROTOBUF_CONTENT_TYPE, resp.encode_to_vec());
                }
                let resp = pb::TaskStatusResponse {
                    task_id: "tsk_timeout".into(),
                    state: pb::TaskState::Running as i32,
                    result: None,
                    error: None,
                };
                return (200, PROTOBUF_CONTENT_TYPE, resp.encode_to_vec());
            }
            if path == rpc_paths::CLOSE_SESSION {
                let req = pb::CloseSessionRequest::decode(body.as_slice()).unwrap();
                closed_ref.lock().unwrap().push(req.session_id);
                return (
                    200,
                    PROTOBUF_CONTENT_TYPE,
                    pb::CloseSessionResponse { closed: true }.encode_to_vec(),
                );
            }
            if path == rpc_paths::CANCEL_TASK {
                let req = pb::CancelTaskRequest::decode(body.as_slice()).unwrap();
                cancel_ref.lock().unwrap().push(req.task_id);
                return (
                    200,
                    PROTOBUF_CONTENT_TYPE,
                    pb::CancelResponse { cancelled: true }.encode_to_vec(),
                );
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;

        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Codex,
            format!("http://{addr}"),
            SwarmHarness::Codex,
            None,
            Some(secret_tok.to_string()),
        )
        .unwrap()
        .with_timeout(Duration::from_millis(60))
        .with_poll_interval(Duration::from_millis(10));

        // 1. Protobuf ApiError redacts token and preserves code: message formatting.
        let pool_err = adapter.get_pool_status().await.unwrap_err();
        let pool_msg = pool_err.to_string();
        assert!(matches!(
            pool_err,
            AdapterError::HttpStatus { status: 401, .. }
        ));
        assert!(pool_msg.contains("UNAUTHORIZED"));
        assert!(!pool_msg.contains(secret_tok));

        // 2. Failed task closes session and redacts token from Process error.
        *mode.lock().unwrap() = "task_failed";
        let ctx = minimal_cycle_context();
        let fail_err = adapter.decide(&ctx).await.unwrap_err();
        let fail_msg = fail_err.to_string();
        assert!(matches!(fail_err, AdapterError::Process(_)));
        assert!(fail_msg.contains("HARNESS_ERROR"));
        assert!(!fail_msg.contains(secret_tok));
        assert_eq!(
            closed_sessions.lock().unwrap().as_slice(),
            ["ses_fail_cleanup"]
        );

        // 3. Timed-out task issues CancelTask before returning AdapterError::Timeout.
        *mode.lock().unwrap() = "timeout";
        let timeout_err = adapter.decide(&ctx).await.unwrap_err();
        assert!(matches!(timeout_err, AdapterError::Timeout(_)));
        assert_eq!(cancelled_tasks.lock().unwrap().as_slice(), ["tsk_timeout"]);
    }

    #[test]
    fn https_private_swarm_endpoint_constructs_adapter_without_plain_http_rejection() {
        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Swarm,
            "https://agent-swarm:8443/",
            SwarmHarness::Auto,
            None,
            None,
        )
        .unwrap();
        assert_eq!(adapter.endpoint(), "https://agent-swarm:8443");
        assert!(adapter.swarm_client.is_none());
    }
}
