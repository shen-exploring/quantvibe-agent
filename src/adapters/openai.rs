use crate::adapters::{
    decision_output_contract_prompt, effective_buy_funds_prompt_banner,
    hydrated_options_prompt_banner, parse_adapter_decision_json,
    unprotected_holdings_prompt_banner, wash_sale_cooldown_prompt_banner,
    watched_symbols_prompt_banner, AdapterDecision, AdapterError, CycleContext, DecisionAdapter,
};
use crate::dlp::redact_secrets;
use crate::quantvibe_client::is_loopback_host;
use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;
use std::time::Duration;
use url::Url;

/// Enforces `https://` for non-loopback OpenAI-compatible gateways and rejects embedded userinfo.
pub fn validate_openai_base_url(raw_url: &str) -> Result<Url, AdapterError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AdapterError::Configuration(
            "openai_base_url is required for openai_compatible adapter".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        AdapterError::Configuration(format!(
            "invalid openai_base_url: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AdapterError::Configuration(
            "openai_base_url must not contain embedded userinfo credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AdapterError::Configuration(
            "openai_base_url must not contain query or fragment".into(),
        ));
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(AdapterError::Configuration(format!(
            "unsupported openai_base_url scheme `{scheme}`"
        )));
    }
    if !is_loopback_host(&parsed) && scheme != "https" {
        return Err(AdapterError::Configuration(
            "non-loopback openai_base_url requires https:// (plaintext http:// blocked)".into(),
        ));
    }
    Ok(parsed)
}

/// Native Rust OpenAI-compatible HTTPS Chat Completions adapter.
/// Receives strictly read-only market/portfolio context and ZERO broker credentials.
pub struct OpenAiCompatibleAdapter {
    base_url: String,
    model: String,
    api_key: String,
    http: reqwest::Client,
}

impl fmt::Debug for OpenAiCompatibleAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatibleAdapter")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl OpenAiCompatibleAdapter {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self, AdapterError> {
        let base = base_url.into().trim().trim_end_matches('/').to_string();
        let model = model.into().trim().to_string();
        let key = api_key.into().trim().to_string();
        if base.is_empty() {
            return Err(AdapterError::Configuration(
                "openai_base_url is required for openai_compatible adapter".into(),
            ));
        }
        let _ = validate_openai_base_url(&base)?;
        if model.is_empty() {
            return Err(AdapterError::Configuration(
                "openai_model is required for openai_compatible adapter".into(),
            ));
        }
        if key.is_empty() {
            return Err(AdapterError::Configuration(
                "OPENAI_API_KEY environment variable is required for openai_compatible adapter"
                    .into(),
            ));
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(90))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("quant-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            base_url: base,
            model,
            api_key: key,
            http,
        })
    }
}

#[derive(Debug, Serialize)]
struct ChatMessage {
    role: &'static str,
    content: String,
}

#[derive(Debug, Serialize)]
struct ChatCompletionRequest {
    model: String,
    temperature: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<serde_json::Value>,
    messages: Vec<ChatMessage>,
}

/// Builds the full system prompt for the OpenAI-compatible adapter, appending the explicit
/// JSON schema contract (`orders`, `reviewed_investments`, `key_metrics`, `thinking_process`)
/// plus proactive Stage B permission bounds and any bounded-retry permission feedback (`#333`).
pub fn build_openai_system_prompt(ctx: &CycleContext) -> String {
    let mut sections = vec![ctx.template.body_markdown.clone()];
    if let Some(ref ms) = ctx.market_session {
        sections.push(ms.prompt_guidance_with_bracket(
            ctx.risk_policy.allow_extended_hours,
            ctx.risk_policy.require_bracket_on_entry,
        ));
    }
    if let Some(ref summary) = ctx.permission_summary {
        sections.push(format!(
            "ACTIVE HUMAN TRADE PERMISSION BOUNDS (strictly enforced locally — do NOT attempt to split orders or inflate conviction to circumvent):\n{}",
            summary.summary_text
        ));
    }
    if !ctx.permission_feedback.is_empty() {
        let fb_lines: Vec<String> = ctx
            .permission_feedback
            .iter()
            .map(|f| {
                format!(
                    "- {} [{} / can_adapt={}]: {}",
                    f.symbol, f.reason_code, f.can_adapt, f.human_message
                )
            })
            .collect();
        sections.push(format!(
            "PERMISSION ADAPTATION FEEDBACK (single bounded retry — revise ONLY within the human's allowed_bounds; you CANNOT circumvent caps or inflate conviction):\n{}",
            fb_lines.join("\n")
        ));
    }
    if let Some(banner) = unprotected_holdings_prompt_banner(&ctx.unprotected_holdings) {
        sections.push(banner);
    }
    if let Some(banner) = wash_sale_cooldown_prompt_banner(
        ctx.risk_policy.wash_sale_policy,
        &ctx.wash_sale_cooldowns,
    ) {
        sections.push(banner);
    }
    let buy_funds = ctx.effective_buy_funds_summary();
    sections.push(effective_buy_funds_prompt_banner(&buy_funds));
    if let Some(banner) = watched_symbols_prompt_banner(&ctx.watched_symbols) {
        sections.push(banner);
    }
    if let Some(banner) =
        hydrated_options_prompt_banner(&ctx.option_chains, ctx.risk_policy.allow_options)
    {
        sections.push(banner);
    }
    sections.push(decision_output_contract_prompt("openai_compatible"));
    sections.join("\n\n---\n")
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Debug, Deserialize)]
struct ChatChoiceMessage {
    content: Option<String>,
}

#[async_trait]
impl DecisionAdapter for OpenAiCompatibleAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let system_prompt = build_openai_system_prompt(ctx);

        let effective_buy_funds = ctx.effective_buy_funds_summary();
        let user_payload = serde_json::to_string_pretty(&json!({
            "run_id": ctx.run_id,
            "agent_id": ctx.agent_id,
            "benchmark_symbol": ctx.benchmark_symbol,
            "symbols": ctx.symbols,
            "risk_policy": ctx.risk_policy,
            "market_session": ctx.market_session,
            "permission_summary": ctx.permission_summary,
            "permission_feedback": ctx.permission_feedback,
            "account": ctx.account,
            "effective_available_buy_funds": effective_buy_funds,
            "open_orders": ctx.open_orders,
            "unprotected_holdings": ctx.unprotected_holdings,
            "wash_sale_cooldowns": ctx.wash_sale_cooldowns,
            "quotes": ctx.quotes,
            "ground_truth": ctx.ground_truth,
            "option_chains": ctx.option_chains,
            "desk_cards": ctx.desk_cards,
        }))
        .map_err(|e| AdapterError::Parse(e.to_string()))?;

        let mut req_body = ChatCompletionRequest {
            model: self.model.clone(),
            temperature: 0.1,
            response_format: Some(json!({ "type": "json_object" })),
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: user_payload,
                },
            ],
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut auth_val = HeaderValue::from_str(&format!("Bearer {}", self.api_key))
            .map_err(|e| AdapterError::Configuration(e.to_string()))?;
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);

        let url = format!("{}/chat/completions", self.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(headers.clone())
            .json(&req_body)
            .send()
            .await
            .map_err(|e| e.without_url())?;

        let mut status = resp.status();
        let mut text = resp.text().await.unwrap_or_default();
        if (status.as_u16() == 400 || status.as_u16() == 422)
            && (text.contains("response_format") || text.contains("json_object"))
        {
            // Preserve compatibility with OpenAI-compatible gateways that reject `response_format`.
            req_body.response_format = None;
            let retry_resp = self
                .http
                .post(&url)
                .headers(headers)
                .json(&req_body)
                .send()
                .await
                .map_err(|e| e.without_url())?;
            status = retry_resp.status();
            text = retry_resp.text().await.unwrap_or_default();
        }
        if !status.is_success() {
            return Err(AdapterError::HttpStatus {
                status: status.as_u16(),
                body: redact_secrets(&text, &[&self.api_key]),
            });
        }

        let parsed: ChatCompletionResponse = serde_json::from_str(&text)
            .map_err(|e| AdapterError::Parse(format!("invalid chat completion response: {e}")))?;
        let content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| AdapterError::Parse("empty content in chat completion choice".into()))?;

        parse_adapter_decision_json(&content, ctx, "openai_compatible")
    }

    fn name(&self) -> &'static str {
        "openai_compatible"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal::FixedDecimal;
    use crate::risk::{AccountSnapshot, RiskPolicy};
    use crate::templates::{compute_content_sha256, ParsedTemplate};
    use crate::wire::GroundTruthPackProto;
    use std::collections::BTreeMap;

    #[test]
    fn openai_system_prompt_restricts_cited_metrics_to_ground_truth_packs() {
        let ctx = CycleContext {
            run_id: "run-1".to_string(),
            agent_id: "ag_test".to_string(),
            template: ParsedTemplate {
                slug: "test".to_string(),
                name: "Test".to_string(),
                summary: "Test".to_string(),
                category: "value".to_string(),
                version: "1.0.0".to_string(),
                recommended_adapter: crate::config::AdapterKind::OpenAiCompatible,
                risk_profile: Default::default(),
                required_mcp_tools: vec![],
                body_markdown: "Analyze SPY and SOXL.".to_string(),
                raw_markdown: "Analyze SPY and SOXL.".to_string(),
                content_sha256: compute_content_sha256("Analyze SPY and SOXL."),
            },
            account: AccountSnapshot {
                as_of_utc: "2026-12-05T12:00:00Z".to_string(),
                equity_nav: FixedDecimal::from_str_exact("100000").unwrap(),
                cash: FixedDecimal::from_str_exact("100000").unwrap(),
                buying_power: FixedDecimal::from_str_exact("100000").unwrap(),
                last_equity: FixedDecimal::from_str_exact("100000").unwrap(),
                ..Default::default()
            },
            open_orders: vec![],
            quotes: BTreeMap::new(),
            ground_truth: BTreeMap::<String, GroundTruthPackProto>::new(),
            desk_cards: BTreeMap::new(),
            symbols: vec!["SPY".to_string()],
            benchmark_symbol: "SPY".to_string(),
            risk_policy: RiskPolicy::default(),
            market_session: None,
            permission_summary: None,
            permission_feedback: Vec::new(),
            unprotected_holdings: Vec::new(),
            wash_sale_cooldowns: Vec::new(),
            watched_symbols: Vec::new(),
            option_chains: BTreeMap::new(),
        };
        let prompt = build_openai_system_prompt(&ctx);
        assert!(prompt.contains("GroundTruthPacks"));
        assert!(prompt.contains("{SYMBOL}.{metric}"));
        assert!(prompt.contains("account.*"));
        assert!(prompt.contains("*.average_cost"));
        assert!(prompt.contains("STAGE_A_BUY_FUNDS_CAP"));
    }

    #[test]
    fn openai_prompt_surfaces_hydrated_options_and_effective_buy_funds_cap() {
        use crate::wire::{HydratedOptionChain, HydratedOptionContract};

        let mut option_chains = BTreeMap::new();
        option_chains.insert(
            "NVDA".to_string(),
            HydratedOptionChain {
                underlying: "NVDA".to_string(),
                spot_price: 148.50,
                as_of_utc: "2026-06-01T15:00:00Z".to_string(),
                pricing_source: "live_option_chain".to_string(),
                calls: vec![HydratedOptionContract {
                    occ_symbol: "NVDA260619C00150000".to_string(),
                    option_type: "CALL".to_string(),
                    strike: 150.0,
                    expiration: "2026-06-19".to_string(),
                    dte: 18,
                    bid: Some(5.10),
                    ask: Some(5.30),
                    mark: 5.20,
                    delta: Some(0.49),
                    iv: Some(0.54),
                    volume: Some(1200),
                    open_interest: Some(4500),
                }],
                puts: vec![],
            },
        );
        let risk_policy = RiskPolicy {
            allow_options: true,
            allow_margin: false,
            ..RiskPolicy::default()
        };
        let ctx = CycleContext {
            run_id: "run-opt-1".to_string(),
            agent_id: "ag_live-personal".to_string(),
            template: ParsedTemplate {
                slug: "system-short-term-alpha".to_string(),
                name: "Short Term Alpha".to_string(),
                summary: "Alpha".to_string(),
                category: "momentum".to_string(),
                version: "1.0.0".to_string(),
                recommended_adapter: crate::config::AdapterKind::OpenAiCompatible,
                risk_profile: Default::default(),
                required_mcp_tools: vec![],
                body_markdown: "Focus on high-beta momentum.".to_string(),
                raw_markdown: "Focus on high-beta momentum.".to_string(),
                content_sha256: compute_content_sha256("Focus on high-beta momentum."),
            },
            account: AccountSnapshot {
                as_of_utc: "2026-06-01T15:00:00Z".to_string(),
                equity_nav: FixedDecimal::from_str_exact("5023.71").unwrap(),
                cash: FixedDecimal::from_str_exact("3000.00").unwrap(),
                buying_power: FixedDecimal::from_str_exact("5023.71").unwrap(),
                non_marginable_buying_power: Some(FixedDecimal::from_str_exact("584.36").unwrap()),
                last_equity: FixedDecimal::from_str_exact("5020.22").unwrap(),
                ..Default::default()
            },
            open_orders: vec![],
            quotes: BTreeMap::new(),
            ground_truth: BTreeMap::<String, GroundTruthPackProto>::new(),
            desk_cards: BTreeMap::new(),
            symbols: vec!["NVDA".to_string()],
            benchmark_symbol: "SPY".to_string(),
            risk_policy,
            market_session: None,
            permission_summary: None,
            permission_feedback: Vec::new(),
            unprotected_holdings: Vec::new(),
            wash_sale_cooldowns: Vec::new(),
            watched_symbols: vec!["NVDA".to_string()],
            option_chains,
        };
        let prompt = build_openai_system_prompt(&ctx);
        assert!(prompt.contains("HYDRATED_OPTION_CHAINS"));
        assert!(prompt.contains("NVDA260619C00150000"));
        assert!(prompt.contains("mark=$5.20"));
        assert!(prompt.contains("effective_available_buy_funds: $584.36"));
        assert!(prompt.contains("binding_cap=`non_marginable_buying_power`"));
    }

    #[test]
    fn openai_adapter_blocks_plaintext_remote_http_and_allows_https_and_loopback() {
        assert!(OpenAiCompatibleAdapter::new("https://api.openai.com/v1", "gpt-4.1", "sk-test").is_ok());
        assert!(OpenAiCompatibleAdapter::new("http://127.0.0.1:8080/v1", "gpt-4.1", "sk-test").is_ok());
        assert!(OpenAiCompatibleAdapter::new("http://api.openai.com/v1", "gpt-4.1", "sk-test").is_err());
        assert!(OpenAiCompatibleAdapter::new("https://user:pass@api.openai.com/v1", "gpt-4.1", "sk-test").is_err());
    }
}
