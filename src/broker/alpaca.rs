use crate::broker::{
    AssetSpec, Broker, BrokerError, BrokerFill, DailyOrderStats, LiveQuote, MarketClock, OpenOrder,
    OrderStatusSnapshot, OrderSubmission,
};
use crate::config::ExecutionEnv;
use crate::decimal::FixedDecimal;
use crate::dlp::redact_secrets;
use crate::permission::{
    infer_us_market_session_with_mode, resolve_effective_schedule_mode, MarketSession, ScheduleMode,
};
use crate::risk::{AccountSnapshot, AssetType, OrderIntent, OrderSide, OrderType, PositionSnapshot};
use crate::symbols::{canonicalize_symbol, to_alpaca_symbol};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, RETRY_AFTER};
use reqwest::StatusCode;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::time::Duration;
use tokio::sync::Mutex;
use url::{Host, Url};

pub const ALPACA_PAPER_BASE_URL: &str = "https://paper-api.alpaca.markets";
pub const ALPACA_LIVE_BASE_URL: &str = "https://api.alpaca.markets";
pub const ALPACA_DATA_BASE_URL: &str = "https://data.alpaca.markets";
const MAX_SYNCED_FILL_CACHE: usize = 2000;
const MAX_ORDER_PAGES: usize = 5;
const ORDER_PAGE_LIMIT: usize = 500;
const DEFAULT_MAX_RETRIES: usize = 3;
const DEFAULT_INITIAL_BACKOFF_MS: u64 = 250;
const MAX_BACKOFF_MS: u64 = 5_000;

/// Enforces the 4-lock Live Trading Safety Gate:
/// - Paper mode requires `(ExecutionEnv::Paper, alpaca_paper == true)`.
/// - Live mode requires ALL FOUR simultaneously:
///   1. `execution_env == ExecutionEnv::Live`
///   2. `alpaca_paper == false`
///   3. `allow_live_flag == true` (`--allow-live`)
///   4. `confirm_live_trading == true` (`QUANTVIBE_CONFIRM_LIVE_TRADING=true` or `confirm_live_trading: true`)
///
/// All inconsistent or unlocked combinations fail closed.
pub fn resolve_alpaca_endpoint(
    execution_env: ExecutionEnv,
    alpaca_paper: bool,
    allow_live_flag: bool,
    confirm_live_trading: bool,
) -> Result<(&'static str, bool), BrokerError> {
    match (
        execution_env,
        alpaca_paper,
        allow_live_flag,
        confirm_live_trading,
    ) {
        (ExecutionEnv::Paper, true, _, _) => Ok((ALPACA_PAPER_BASE_URL, false)),
        (ExecutionEnv::Live, false, true, true) => Ok((ALPACA_LIVE_BASE_URL, true)),
        (ExecutionEnv::Live, false, false, _) => Err(BrokerError::LiveSafetyGateBlocked(
            "live execution requires explicit `--allow-live` CLI flag (lock 3 of 4 missing)".into(),
        )),
        (ExecutionEnv::Live, false, true, false) => Err(BrokerError::LiveSafetyGateBlocked(
            "live real-money execution requires explicit confirmation `QUANTVIBE_CONFIRM_LIVE_TRADING=true` or `confirm_live_trading: true` (lock 4 of 4 missing)".into(),
        )),
        (ExecutionEnv::Live, true, _, _) => Err(BrokerError::LiveSafetyGateBlocked(
            "execution_env=live conflicts with alpaca_paper=true (lock 2 of 4 mismatch)".into(),
        )),
        (ExecutionEnv::Paper, false, _, _) => Err(BrokerError::LiveSafetyGateBlocked(
            "alpaca_paper=false conflicts with execution_env=paper (lock 1 of 4 mismatch)".into(),
        )),
    }
}

fn is_strict_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn is_real_alpaca_host(base_url: &str) -> bool {
    Url::parse(base_url).ok().is_some_and(|u| {
        u.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("api.alpaca.markets")
                || h.eq_ignore_ascii_case("paper-api.alpaca.markets")
        })
    })
}

/// Strictly validates Alpaca API key prefix (`PK*` paper vs `AK*` live).
pub fn validate_alpaca_key_prefix(api_key: &str, is_live: bool) -> Result<(), BrokerError> {
    let upper = api_key.trim().to_ascii_uppercase();
    if !is_live && upper.starts_with("AK") {
        return Err(BrokerError::MissingCredentials(
            "refusing live Alpaca key (AK...) in paper mode".into(),
        ));
    }
    if is_live && upper.starts_with("PK") {
        return Err(BrokerError::MissingCredentials(
            "refusing paper Alpaca key (PK...) in live mode".into(),
        ));
    }
    Ok(())
}

/// Resolves and strictly validates the Alpaca API endpoint using `url::Url::parse`.
/// Rejects userinfo (`@`), trailing dots, query/fragment/custom paths, non-443 HTTPS ports,
/// and arbitrary hosts: allows ONLY `https://api.alpaca.markets` in live and ONLY
/// `https://paper-api.alpaca.markets` or strict loopback `http://` in paper.
pub fn resolve_alpaca_endpoint_with_base_override(
    execution_env: ExecutionEnv,
    alpaca_paper: bool,
    allow_live_flag: bool,
    confirm_live_trading: bool,
    base_url_override: Option<&str>,
) -> Result<(String, bool), BrokerError> {
    let (default_endpoint, is_live) = resolve_alpaca_endpoint(
        execution_env,
        alpaca_paper,
        allow_live_flag,
        confirm_live_trading,
    )?;
    let Some(raw) = base_url_override.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((default_endpoint.to_string(), is_live));
    };

    let clean = raw.trim_end_matches('/');
    let parsed = Url::parse(clean).map_err(|e| {
        BrokerError::LiveSafetyGateBlocked(format!(
            "malformed ALPACA_BASE_URL: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "ALPACA_BASE_URL must not embed userinfo credentials (`@`)".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "ALPACA_BASE_URL must not contain query or fragment".into(),
        ));
    }

    let scheme = parsed.scheme().to_ascii_lowercase();
    let Some(host_str) = parsed.host_str() else {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "ALPACA_BASE_URL missing host".into(),
        ));
    };
    let host_lower = host_str.to_ascii_lowercase();
    if host_lower.ends_with('.') {
        return Err(BrokerError::LiveSafetyGateBlocked(
            "ALPACA_BASE_URL host must not end with a trailing dot".into(),
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(BrokerError::LiveSafetyGateBlocked(format!(
            "ALPACA_BASE_URL must not contain a custom path prefix (`{path}`)"
        )));
    }

    let expected_host = if is_live {
        "api.alpaca.markets"
    } else {
        "paper-api.alpaca.markets"
    };

    if scheme == "https" && host_lower == expected_host {
        if let Some(port) = parsed.port() {
            if port != 443 {
                return Err(BrokerError::LiveSafetyGateBlocked(format!(
                    "unexpected port {port} for Alpaca HTTPS endpoint"
                )));
            }
        }
        return Ok((format!("https://{expected_host}"), is_live));
    }

    if !is_live && scheme == "http" && is_strict_loopback(&parsed) {
        return Ok((clean.to_string(), false));
    }

    Err(BrokerError::LiveSafetyGateBlocked(format!(
        "untrusted or mismatched ALPACA_BASE_URL for {} mode (scheme={scheme:?}, host={host_lower:?}; expected https://{expected_host})",
        if is_live { "live" } else { "paper" }
    )))
}

#[derive(Default)]
struct SyncedFillCache {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl SyncedFillCache {
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: String) {
        if self.set.contains(&id) {
            return;
        }
        if self.order.len() >= MAX_SYNCED_FILL_CACHE {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
    }
}

/// Strictly local Alpaca execution broker.
/// Credentials are private fields never exposed to adapters or `QuantVibeClient`.
pub struct AlpacaBroker {
    api_key: String,
    secret_key: String,
    base_url: String,
    is_live: bool,
    http: reqwest::Client,
    synced_fill_ids: Mutex<SyncedFillCache>,
    max_retries: usize,
    initial_backoff_ms: u64,
    schedule_mode: ScheduleMode,
}

impl fmt::Debug for AlpacaBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpacaBroker")
            .field("base_url", &self.base_url)
            .field("is_live", &self.is_live)
            .field("api_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl AlpacaBroker {
    pub fn new(
        api_key: String,
        secret_key: String,
        execution_env: ExecutionEnv,
        alpaca_paper: bool,
        allow_live_flag: bool,
        confirm_live_trading: bool,
    ) -> Result<Self, BrokerError> {
        Self::new_with_base_override(
            api_key,
            secret_key,
            execution_env,
            alpaca_paper,
            allow_live_flag,
            confirm_live_trading,
            None,
        )
    }

    pub fn new_with_base_override(
        api_key: String,
        secret_key: String,
        execution_env: ExecutionEnv,
        alpaca_paper: bool,
        allow_live_flag: bool,
        confirm_live_trading: bool,
        base_url_override: Option<&str>,
    ) -> Result<Self, BrokerError> {
        let (endpoint, is_live) = resolve_alpaca_endpoint_with_base_override(
            execution_env,
            alpaca_paper,
            allow_live_flag,
            confirm_live_trading,
            base_url_override,
        )?;
        Self::new_with_base_url(api_key, secret_key, endpoint, is_live)
    }

    pub fn new_with_base_url(
        api_key: String,
        secret_key: String,
        base_url: String,
        is_live: bool,
    ) -> Result<Self, BrokerError> {
        if api_key.trim().is_empty() || secret_key.trim().is_empty() {
            return Err(BrokerError::MissingCredentials(
                "ALPACA_API_KEY and ALPACA_SECRET_KEY must both be set".into(),
            ));
        }
        validate_alpaca_key_prefix(&api_key, is_live)?;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("quant-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            api_key: api_key.trim().to_string(),
            secret_key: secret_key.trim().to_string(),
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            is_live,
            http,
            synced_fill_ids: Mutex::new(SyncedFillCache::default()),
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff_ms: DEFAULT_INITIAL_BACKOFF_MS,
            schedule_mode: ScheduleMode::Hours23_5,
        })
    }

    pub fn with_schedule_mode(mut self, mode: ScheduleMode) -> Self {
        self.schedule_mode = mode;
        self
    }

    pub fn with_retry_config(mut self, max_retries: usize, initial_backoff_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.initial_backoff_ms = initial_backoff_ms;
        self
    }

    pub fn is_live(&self) -> bool {
        self.is_live
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Resolves the Alpaca Market Data base URL without opening an arbitrary-host SSRF surface:
    /// real Alpaca hosts map strictly to `https://data.alpaca.markets`, while loopback test mocks
    /// resolve to `self.base_url`.
    fn data_base_url(&self) -> Option<&str> {
        if is_real_alpaca_host(&self.base_url) {
            Some(ALPACA_DATA_BASE_URL)
        } else if Url::parse(&self.base_url).ok().is_some_and(|u| is_strict_loopback(&u)) {
            Some(&self.base_url)
        } else {
            None
        }
    }

    fn auth_headers(&self) -> Result<HeaderMap, BrokerError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut key_val = HeaderValue::from_str(&self.api_key)
            .map_err(|e| BrokerError::MissingCredentials(e.to_string()))?;
        key_val.set_sensitive(true);
        headers.insert(HeaderName::from_static("apca-api-key-id"), key_val);

        let mut sec_val = HeaderValue::from_str(&self.secret_key)
            .map_err(|e| BrokerError::MissingCredentials(e.to_string()))?;
        sec_val.set_sensitive(true);
        headers.insert(HeaderName::from_static("apca-api-secret-key"), sec_val);
        Ok(headers)
    }

    fn redact_body(&self, body: &str) -> String {
        redact_secrets(body, &[&self.api_key, &self.secret_key])
    }

    fn retry_backoff(&self, attempt: usize, retry_after_header: Option<&HeaderValue>) -> Duration {
        if let Some(hdr) = retry_after_header.and_then(|v| v.to_str().ok()) {
            if let Ok(secs) = hdr.trim().parse::<u64>() {
                return Duration::from_millis((secs * 1000).min(MAX_BACKOFF_MS));
            }
        }
        let ms = self
            .initial_backoff_ms
            .saturating_mul(1u64 << attempt.min(6))
            .min(MAX_BACKOFF_MS);
        Duration::from_millis(ms)
    }

    /// Idempotent GET with exponential backoff on HTTP 429/5xx and transient transport errors.
    async fn get_json<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T, BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let attempts = self.max_retries + 1;
        for attempt in 0..attempts {
            let headers = self.auth_headers()?;
            match self.http.get(&url).headers(headers).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let retry_after = resp.headers().get(RETRY_AFTER).cloned();
                    let body = resp.text().await.unwrap_or_default();
                    if status.is_success() {
                        return Ok(serde_json::from_str(&body)?);
                    }
                    let should_retry = attempt + 1 < attempts
                        && (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error());
                    if should_retry {
                        tokio::time::sleep(self.retry_backoff(attempt, retry_after.as_ref())).await;
                        continue;
                    }
                    return Err(BrokerError::HttpStatus {
                        status: status.as_u16(),
                        body: self.redact_body(&body),
                    });
                }
                Err(err) => {
                    if attempt + 1 < attempts {
                        tokio::time::sleep(self.retry_backoff(attempt, None)).await;
                        continue;
                    }
                    return Err(BrokerError::Transport(err.without_url()));
                }
            }
        }
        unreachable!("retry loop always returns")
    }

    async fn post_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        payload: &B,
    ) -> Result<T, BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers()?)
            .json(payload)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(BrokerError::HttpStatus {
                status: status.as_u16(),
                body: self.redact_body(&body),
            });
        }
        Ok(serde_json::from_str(&body)?)
    }

    async fn delete_request(&self, path: &str) -> Result<(), BrokerError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .delete(&url)
            .headers(self.auth_headers()?)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(BrokerError::HttpStatus {
                status: status.as_u16(),
                body: self.redact_body(&body),
            });
        }
        Ok(())
    }

    pub async fn get_order(&self, order_id: &str) -> Result<AlpacaOrderResponse, BrokerError> {
        self.get_json(&format!("/v2/orders/{}", encode_path_segment(order_id)))
            .await
    }

    pub async fn get_order_by_client_order_id(
        &self,
        client_order_id: &str,
    ) -> Result<AlpacaOrderResponse, BrokerError> {
        self.get_json(&format!(
            "/v2/orders:by_client_order_id?client_order_id={}",
            encode_path_segment(client_order_id)
        ))
        .await
    }

    fn verify_account_health(&self, acct: &AlpacaAccountResponse) -> Result<(), BrokerError> {
        let status_upper = acct.status.trim().to_ascii_uppercase();
        if status_upper != "ACTIVE" {
            return Err(BrokerError::AccountUnhealthy(format!(
                "Alpaca account status is `{}` (must be ACTIVE)",
                acct.status
            )));
        }
        if acct.account_blocked
            || acct.trading_blocked
            || acct.transfers_blocked
            || acct.trade_suspended_by_user
        {
            return Err(BrokerError::AccountUnhealthy(format!(
                "Alpaca account blocked/suspended (account_blocked={}, trading_blocked={}, transfers_blocked={}, trade_suspended_by_user={})",
                acct.account_blocked,
                acct.trading_blocked,
                acct.transfers_blocked,
                acct.trade_suspended_by_user
            )));
        }

        let acct_num = acct.account_number.trim().to_ascii_uppercase();
        let real_host = is_real_alpaca_host(&self.base_url);
        if self.is_live {
            if acct_num.starts_with("PA") {
                return Err(BrokerError::AccountUnhealthy(
                    "live Alpaca broker received a paper account_number (`PA*`); aborting fail-closed"
                        .into(),
                ));
            }
            if real_host && acct_num.is_empty() {
                return Err(BrokerError::AccountUnhealthy(
                    "live Alpaca /v2/account response missing account_number".into(),
                ));
            }
        } else {
            if !acct_num.is_empty() && !acct_num.starts_with("PA") {
                return Err(BrokerError::AccountUnhealthy(format!(
                    "paper Alpaca broker received non-paper account_number `{acct_num}` (expected `PA*`)"
                )));
            }
            if real_host && acct_num.is_empty() {
                return Err(BrokerError::AccountUnhealthy(
                    "paper Alpaca /v2/account response missing `PA*` account_number".into(),
                ));
            }
        }
        Ok(())
    }

    async fn fetch_paginated_orders(
        &self,
        status: &str,
        after: Option<&str>,
    ) -> Result<Vec<AlpacaOrderResponse>, BrokerError> {
        let mut all = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut until: Option<String> = None;

        for _page in 0..MAX_ORDER_PAGES {
            let mut path = format!(
                "/v2/orders?status={status}&limit={ORDER_PAGE_LIMIT}&direction=desc"
            );
            if let Some(a) = after.filter(|s| !s.trim().is_empty()) {
                path.push_str(&format!("&after={}", encode_path_segment(a)));
            }
            if let Some(ref u) = until {
                path.push_str(&format!("&until={}", encode_path_segment(u)));
            }
            let batch: Vec<AlpacaOrderResponse> = self.get_json(&path).await?;
            let batch_len = batch.len();
            let mut last_ts: Option<String> = None;
            let mut new_in_page = 0usize;

            for o in batch {
                let ts = o.created_at.clone().or_else(|| o.submitted_at.clone());
                if let Some(t) = ts {
                    last_ts = Some(t);
                }
                if seen_ids.insert(o.id.clone()) {
                    all.push(o);
                    new_in_page += 1;
                }
            }
            if batch_len < ORDER_PAGE_LIMIT || new_in_page == 0 {
                break;
            }
            let Some(next_until) = last_ts else {
                break;
            };
            if until.as_deref() == Some(next_until.as_str()) {
                break;
            }
            until = Some(next_until);
        }
        Ok(all)
    }

    async fn fetch_fill_activities_fallback(
        &self,
        known_order_ids: &HashSet<String>,
        synced_guard: &SyncedFillCache,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        #[derive(Debug, Deserialize)]
        struct AlpacaFillActivity {
            #[serde(default)]
            id: String,
            #[serde(default)]
            order_id: String,
            #[serde(default)]
            symbol: String,
            #[serde(default)]
            side: String,
            #[serde(default)]
            qty: String,
            #[serde(default)]
            price: String,
            #[serde(default)]
            transaction_time: String,
        }

        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_activity_ids: HashSet<String> = HashSet::new();
        const MAX_ACTIVITY_PAGES: usize = 3;
        const ACTIVITY_PAGE_SIZE: usize = 100;

        for _ in 0..MAX_ACTIVITY_PAGES {
            let mut path = format!(
                "/v2/account/activities/FILL?direction=desc&page_size={ACTIVITY_PAGE_SIZE}"
            );
            if let Some(ref token) = page_token {
                path.push_str(&format!("&page_token={}", encode_path_segment(token)));
            }
            let batch: Vec<AlpacaFillActivity> = match self.get_json(&path).await {
                Ok(b) => b,
                Err(_) => break,
            };
            let batch_len = batch.len();
            let mut last_id: Option<String> = None;
            let mut new_in_page = 0usize;

            for act in batch {
                let act_id = act.id.trim().to_string();
                if act_id.is_empty() || !seen_activity_ids.insert(act_id.clone()) {
                    continue;
                }
                last_id = Some(act_id.clone());
                new_in_page += 1;

                let ord_id = act.order_id.trim();
                if !ord_id.is_empty() && known_order_ids.contains(ord_id) {
                    continue;
                }
                // Always key FILL activity records by unique activity ID (`alpaca-act-{act_id}`)
                // so multiple partial fills sharing the same `order_id` never collide or drop!
                let client_fill_id = format!("alpaca-act-{act_id}");
                if synced_guard.contains(&client_fill_id) {
                    continue;
                }
                let symbol = canonicalize_symbol(&act.symbol);
                if symbol.is_empty() {
                    continue;
                }
                let Some(side) = parse_alpaca_side(&act.side) else {
                    continue;
                };
                let Ok(quantity) = parse_alpaca_decimal("activity.qty", &act.qty) else {
                    continue;
                };
                let Ok(fill_price) = parse_alpaca_decimal("activity.price", &act.price) else {
                    continue;
                };
                if !quantity.is_positive() || !fill_price.is_positive() {
                    continue;
                }
                let asset_type = if parse_occ_option_symbol_full(&symbol).is_some() {
                    AssetType::Option
                } else {
                    AssetType::Equity
                };
                let Ok(notional) = quantity
                    .checked_mul(fill_price)
                    .and_then(|v| v.checked_mul(asset_type.contract_multiplier()))
                else {
                    continue;
                };
                let (option_type, strike, expiration) = resolve_option_metadata(&symbol, asset_type);
                let executed_at_utc = if act.transaction_time.trim().is_empty() {
                    Utc::now().to_rfc3339()
                } else {
                    act.transaction_time.trim().to_string()
                };
                out.push(BrokerFill {
                    client_fill_id,
                    broker_order_ref: if ord_id.is_empty() {
                        act_id
                    } else {
                        ord_id.to_string()
                    },
                    symbol: symbol.clone(),
                    asset_type,
                    side,
                    order_type: OrderType::Limit,
                    quantity,
                    fill_price,
                    notional,
                    fee: FixedDecimal::ZERO,
                    realized_pnl: FixedDecimal::ZERO,
                    option_type,
                    strike,
                    expiration,
                    executed_at_utc,
                    rationale: format!(
                        "Synced Alpaca FILL activity: {} {} @ {}",
                        side.as_wire_str(),
                        symbol,
                        fill_price
                    ),
                });
            }
            if batch_len < ACTIVITY_PAGE_SIZE || new_in_page == 0 {
                break;
            }
            if page_token == last_id {
                break;
            }
            page_token = last_id;
        }
        Ok(out)
    }
}

/// Checks whether a broker order's `client_order_id` belongs to this `quant-agent` instance:
/// - Always matches the current deterministic agent-scoped prefix `qv-{sha256(agent_id)[..8]}-*`.
/// - Also matches legacy `quant-agent` v0 auto-generated prefixes (`ord-<uuid>`,
///   `det-<ticker>-<8hex>`, `quantvibe-*`) so fills placed before the prefix upgrade still sync.
/// - Strictly rejects foreign/manual user orders (`manual-*`, arbitrary strings, empty IDs)
///   and other agents' `qv-<different8hex>-*` prefixes.
pub fn is_agent_owned_client_order_id(client_order_id: &str, agent_prefix: &str) -> bool {
    let cid = client_order_id.trim();
    if cid.is_empty() {
        return false;
    }
    if cid.starts_with(agent_prefix) {
        return true;
    }
    // Reject any `qv-<8hex>-` ID belonging to a different agent!
    if let Some(after_qv) = cid.strip_prefix("qv-") {
        if after_qv.len() >= 9
            && after_qv.as_bytes()[8] == b'-'
            && after_qv[..8].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return false;
        }
    }
    // Legacy `quant-agent` LLM format: `ord-<36-char-uuid>`
    if let Some(rest) = cid.strip_prefix("ord-") {
        if uuid::Uuid::parse_str(rest).is_ok() {
            return true;
        }
    }
    // Legacy `quant-agent` deterministic format: `det-<ticker>-<8hex>`
    if let Some(rest) = cid.strip_prefix("det-") {
        if let Some((sym_part, hex_part)) = rest.rsplit_once('-') {
            if !sym_part.is_empty()
                && hex_part.len() == 8
                && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return true;
            }
        }
    }
    // Legacy QuantVibe auto-trader format: `quantvibe-*`
    cid.starts_with("quantvibe-")
}

/// Sorts fills chronologically (oldest first) and computes exact fixed-point `realized_pnl`
/// for closing fills (selling long or covering short, including 100x option multipliers)
/// whenever the broker omitted `realized_pnl` (`0`).
pub fn compute_chronological_realized_pnl(fills: &mut [BrokerFill]) {
    fills.sort_by(|a, b| {
        a.executed_at_utc
            .cmp(&b.executed_at_utc)
            .then_with(|| a.client_fill_id.cmp(&b.client_fill_id))
    });

    // Per canonical symbol: (signed_qty, weighted_avg_cost)
    let mut positions: BTreeMap<String, (FixedDecimal, FixedDecimal)> = BTreeMap::new();

    for fill in fills.iter_mut() {
        let sym = canonicalize_symbol(&fill.symbol);
        let mult = fill.asset_type.contract_multiplier();
        let (cur_qty, cur_avg) = positions
            .get(&sym)
            .copied()
            .unwrap_or((FixedDecimal::ZERO, FixedDecimal::ZERO));

        match fill.side {
            OrderSide::Buy => {
                if cur_qty.is_negative() {
                    let abs_short = cur_qty.abs().unwrap_or(FixedDecimal::ZERO);
                    let cover_qty = fill.quantity.min(abs_short);
                    if fill.realized_pnl.is_zero() && cover_qty.is_positive() && cur_avg.is_positive() {
                        if let Ok(pnl) = cur_avg
                            .checked_sub(fill.fill_price)
                            .and_then(|diff| diff.checked_mul(cover_qty))
                            .and_then(|v| v.checked_mul(mult))
                        {
                            fill.realized_pnl = pnl;
                        }
                    }
                    let new_qty = cur_qty.checked_add(fill.quantity).unwrap_or(FixedDecimal::ZERO);
                    let new_avg = if new_qty.is_positive() {
                        fill.fill_price
                    } else if new_qty.is_zero() {
                        FixedDecimal::ZERO
                    } else {
                        cur_avg
                    };
                    positions.insert(sym, (new_qty, new_avg));
                } else {
                    let new_qty = cur_qty.checked_add(fill.quantity).unwrap_or(fill.quantity);
                    let new_avg = if cur_qty.is_zero() {
                        fill.fill_price
                    } else if new_qty.is_positive() {
                        cur_qty
                            .checked_mul(cur_avg)
                            .and_then(|a| {
                                fill.quantity
                                    .checked_mul(fill.fill_price)
                                    .and_then(|b| a.checked_add(b))
                            })
                            .and_then(|tot| tot.checked_div(new_qty))
                            .unwrap_or(fill.fill_price)
                    } else {
                        FixedDecimal::ZERO
                    };
                    positions.insert(sym, (new_qty, new_avg));
                }
            }
            OrderSide::Sell => {
                if cur_qty.is_positive() {
                    let close_qty = fill.quantity.min(cur_qty);
                    if fill.realized_pnl.is_zero() && close_qty.is_positive() && cur_avg.is_positive() {
                        if let Ok(pnl) = fill
                            .fill_price
                            .checked_sub(cur_avg)
                            .and_then(|diff| diff.checked_mul(close_qty))
                            .and_then(|v| v.checked_mul(mult))
                        {
                            fill.realized_pnl = pnl;
                        }
                    }
                    let new_qty = cur_qty.checked_sub(fill.quantity).unwrap_or(FixedDecimal::ZERO);
                    let new_avg = if new_qty.is_negative() {
                        fill.fill_price
                    } else if new_qty.is_zero() {
                        FixedDecimal::ZERO
                    } else {
                        cur_avg
                    };
                    positions.insert(sym, (new_qty, new_avg));
                } else {
                    let abs_short = cur_qty.abs().unwrap_or(FixedDecimal::ZERO);
                    let new_abs = abs_short.checked_add(fill.quantity).unwrap_or(fill.quantity);
                    let new_avg = if abs_short.is_zero() {
                        fill.fill_price
                    } else if new_abs.is_positive() {
                        abs_short
                            .checked_mul(cur_avg)
                            .and_then(|a| {
                                fill.quantity
                                    .checked_mul(fill.fill_price)
                                    .and_then(|b| a.checked_add(b))
                            })
                            .and_then(|tot| tot.checked_div(new_abs))
                            .unwrap_or(fill.fill_price)
                    } else {
                        FixedDecimal::ZERO
                    };
                    let new_qty = new_abs.neg().unwrap_or(FixedDecimal::ZERO);
                    positions.insert(sym, (new_qty, new_avg));
                }
            }
        }
    }
}

fn encode_path_segment(raw: &str) -> String {
    raw.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn default_true() -> bool {
    true
}

fn default_usd() -> String {
    "USD".to_string()
}

#[derive(Debug, Deserialize)]
struct AlpacaAccountResponse {
    #[serde(default)]
    account_number: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    equity: String,
    #[serde(default)]
    cash: String,
    #[serde(default)]
    buying_power: String,
    #[serde(default)]
    non_marginable_buying_power: Option<String>,
    #[serde(default)]
    last_equity: String,
    #[serde(default)]
    trading_blocked: bool,
    #[serde(default)]
    account_blocked: bool,
    #[serde(default)]
    transfers_blocked: bool,
    #[serde(default)]
    trade_suspended_by_user: bool,
    #[serde(default = "default_true")]
    shorting_enabled: bool,
    #[serde(default)]
    pattern_day_trader: bool,
    #[serde(default)]
    daytrade_count: u32,
    #[serde(default)]
    options_trading_level: Option<u8>,
    #[serde(default)]
    multiplier: Option<String>,
    #[serde(default = "default_usd")]
    currency: String,
}

#[derive(Debug, Deserialize)]
struct AlpacaPositionResponse {
    symbol: String,
    #[serde(default)]
    asset_class: String,
    #[serde(default)]
    qty: String,
    #[serde(default)]
    avg_entry_price: String,
    #[serde(default)]
    current_price: String,
    #[serde(default)]
    market_value: String,
    #[serde(default)]
    unrealized_pl: String,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
struct AlpacaClockResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    timestamp: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    is_open: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    next_open: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    next_close: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    session_phase: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    can_trade_equities: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    can_trade_options: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    is_extended_hours: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    schedule_mode: String,
}

#[derive(Debug, Deserialize)]
struct AlpacaAssetResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    symbol: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    status: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tradable: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    marginable: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    shortable: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    easy_to_borrow: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    fractionable: bool,
    #[serde(default, alias = "class", deserialize_with = "deserialize_null_default")]
    asset_class: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default)]
    overnight_tradable: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    attributes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct AlpacaTakeProfitRequest {
    limit_price: String,
}

#[derive(Debug, Serialize)]
struct AlpacaStopLossRequest {
    stop_price: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_price: Option<String>,
}

#[derive(Debug, Serialize)]
struct AlpacaOrderRequest {
    symbol: String,
    qty: String,
    side: &'static str,
    #[serde(rename = "type")]
    order_type: &'static str,
    time_in_force: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    order_class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_price: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_price: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    take_profit: Option<AlpacaTakeProfitRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_loss: Option<AlpacaStopLossRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extended_hours: Option<bool>,
    client_order_id: String,
}

#[derive(Debug, Deserialize)]
pub struct AlpacaOrderResponse {
    pub id: String,
    #[serde(default)]
    pub client_order_id: String,
    #[serde(default)]
    pub symbol: String,
    #[serde(default)]
    pub asset_class: String,
    #[serde(default)]
    pub side: String,
    #[serde(default, rename = "type")]
    pub order_type: String,
    #[serde(default)]
    pub order_class: Option<String>,
    #[serde(default)]
    pub time_in_force: Option<String>,
    #[serde(default)]
    pub qty: Option<String>,
    #[serde(default)]
    pub notional: Option<String>,
    #[serde(default)]
    pub limit_price: Option<String>,
    #[serde(default)]
    pub stop_price: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub filled_qty: String,
    #[serde(default)]
    pub filled_avg_price: Option<String>,
    #[serde(default)]
    pub filled_at: Option<String>,
    #[serde(default)]
    pub submitted_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Fail-closed Alpaca decimal parser (P1-6): supports scientific notation via `FixedDecimal::from_str_rounded`,
/// rejects corrupt non-empty values instead of silently returning `0`.
pub fn parse_alpaca_decimal(field: &str, raw: &str) -> Result<FixedDecimal, BrokerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(FixedDecimal::ZERO);
    }
    FixedDecimal::from_str_rounded(trimmed).map_err(|e| {
        BrokerError::OrderRejected(format!(
            "invalid Alpaca decimal for `{field}` (`{trimmed}`): {e}"
        ))
    })
}

fn parse_optional_decimal(
    field: &str,
    raw: Option<&str>,
) -> Result<Option<FixedDecimal>, BrokerError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Ok(Some(parse_alpaca_decimal(field, s)?)),
    }
}

fn parse_optional_positive_decimal(
    field: &str,
    raw: Option<&str>,
) -> Result<Option<FixedDecimal>, BrokerError> {
    Ok(parse_optional_decimal(field, raw)?.filter(|d| d.is_positive()))
}

fn parse_alpaca_asset_type(asset_class: &str) -> AssetType {
    if asset_class.trim().eq_ignore_ascii_case("us_option") {
        AssetType::Option
    } else {
        AssetType::Equity
    }
}

fn parse_alpaca_side(side: &str) -> Option<OrderSide> {
    match side.trim().to_ascii_lowercase().as_str() {
        "buy" => Some(OrderSide::Buy),
        "sell" => Some(OrderSide::Sell),
        _ => None,
    }
}

fn parse_alpaca_order_type(order_type: &str) -> OrderType {
    match order_type.trim().to_ascii_lowercase().as_str() {
        "limit" => OrderType::Limit,
        "stop_limit" => OrderType::StopLimit,
        "market" => OrderType::Market,
        "stop" => OrderType::Stop,
        _ => OrderType::Limit,
    }
}

fn resolve_option_metadata(
    symbol: &str,
    asset_type: AssetType,
) -> (Option<String>, Option<FixedDecimal>, Option<String>) {
    if asset_type != AssetType::Option {
        return (None, None, None);
    }
    match parse_occ_option_symbol(symbol) {
        Some((ot, st, exp)) => (Some(ot), Some(st), Some(exp)),
        None => (None, None, None),
    }
}

/// Parses an OCC option symbol (e.g. `NVDA260619C00150000`) into
/// `(underlying_root, option_type, strike, expiration_yyyy_mm_dd)`.
pub fn parse_occ_option_symbol_full(
    symbol: &str,
) -> Option<(String, String, FixedDecimal, String)> {
    let trimmed = symbol.trim().to_ascii_uppercase();
    if trimmed.len() < 16 {
        return None;
    }
    let suffix_start = trimmed.len() - 15;
    let root = &trimmed[..suffix_start];
    if root.is_empty() || root.len() > 6 || !root.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let suffix = &trimmed[suffix_start..];
    let yy = &suffix[0..2];
    let mm = &suffix[2..4];
    let dd = &suffix[4..6];
    let cp = &suffix[6..7];
    let strike_raw = &suffix[7..15];

    if !yy.bytes().all(|b| b.is_ascii_digit())
        || !mm.bytes().all(|b| b.is_ascii_digit())
        || !dd.bytes().all(|b| b.is_ascii_digit())
        || !strike_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let month: u32 = mm.parse().ok()?;
    let day: u32 = dd.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let option_type = match cp {
        "C" => "CALL".to_string(),
        "P" => "PUT".to_string(),
        _ => return None,
    };
    let strike_millis: i128 = strike_raw.parse().ok()?;
    // OCC encodes strike * 1000 -> nanos = strike_millis * 1_000_000
    let strike = FixedDecimal::from_scaled_nanos(strike_millis.checked_mul(1_000_000)?);
    if !strike.is_positive() {
        return None;
    }
    let expiration = format!("20{yy}-{mm}-{dd}");
    Some((root.to_string(), option_type, strike, expiration))
}

/// Parses an OCC option symbol (e.g. `NVDA260619C00150000`) into
/// `(option_type, strike, expiration_yyyy_mm_dd)`.
pub fn parse_occ_option_symbol(symbol: &str) -> Option<(String, FixedDecimal, String)> {
    parse_occ_option_symbol_full(symbol).map(|(_, ot, st, exp)| (ot, st, exp))
}

#[async_trait]
impl Broker for AlpacaBroker {
    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
        let acct: AlpacaAccountResponse = self.get_json("/v2/account").await?;
        self.verify_account_health(&acct)?;
        let raw_positions: Vec<AlpacaPositionResponse> = self.get_json("/v2/positions").await?;

        let equity_nav = parse_alpaca_decimal("account.equity", &acct.equity)?;
        let cash = parse_alpaca_decimal("account.cash", &acct.cash)?;
        let buying_power = parse_alpaca_decimal("account.buying_power", &acct.buying_power)?;
        let last_equity = parse_alpaca_decimal("account.last_equity", &acct.last_equity)?;
        let non_marginable_buying_power = parse_optional_decimal(
            "account.non_marginable_buying_power",
            acct.non_marginable_buying_power.as_deref(),
        )?;
        let multiplier = parse_optional_decimal("account.multiplier", acct.multiplier.as_deref())?;

        let mut unrealized_pnl = FixedDecimal::ZERO;
        let mut positions = Vec::with_capacity(raw_positions.len());

        for p in raw_positions {
            let asset_type = if p.asset_class.eq_ignore_ascii_case("us_option") {
                AssetType::Option
            } else {
                AssetType::Equity
            };
            let symbol_up = canonicalize_symbol(&p.symbol);
            let (option_type, strike, expiration) = resolve_option_metadata(&symbol_up, asset_type);
            let upl = parse_alpaca_decimal("position.unrealized_pl", &p.unrealized_pl)?;
            unrealized_pnl = unrealized_pnl.checked_add(upl).unwrap_or(unrealized_pnl);
            positions.push(PositionSnapshot {
                symbol: symbol_up,
                asset_type,
                quantity: parse_alpaca_decimal("position.qty", &p.qty)?,
                avg_cost: parse_alpaca_decimal("position.avg_entry_price", &p.avg_entry_price)?,
                mark_price: parse_alpaca_decimal("position.current_price", &p.current_price)?,
                market_value: parse_alpaca_decimal("position.market_value", &p.market_value)?,
                unrealized_pnl: upl,
                option_type,
                strike,
                expiration,
            });
        }

        let roi_pct = if last_equity.is_positive() {
            equity_nav
                .checked_sub(last_equity)
                .and_then(|d| FixedDecimal::pct_points(d, last_equity))
                .unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };

        // P0-11: Compute real daily drawdown_pct (non-negative percentage points when equity < last_equity)
        let drawdown_pct = if last_equity.is_positive() && equity_nav < last_equity {
            last_equity
                .checked_sub(equity_nav)
                .and_then(|loss| FixedDecimal::pct_points(loss, last_equity))
                .unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };

        Ok(AccountSnapshot {
            as_of_utc: Utc::now().to_rfc3339(),
            equity_nav,
            cash,
            buying_power,
            realized_pnl: FixedDecimal::ZERO,
            unrealized_pnl,
            roi_pct,
            drawdown_pct,
            positions,
            account_number: (!acct.account_number.trim().is_empty())
                .then(|| acct.account_number.trim().to_string()),
            account_status: acct.status.trim().to_ascii_uppercase(),
            last_equity,
            non_marginable_buying_power,
            trading_blocked: acct.trading_blocked,
            account_blocked: acct.account_blocked,
            transfers_blocked: acct.transfers_blocked,
            trade_suspended_by_user: acct.trade_suspended_by_user,
            shorting_enabled: acct.shorting_enabled,
            pattern_day_trader: acct.pattern_day_trader,
            daytrade_count: acct.daytrade_count,
            options_trading_level: acct.options_trading_level,
            multiplier,
            currency: if acct.currency.trim().is_empty() {
                "USD".to_string()
            } else {
                acct.currency.trim().to_ascii_uppercase()
            },
        })
    }

    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
        let raw_orders = self.fetch_paginated_orders("open", None).await?;
        let mut out = Vec::with_capacity(raw_orders.len());
        for o in raw_orders {
            let symbol = canonicalize_symbol(&o.symbol);
            if symbol.is_empty() {
                continue;
            }
            let Some(side) = parse_alpaca_side(&o.side) else {
                continue;
            };
            let asset_type = parse_alpaca_asset_type(&o.asset_class);
            let order_type = parse_alpaca_order_type(&o.order_type);
            let quantity =
                parse_optional_positive_decimal("order.qty", o.qty.as_deref())?.unwrap_or(FixedDecimal::ZERO);
            let notional = parse_optional_positive_decimal("order.notional", o.notional.as_deref())?;
            let filled_quantity = parse_alpaca_decimal("order.filled_qty", &o.filled_qty)?;
            let remaining_quantity = quantity
                .checked_sub(filled_quantity)
                .unwrap_or(FixedDecimal::ZERO)
                .max(FixedDecimal::ZERO);
            out.push(OpenOrder {
                broker_order_ref: o.id,
                client_order_id: o.client_order_id,
                symbol,
                asset_type,
                side,
                order_type,
                quantity,
                filled_quantity,
                remaining_quantity,
                notional,
                limit_price: parse_optional_positive_decimal(
                    "order.limit_price",
                    o.limit_price.as_deref(),
                )?,
                stop_price: parse_optional_positive_decimal(
                    "order.stop_price",
                    o.stop_price.as_deref(),
                )?,
                status: o.status,
                order_class: o.order_class.filter(|s| !s.trim().is_empty()),
                time_in_force: o.time_in_force.filter(|s| !s.trim().is_empty()),
                submitted_at_utc: o
                    .submitted_at
                    .or(o.created_at)
                    .filter(|s| !s.trim().is_empty()),
                parent_order_id: None,
            });
        }
        Ok(out)
    }

    async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
        let clean = broker_order_ref.trim();
        if clean.is_empty() {
            return Ok(());
        }
        self.delete_request(&format!("/v2/orders/{}", encode_path_segment(clean)))
            .await
    }

    async fn get_order_status(
        &self,
        broker_order_ref: &str,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        let o = self.get_order(broker_order_ref).await?;
        let quantity = parse_optional_positive_decimal("order.qty", o.qty.as_deref())?
            .unwrap_or(FixedDecimal::ZERO);
        let filled_quantity = parse_alpaca_decimal("order.filled_qty", &o.filled_qty)?;
        let filled_avg_price = parse_optional_positive_decimal(
            "order.filled_avg_price",
            o.filled_avg_price.as_deref(),
        )?;
        Ok(OrderStatusSnapshot {
            broker_order_ref: o.id,
            client_order_id: o.client_order_id,
            symbol: canonicalize_symbol(&o.symbol),
            status: o.status,
            quantity,
            filled_quantity,
            filled_avg_price,
            filled_at_utc: o.filled_at.filter(|s| !s.trim().is_empty()),
        })
    }

    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
        let raw: AlpacaClockResponse = self.get_json("/v2/clock").await?;
        let now_fallback = Utc::now();
        let ts_str = if raw.timestamp.trim().is_empty() {
            now_fallback.to_rfc3339()
        } else {
            raw.timestamp
        };
        let clock_dt = chrono::DateTime::parse_from_rfc3339(ts_str.trim())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(now_fallback);
        let raw_clock = MarketClock {
            timestamp_utc: ts_str.clone(),
            is_open: raw.is_open,
            next_open_utc: raw.next_open.clone(),
            next_close_utc: raw.next_close.clone(),
            session_phase: raw.session_phase,
            can_trade_equities: raw.can_trade_equities,
            can_trade_options: raw.can_trade_options,
            is_extended_hours: raw.is_extended_hours,
            schedule_mode: raw.schedule_mode,
        };
        let effective_mode = resolve_effective_schedule_mode(self.schedule_mode, Some(&raw_clock));
        let session = infer_us_market_session_with_mode(clock_dt, Some(&raw_clock), effective_mode);
        Ok(MarketClock {
            timestamp_utc: ts_str,
            is_open: raw.is_open || session == MarketSession::Regular,
            next_open_utc: raw.next_open,
            next_close_utc: raw.next_close,
            session_phase: session.as_phase_str().to_string(),
            can_trade_equities: session.can_trade_equities(),
            can_trade_options: session.can_trade_options(),
            is_extended_hours: session.is_extended_hours(),
            schedule_mode: effective_mode.as_str().to_string(),
        })
    }

    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
        let clean = to_alpaca_symbol(symbol);
        // For OCC option symbols, check underlying equity spec via /v2/assets/{root}
        let lookup_sym = parse_occ_option_symbol_full(&clean)
            .map(|(root, _, _, _)| to_alpaca_symbol(&root))
            .unwrap_or_else(|| clean.clone());
        let raw: AlpacaAssetResponse = self
            .get_json(&format!("/v2/assets/{}", encode_path_segment(&lookup_sym)))
            .await?;
        let canonical_sym = if raw.symbol.trim().is_empty() {
            canonicalize_symbol(&lookup_sym)
        } else {
            canonicalize_symbol(&raw.symbol)
        };
        let is_option = raw.asset_class.trim().eq_ignore_ascii_case("us_option")
            || parse_occ_option_symbol_full(&canonical_sym).is_some();
        let has_overnight_halted = raw
            .attributes
            .iter()
            .any(|a| a.trim().eq_ignore_ascii_case("overnight_halted"));
        let has_overnight_attr = raw.attributes.iter().any(|a| {
            let low = a.trim().to_ascii_lowercase();
            low == "overnight_tradable" || low == "24_5" || low == "overnight"
        });
        let overnight_tradable = if is_option || !raw.tradable || has_overnight_halted {
            false
        } else {
            match raw.overnight_tradable {
                Some(explicit) => explicit,
                None => has_overnight_attr,
            }
        };
        Ok(AssetSpec {
            symbol: canonical_sym,
            status: raw.status,
            tradable: raw.tradable,
            marginable: raw.marginable,
            shortable: raw.shortable,
            easy_to_borrow: raw.easy_to_borrow,
            fractionable: raw.fractionable,
            asset_class: raw.asset_class,
            name: raw.name,
            overnight_tradable,
        })
    }

    async fn get_daily_order_stats(
        &self,
        session_start_utc: &str,
    ) -> Result<DailyOrderStats, BrokerError> {
        let raw_orders = self
            .fetch_paginated_orders("all", Some(session_start_utc))
            .await?;
        let mut orders_submitted_today = 0usize;
        let mut gross_notional_today_usd = FixedDecimal::ZERO;
        for o in raw_orders {
            let st = o.status.trim().to_ascii_lowercase();
            if matches!(st.as_str(), "rejected" | "suspended") {
                continue;
            }
            orders_submitted_today += 1;
            let asset_type = parse_alpaca_asset_type(&o.asset_class);
            let mult = asset_type.contract_multiplier();
            let filled_q = parse_alpaca_decimal("order.filled_qty", &o.filled_qty)
                .unwrap_or(FixedDecimal::ZERO);
            let ord_notional = if filled_q.is_positive() {
                parse_optional_positive_decimal("order.filled_avg_price", o.filled_avg_price.as_deref())
                    .ok()
                    .flatten()
                    .and_then(|px| filled_q.checked_mul(px).and_then(|v| v.checked_mul(mult)).ok())
            } else {
                parse_optional_positive_decimal("order.notional", o.notional.as_deref())
                    .ok()
                    .flatten()
                    .or_else(|| {
                        let qty = parse_optional_positive_decimal("order.qty", o.qty.as_deref())
                            .ok()
                            .flatten()?;
                        let px = parse_optional_positive_decimal(
                            "order.limit_price",
                            o.limit_price.as_deref(),
                        )
                        .ok()
                        .flatten()?;
                        qty.checked_mul(px).and_then(|v| v.checked_mul(mult)).ok()
                    })
            };
            if let Some(n) = ord_notional.filter(|n| n.is_positive()) {
                gross_notional_today_usd = gross_notional_today_usd
                    .checked_add(n)
                    .unwrap_or(gross_notional_today_usd);
            }
        }
        Ok(DailyOrderStats {
            orders_submitted_today,
            gross_notional_today_usd,
        })
    }

    async fn list_recent_fills(
        &self,
        agent_order_prefix: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        let raw_orders = self.fetch_paginated_orders("closed", None).await?;
        let synced_guard = self.synced_fill_ids.lock().await;
        let mut fills = Vec::new();
        for o in raw_orders {
            let order_id = o.id.trim();
            if order_id.is_empty() {
                continue;
            }
            // P1-1: Never upload foreign/manual historical trades when agent prefix is supplied!
            // Recognizes current agent-scoped `qv-{hash8}-*` plus legacy quant-agent v0
            // `ord-<uuid>` / `det-<sym>-<hex>` / `quantvibe-*` IDs while rejecting manual
            // user orders and other agents' `qv-<otherhash8>-*` IDs.
            if let Some(prefix) = agent_order_prefix.filter(|p| !p.is_empty()) {
                if !is_agent_owned_client_order_id(&o.client_order_id, prefix) {
                    continue;
                }
            }
            // P1-1: Only sync terminal orders (handles `filled`, `canceled` with partial fill, `expired`, `done_for_day`).
            // Non-terminal `partially_filled` orders wait until terminal so remaining shares are never lost.
            let status_lower = o.status.trim().to_ascii_lowercase();
            if !matches!(
                status_lower.as_str(),
                "filled" | "canceled" | "cancelled" | "expired" | "done_for_day"
            ) {
                continue;
            }
            let filled_qty = parse_alpaca_decimal("order.filled_qty", &o.filled_qty)?;
            if !filled_qty.is_positive() {
                continue;
            }
            let client_fill_id = format!("alpaca-{order_id}");
            if synced_guard.contains(&client_fill_id) {
                continue;
            }
            let symbol = canonicalize_symbol(&o.symbol);
            if symbol.is_empty() {
                continue;
            }
            let Some(side) = parse_alpaca_side(&o.side) else {
                continue;
            };
            let Some(fill_price) = parse_optional_positive_decimal(
                "order.filled_avg_price",
                o.filled_avg_price.as_deref(),
            )?
            else {
                tracing::warn!(
                    order_id = %order_id,
                    symbol = %symbol,
                    filled_qty = %filled_qty,
                    "skipping closed Alpaca order with filled_qty > 0 but missing positive filled_avg_price"
                );
                continue;
            };
            let asset_type = parse_alpaca_asset_type(&o.asset_class);
            let order_type = parse_alpaca_order_type(&o.order_type);
            let notional = match filled_qty
                .checked_mul(fill_price)
                .and_then(|v| v.checked_mul(asset_type.contract_multiplier()))
            {
                Ok(n) if n.is_positive() => n,
                _ => continue,
            };
            let (option_type, strike, expiration) = resolve_option_metadata(&symbol, asset_type);
            let executed_at_utc = o
                .filled_at
                .filter(|s| !s.trim().is_empty())
                .or_else(|| o.updated_at.filter(|s| !s.trim().is_empty()))
                .or_else(|| o.submitted_at.filter(|s| !s.trim().is_empty()))
                .or_else(|| o.created_at.filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| Utc::now().to_rfc3339());
            let rationale = format!(
                "Synced Alpaca {} fill ({}): {} {} @ {}",
                order_type.as_wire_str(),
                status_lower,
                side.as_wire_str(),
                symbol,
                fill_price
            );
            fills.push(BrokerFill {
                client_fill_id,
                broker_order_ref: order_id.to_string(),
                symbol,
                asset_type,
                side,
                order_type,
                quantity: filled_qty,
                fill_price,
                notional,
                fee: FixedDecimal::ZERO,
                realized_pnl: FixedDecimal::ZERO,
                option_type,
                strike,
                expiration,
                executed_at_utc,
                rationale,
            });
        }
        // When syncing an entire dedicated single-agent account (`agent_order_prefix == None`),
        // also check `/v2/account/activities/FILL` (with page_token pagination) for any fills
        // not present in the closed-orders window, degrading cleanly on 404/403.
        if agent_order_prefix.is_none() {
            let known_order_ids: HashSet<String> = fills
                .iter()
                .map(|f| f.broker_order_ref.clone())
                .collect();
            if let Ok(extra) = self
                .fetch_fill_activities_fallback(&known_order_ids, &synced_guard)
                .await
            {
                fills.extend(extra);
            }
        }
        drop(synced_guard);
        compute_chronological_realized_pnl(&mut fills);
        Ok(fills)
    }

    async fn list_fills_for_wash_sale(&self) -> Result<Vec<BrokerFill>, BrokerError> {
        let raw_orders = self.fetch_paginated_orders("closed", None).await?;
        let mut fills = Vec::new();
        for o in raw_orders {
            let order_id = o.id.trim();
            if order_id.is_empty() {
                continue;
            }
            let status_lower = o.status.trim().to_ascii_lowercase();
            if !matches!(
                status_lower.as_str(),
                "filled" | "canceled" | "cancelled" | "expired" | "done_for_day"
            ) {
                continue;
            }
            let filled_qty = parse_alpaca_decimal("order.filled_qty", &o.filled_qty)?;
            if !filled_qty.is_positive() {
                continue;
            }
            let symbol = canonicalize_symbol(&o.symbol);
            if symbol.is_empty() {
                continue;
            }
            let Some(side) = parse_alpaca_side(&o.side) else {
                continue;
            };
            let Some(fill_price) = parse_optional_positive_decimal(
                "order.filled_avg_price",
                o.filled_avg_price.as_deref(),
            )?
            else {
                continue;
            };
            let asset_type = parse_alpaca_asset_type(&o.asset_class);
            let order_type = parse_alpaca_order_type(&o.order_type);
            let notional = match filled_qty
                .checked_mul(fill_price)
                .and_then(|v| v.checked_mul(asset_type.contract_multiplier()))
            {
                Ok(n) if n.is_positive() => n,
                _ => continue,
            };
            let (option_type, strike, expiration) = resolve_option_metadata(&symbol, asset_type);
            let executed_at_utc = o
                .filled_at
                .filter(|s| !s.trim().is_empty())
                .or_else(|| o.updated_at.filter(|s| !s.trim().is_empty()))
                .or_else(|| o.submitted_at.filter(|s| !s.trim().is_empty()))
                .or_else(|| o.created_at.filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| Utc::now().to_rfc3339());
            fills.push(BrokerFill {
                client_fill_id: format!("alpaca-{order_id}"),
                broker_order_ref: order_id.to_string(),
                symbol,
                asset_type,
                side,
                order_type,
                quantity: filled_qty,
                fill_price,
                notional,
                fee: FixedDecimal::ZERO,
                realized_pnl: FixedDecimal::ZERO,
                option_type,
                strike,
                expiration,
                executed_at_utc,
                rationale: String::new(),
            });
        }
        Ok(fills)
    }

    async fn mark_fills_synced(&self, client_fill_ids: &[String]) {
        if client_fill_ids.is_empty() {
            return;
        }
        let mut guard = self.synced_fill_ids.lock().await;
        for id in client_fill_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                guard.insert(trimmed.to_string());
            }
        }
    }

    async fn get_latest_quotes(
        &self,
        symbols: &[String],
    ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
        #[derive(Debug, Deserialize)]
        struct LatestQuotesEnvelope {
            #[serde(default)]
            quotes: BTreeMap<String, LatestQuoteItem>,
        }
        #[derive(Debug, Deserialize)]
        struct LatestQuoteItem {
            #[serde(default)]
            bp: Option<serde_json::Value>,
            #[serde(default)]
            ap: Option<serde_json::Value>,
            #[serde(default)]
            t: Option<String>,
        }
        fn parse_num_opt(v: Option<&serde_json::Value>) -> Option<FixedDecimal> {
            let val = v?;
            if let Some(f) = val.as_f64() {
                FixedDecimal::from_f64_checked(f).ok().filter(|p| p.is_positive())
            } else if let Some(s) = val.as_str() {
                FixedDecimal::from_str_rounded(s).ok().filter(|p| p.is_positive())
            } else {
                None
            }
        }

        let Some(data_base) = self.data_base_url() else {
            return Ok(BTreeMap::new());
        };
        let equity_syms: Vec<String> = symbols
            .iter()
            .map(|s| to_alpaca_symbol(s))
            .filter(|s| !s.is_empty() && resolve_option_metadata(s, AssetType::Equity).0.is_none())
            .collect();
        if equity_syms.is_empty() {
            return Ok(BTreeMap::new());
        }

        let mut out = BTreeMap::new();
        for chunk in equity_syms.chunks(25) {
            let joined = chunk.join(",");
            let url = format!("{data_base}/v2/stocks/quotes/latest?symbols={joined}");
            let headers = self.auth_headers()?;
            let Ok(resp) = self.http.get(&url).headers(headers).send().await else {
                continue;
            };
            if !resp.status().is_success() {
                tracing::debug!(
                    status = resp.status().as_u16(),
                    "Alpaca latest quotes endpoint unavailable; falling back to platform quotes"
                );
                continue;
            }
            let Ok(body) = resp.text().await else {
                continue;
            };
            let Ok(env) = serde_json::from_str::<LatestQuotesEnvelope>(&body) else {
                continue;
            };
            for (sym, q) in env.quotes {
                let sym_up = canonicalize_symbol(&sym);
                let bid_price = parse_num_opt(q.bp.as_ref());
                let ask_price = parse_num_opt(q.ap.as_ref());
                let timestamp_utc = q
                    .t
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty());
                if bid_price.is_none() && ask_price.is_none() && timestamp_utc.is_none() {
                    continue;
                }
                let last_price = match (bid_price, ask_price) {
                    (Some(b), Some(a)) if a >= b => {
                        let two = FixedDecimal::from_i64(2).unwrap();
                        b.checked_add(a).and_then(|s| s.checked_div(two)).ok()
                    }
                    (Some(b), None) => Some(b),
                    (None, Some(a)) => Some(a),
                    _ => None,
                };
                out.insert(
                    sym_up.clone(),
                    LiveQuote {
                        symbol: sym_up,
                        bid_price,
                        ask_price,
                        last_price,
                        timestamp_utc,
                    },
                );
            }
        }
        Ok(out)
    }

    async fn submit_order(
        &self,
        order: &OrderIntent,
        _spot_price: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError> {
        let side = match order.side {
            OrderSide::Buy => "buy",
            OrderSide::Sell => "sell",
        };
        let order_type = match order.order_type {
            OrderType::Limit => "limit",
            OrderType::StopLimit => "stop_limit",
            OrderType::Market => "market",
            OrderType::Stop => "stop",
        };
        let default_tif = if order.order_class == Some(crate::risk::OrderClass::Bracket) {
            "gtc"
        } else {
            "day"
        };
        let tif = order
            .time_in_force
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_tif)
            .to_ascii_lowercase();
        let order_class = order
            .order_class
            .filter(|c| *c != crate::risk::OrderClass::Simple)
            .map(crate::risk::OrderClass::as_wire_str);
        let alpaca_symbol = to_alpaca_symbol(&order.symbol);
        let attach_wire_legs = order_class.is_some();
        let req = AlpacaOrderRequest {
            symbol: alpaca_symbol.clone(),
            qty: order.quantity.to_string(),
            side,
            order_type,
            time_in_force: tif,
            order_class,
            limit_price: order.limit_price.map(|p| p.to_string()),
            stop_price: order.stop_price.map(|p| p.to_string()),
            take_profit: if attach_wire_legs {
                order.take_profit_price.map(|tp| AlpacaTakeProfitRequest {
                    limit_price: tp.to_string(),
                })
            } else {
                None
            },
            stop_loss: if attach_wire_legs {
                order.stop_loss_price.map(|sl| AlpacaStopLossRequest {
                    stop_price: sl.to_string(),
                    limit_price: order.stop_loss_limit_price.map(|p| p.to_string()),
                })
            } else {
                None
            },
            extended_hours: order.extended_hours.then_some(true),
            client_order_id: order.client_order_id.clone(),
        };

        // P1-7: On POST transport/timeout or 429/5xx error, check by_client_order_id before declaring failure!
        let created: AlpacaOrderResponse = match self.post_json("/v2/orders", &req).await {
            Ok(resp) => resp,
            Err(BrokerError::Transport(err)) => {
                tracing::warn!(
                    client_order_id = %order.client_order_id,
                    symbol = %order.symbol,
                    "POST /v2/orders transport/timeout error; querying by_client_order_id for idempotent recovery"
                );
                match self
                    .get_order_by_client_order_id(&order.client_order_id)
                    .await
                {
                    Ok(recovered) => recovered,
                    Err(_) => return Err(BrokerError::Transport(err)),
                }
            }
            Err(BrokerError::HttpStatus { status, body })
                if status == 429 || status >= 500 =>
            {
                tokio::time::sleep(self.retry_backoff(0, None)).await;
                match self
                    .get_order_by_client_order_id(&order.client_order_id)
                    .await
                {
                    Ok(recovered) => recovered,
                    Err(BrokerError::HttpStatus { status: 404, .. }) => {
                        self.post_json("/v2/orders", &req).await?
                    }
                    Err(_) => return Err(BrokerError::HttpStatus { status, body }),
                }
            }
            Err(other) => return Err(other),
        };

        let created_status_lower = created.status.trim().to_ascii_lowercase();
        let is_created_terminal = matches!(
            created_status_lower.as_str(),
            "filled" | "rejected" | "canceled" | "cancelled" | "expired" | "suspended" | "done_for_day"
        );
        let final_order = if !is_created_terminal {
            // Brief poll to capture immediate marketable fills if available.
            tokio::time::sleep(Duration::from_millis(250)).await;
            self.get_order(&created.id).await.unwrap_or(created)
        } else {
            created
        };

        let status_lower = final_order.status.trim().to_ascii_lowercase();
        let is_final_terminal = matches!(
            status_lower.as_str(),
            "filled" | "rejected" | "canceled" | "cancelled" | "expired" | "suspended" | "done_for_day"
        );
        let filled_qty = parse_alpaca_decimal("order.filled_qty", &final_order.filled_qty)?;
        let client_id = if final_order.client_order_id.is_empty() {
            order.client_order_id.clone()
        } else {
            final_order.client_order_id.clone()
        };

        // P1-1: Non-terminal states (including `partially_filled`!) MUST return `Pending`
        // so `client_fill_id` (`alpaca-{id}`) is NEVER burned prematurely before final fill completes!
        if !is_final_terminal {
            return Ok(OrderSubmission::Pending {
                client_order_id: client_id,
                broker_order_ref: final_order.id,
                status: final_order.status,
            });
        }

        if !filled_qty.is_positive() {
            return Err(BrokerError::OrderRejected(format!(
                "Alpaca order {} for {} ended with status `{}` and 0 filled qty",
                final_order.id, order.symbol, final_order.status
            )));
        }

        // P1-1: NEVER fabricate fill_price from limit_price or spot_price when filled_avg_price is null!
        let fill_price = parse_optional_positive_decimal(
            "order.filled_avg_price",
            final_order.filled_avg_price.as_deref(),
        )?
        .ok_or_else(|| {
            BrokerError::OrderRejected(format!(
                "Alpaca order {} reported terminal status `{}` and filled_qty={} without positive filled_avg_price",
                final_order.id, final_order.status, filled_qty
            ))
        })?;

        let notional = filled_qty
            .checked_mul(fill_price)?
            .checked_mul(order.asset_type.contract_multiplier())?;

        let client_fill_id = if final_order.id.trim().is_empty() {
            client_id
        } else {
            format!("alpaca-{}", final_order.id.trim())
        };

        // P2-5: Reject empty-string filled_at cleanly
        let executed_at_utc = final_order
            .filled_at
            .filter(|s| !s.trim().is_empty())
            .or_else(|| final_order.updated_at.filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| Utc::now().to_rfc3339());

        Ok(OrderSubmission::Filled(Box::new(BrokerFill {
            client_fill_id,
            broker_order_ref: final_order.id,
            symbol: alpaca_symbol,
            asset_type: order.asset_type,
            side: order.side,
            order_type: order.order_type,
            quantity: filled_qty,
            fill_price,
            notional,
            fee: FixedDecimal::ZERO,
            realized_pnl: FixedDecimal::ZERO,
            option_type: order.option_type.clone(),
            strike: order.strike,
            expiration: order.expiration.clone(),
            executed_at_utc,
            rationale: order.rationale.clone(),
        })))
    }

    async fn health_check(&self) -> Result<String, BrokerError> {
        let acct: AlpacaAccountResponse = self.get_json("/v2/account").await?;
        self.verify_account_health(&acct)?;
        let banner = if self.is_live {
            "[LIVE REAL-MONEY]"
        } else {
            "[PAPER]"
        };
        Ok(format!(
            "alpaca {banner} base_url={} status={} equity={} pdt={} daytrades={}",
            self.base_url, acct.status, acct.equity, acct.pattern_day_trader, acct.daytrade_count
        ))
    }

    fn capabilities(&self) -> crate::broker::BrokerCapabilities {
        crate::broker::BrokerCapabilities {
            supports_equities: true,
            supports_options: true,
            supports_short: true,
            supports_fractional: true,
            supports_extended_hours: true,
            supports_bracket_orders: true,
            supports_oco_orders: true,
            supports_replace: true,
            max_client_order_id_len: 48,
            dotted_share_class_symbols: true,
        }
    }

    fn format_symbol(&self, symbol: &str) -> String {
        to_alpaca_symbol(symbol)
    }

    fn validate_order_for_broker(
        &self,
        order: &OrderIntent,
        _snapshot: &AccountSnapshot,
    ) -> Result<(), String> {
        let sym = to_alpaca_symbol(&order.symbol);
        if sym.is_empty() {
            return Err("Alpaca order symbol cannot be empty".into());
        }
        if !order.quantity.is_positive() {
            return Err("Alpaca order quantity must be strictly positive".into());
        }
        let cid = order.client_order_id.trim();
        if cid.len() > 48 {
            return Err(format!(
                "Alpaca client_order_id length {} exceeds 48-character wire limit",
                cid.len()
            ));
        }
        let tif = order
            .time_in_force
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "day".to_string());
        if !matches!(tif.as_str(), "day" | "gtc" | "opg" | "cls" | "ioc" | "fok") {
            return Err(format!(
                "unsupported Alpaca time_in_force `{tif}` (expected day|gtc|opg|cls|ioc|fok)"
            ));
        }
        let is_fractional = order.quantity.scaled_nanos().rem_euclid(1_000_000_000) != 0;
        if is_fractional {
            if order.asset_type == AssetType::Option {
                return Err("Alpaca does not support fractional option contracts".into());
            }
            if order.extended_hours {
                return Err("Alpaca does not support fractional orders during extended hours".into());
            }
            if tif != "day" {
                return Err(format!(
                    "Alpaca fractional orders require time_in_force=day (got `{tif}`)"
                ));
            }
        }
        if order.extended_hours {
            if order.asset_type == AssetType::Option {
                return Err("Alpaca does not support extended-hours option orders".into());
            }
            if order.order_type != OrderType::Limit {
                return Err("Alpaca extended-hours orders must use LIMIT order type".into());
            }
            if tif != "day" {
                return Err(format!(
                    "Alpaca extended-hours orders require time_in_force=day (got `{tif}`)"
                ));
            }
        }
        Ok(())
    }

    fn is_live(&self) -> bool {
        self.is_live
    }

    fn resolved_base_url(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn name(&self) -> &'static str {
        if self.is_live {
            "alpaca_live"
        } else {
            "alpaca_paper"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_safety_four_lock_gate_covers_all_combinations() {
        // Paper combinations
        assert_eq!(
            resolve_alpaca_endpoint(ExecutionEnv::Paper, true, false, false).unwrap(),
            (ALPACA_PAPER_BASE_URL, false)
        );
        assert_eq!(
            resolve_alpaca_endpoint(ExecutionEnv::Paper, true, true, true).unwrap(),
            (ALPACA_PAPER_BASE_URL, false)
        );

        // Live ONLY succeeds when ALL FOUR locks are satisfied
        assert_eq!(
            resolve_alpaca_endpoint(ExecutionEnv::Live, false, true, true).unwrap(),
            (ALPACA_LIVE_BASE_URL, true)
        );

        // All mismatched or unlocked combinations MUST fail closed
        for (env, paper, allow, confirm) in [
            (ExecutionEnv::Paper, false, false, false),
            (ExecutionEnv::Paper, false, true, true),
            (ExecutionEnv::Live, true, false, false),
            (ExecutionEnv::Live, true, true, true),
            (ExecutionEnv::Live, false, false, false),
            (ExecutionEnv::Live, false, false, true),
            (ExecutionEnv::Live, false, true, false),
        ] {
            assert!(
                matches!(
                    resolve_alpaca_endpoint(env, paper, allow, confirm),
                    Err(BrokerError::LiveSafetyGateBlocked(_))
                ),
                "expected failure for ({env:?}, paper={paper}, allow={allow}, confirm={confirm})"
            );
        }
    }

    #[test]
    fn p0_8_strict_url_parse_blocks_trailing_dot_userinfo_and_arbitrary_hosts() {
        // Paper mode allows exact paper-api.alpaca.markets and strict loopback http
        assert_eq!(
            resolve_alpaca_endpoint_with_base_override(
                ExecutionEnv::Paper,
                true,
                false,
                false,
                Some("https://paper-api.alpaca.markets"),
            )
            .unwrap(),
            (ALPACA_PAPER_BASE_URL.to_string(), false)
        );
        assert_eq!(
            resolve_alpaca_endpoint_with_base_override(
                ExecutionEnv::Paper,
                true,
                false,
                false,
                Some("http://127.0.0.1:18080"),
            )
            .unwrap(),
            ("http://127.0.0.1:18080".to_string(), false)
        );

        // ALL bypass / exfiltration vectors MUST be rejected fail-closed!
        for bad_paper in [
            "https://api.alpaca.markets",
            "https://api.alpaca.markets.",
            "https://paper-api.alpaca.markets.",
            "https://paper@api.alpaca.markets",
            "http://127.0.0.1:80@api.alpaca.markets",
            "http://127.0.0.1:80@attacker.example",
            "https://attacker.example",
            "http://localhost.attacker.example:8080",
            "https://paper-api.alpaca.markets:8443",
            "https://paper-api.alpaca.markets/custom",
            "https://paper-api.alpaca.markets?foo=bar",
            "https://paper-api.alpaca.markets#frag",
        ] {
            assert!(
                matches!(
                    resolve_alpaca_endpoint_with_base_override(
                        ExecutionEnv::Paper,
                        true,
                        false,
                        false,
                        Some(bad_paper),
                    ),
                    Err(BrokerError::LiveSafetyGateBlocked(_))
                ),
                "expected paper override `{bad_paper}` to be REJECTED"
            );
        }

        // Live mode allows ONLY exact https://api.alpaca.markets
        assert_eq!(
            resolve_alpaca_endpoint_with_base_override(
                ExecutionEnv::Live,
                false,
                true,
                true,
                Some("https://api.alpaca.markets"),
            )
            .unwrap(),
            (ALPACA_LIVE_BASE_URL.to_string(), true)
        );
        for bad_live in [
            "http://127.0.0.1:18080",
            "https://paper-api.alpaca.markets",
            "https://api.alpaca.markets.",
            "https://user@api.alpaca.markets",
            "https://attacker.example",
        ] {
            assert!(
                matches!(
                    resolve_alpaca_endpoint_with_base_override(
                        ExecutionEnv::Live,
                        false,
                        true,
                        true,
                        Some(bad_live),
                    ),
                    Err(BrokerError::LiveSafetyGateBlocked(_))
                ),
                "expected live override `{bad_live}` to be REJECTED"
            );
        }
    }

    #[test]
    fn p0_9_key_prefix_and_account_health_strict_allowlist() {
        // AK* rejected in paper; PK* rejected in live
        assert!(validate_alpaca_key_prefix("AKLIVE1234567890ABCD", false).is_err());
        assert!(validate_alpaca_key_prefix("PKPAPER1234567890ABC", true).is_err());
        assert!(validate_alpaca_key_prefix("PKPAPER1234567890ABC", false).is_ok());
        assert!(validate_alpaca_key_prefix("AKLIVE1234567890ABCD", true).is_ok());

        let paper_broker = AlpacaBroker::new(
            "PKTEST1234567890ABCD".into(),
            "SUPER_SECRET_ALPACA_KEY_999".into(),
            ExecutionEnv::Paper,
            true,
            false,
            false,
        )
        .unwrap();

        let pending_acct = AlpacaAccountResponse {
            account_number: "PA123456".into(),
            status: "APPROVAL_PENDING".into(),
            equity: "10000".into(),
            cash: "10000".into(),
            buying_power: "10000".into(),
            non_marginable_buying_power: None,
            last_equity: "10000".into(),
            trading_blocked: false,
            account_blocked: false,
            transfers_blocked: false,
            trade_suspended_by_user: false,
            shorting_enabled: true,
            pattern_day_trader: false,
            daytrade_count: 0,
            options_trading_level: None,
            multiplier: None,
            currency: "USD".into(),
        };
        assert!(paper_broker.verify_account_health(&pending_acct).is_err());

        let transfers_blocked = AlpacaAccountResponse {
            status: "ACTIVE".into(),
            transfers_blocked: true,
            ..pending_acct
        };
        assert!(paper_broker.verify_account_health(&transfers_blocked).is_err());

        let non_pa_acct = AlpacaAccountResponse {
            account_number: "LIVE999999".into(),
            status: "ACTIVE".into(),
            transfers_blocked: false,
            ..transfers_blocked
        };
        assert!(paper_broker.verify_account_health(&non_pa_acct).is_err());

        let good_pa = AlpacaAccountResponse {
            account_number: "PA123456".into(),
            ..non_pa_acct
        };
        assert!(paper_broker.verify_account_health(&good_pa).is_ok());
    }

    #[test]
    fn alpaca_debug_never_leaks_credentials_and_decimal_parser_fails_closed() {
        let broker = AlpacaBroker::new(
            "PKTEST1234567890ABCD".into(),
            "SUPER_SECRET_ALPACA_KEY_999".into(),
            ExecutionEnv::Paper,
            true,
            false,
            false,
        )
        .unwrap();
        let dbg = format!("{broker:?}");
        assert!(!dbg.contains("PKTEST1234567890ABCD"));
        assert!(!dbg.contains("SUPER_SECRET_ALPACA_KEY_999"));
        assert!(dbg.contains("[REDACTED]"));

        // P1-6: Scientific notation parses, corrupt decimal fails closed
        assert_eq!(
            parse_alpaca_decimal("qty", "1.5e-4").unwrap(),
            FixedDecimal::from_str_exact("0.00015").unwrap()
        );
        assert!(parse_alpaca_decimal("qty", "corrupt_nan").is_err());
    }

    #[test]
    fn parses_standard_occ_option_symbols() {
        let (root, ot, strike, exp) = parse_occ_option_symbol_full("NVDA260619C00150000").unwrap();
        assert_eq!(root, "NVDA");
        assert_eq!(ot, "CALL");
        assert_eq!(strike, FixedDecimal::from_str_exact("150").unwrap());
        assert_eq!(exp, "2026-06-19");

        let (ot2, strike2, exp2) = parse_occ_option_symbol("SPY261218P00552500").unwrap();
        assert_eq!(ot2, "PUT");
        assert_eq!(strike2, FixedDecimal::from_str_exact("552.5").unwrap());
        assert_eq!(exp2, "2026-12-18");

        assert!(parse_occ_option_symbol("NVDA").is_none());
    }

    #[test]
    fn alpaca_asset_and_clock_wire_handle_json_nulls_and_explicit_overnight_false() {
        // Real Alpaca payloads frequently emit JSON `null` for optional fields & `attributes`.
        let null_asset: AlpacaAssetResponse = serde_json::from_str(
            r#"{
                "symbol": "NVDA",
                "status": "active",
                "tradable": true,
                "overnight_tradable": null,
                "attributes": null
            }"#,
        )
        .expect("JSON nulls in AlpacaAssetResponse must deserialize cleanly");
        assert!(null_asset.overnight_tradable.is_none());
        assert!(null_asset.attributes.is_empty());

        // Explicit `overnight_tradable: false` must NOT be overridden by stale `attributes`.
        let explicit_false: AlpacaAssetResponse = serde_json::from_str(
            r#"{
                "symbol": "FOO",
                "status": "active",
                "tradable": true,
                "class": "us_equity",
                "overnight_tradable": false,
                "attributes": ["overnight_tradable"]
            }"#,
        )
        .unwrap();
        assert_eq!(explicit_false.overnight_tradable, Some(false));

        let null_clock: AlpacaClockResponse = serde_json::from_str(
            r#"{
                "timestamp": "2026-12-07T02:41:50Z",
                "is_open": false,
                "next_open": "2026-12-07T14:30:00Z",
                "next_close": "2026-12-07T21:00:00Z",
                "session_phase": null,
                "schedule_mode": null,
                "can_trade_equities": null
            }"#,
        )
        .expect("JSON nulls in AlpacaClockResponse must deserialize cleanly");
        assert_eq!(null_clock.timestamp, "2026-12-07T02:41:50Z");
        assert!(null_clock.session_phase.is_empty());
    }
}
