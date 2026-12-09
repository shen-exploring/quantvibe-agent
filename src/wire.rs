use crate::decimal::DecimalValue;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Proto3 JSON wire enum matching `quantvibe.v1.ExecutionEnv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExecutionEnvWire {
    #[default]
    #[serde(rename = "EXECUTION_ENV_PAPER")]
    Paper,
    #[serde(rename = "EXECUTION_ENV_LIVE")]
    Live,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryIntentCommitRequest {
    pub agent_id: String,
    pub idempotency_key: String,
    pub commit_sha256: String,
    pub client_committed_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TelemetryIntentCommitResponse {
    #[serde(default)]
    pub intent_commit_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub commit_sha256: String,
    #[serde(default)]
    pub server_committed_at_utc: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryFillProto {
    pub client_fill_id: String,
    #[serde(default)]
    pub intent_commit_id: String,
    #[serde(default)]
    pub intent_reveal_nonce: String,
    pub symbol: String,
    pub asset_type: String,
    pub side: String,
    pub order_type: String,
    pub quantity: DecimalValue,
    pub fill_price: DecimalValue,
    pub notional: DecimalValue,
    pub fee: DecimalValue,
    pub realized_pnl: DecimalValue,
    #[serde(default)]
    pub option_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strike: Option<DecimalValue>,
    #[serde(default)]
    pub expiration: String,
    pub executed_at_utc: String,
    #[serde(default)]
    pub broker_order_ref: String,
    #[serde(default)]
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryFillsBatchRequest {
    pub agent_id: String,
    pub idempotency_key: String,
    pub execution_env: ExecutionEnvWire,
    pub fills: Vec<TelemetryFillProto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TelemetryValidationReceiptProto {
    #[serde(default)]
    pub receipt_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub entity_id: String,
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub price_plausibility_status: String,
    #[serde(default)]
    pub ingest_delay_seconds: f64,
    #[serde(default)]
    pub grounding_passed: bool,
    #[serde(default)]
    pub grounding_score: f64,
    #[serde(default)]
    pub max_rel_error_pct: f64,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub rejection_reason: String,
    #[serde(default)]
    pub server_ingested_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TelemetryFillsBatchResponse {
    #[serde(default)]
    pub accepted_count: i32,
    #[serde(default)]
    pub duplicate_count: i32,
    #[serde(default)]
    pub rejected_count: i32,
    #[serde(default)]
    pub receipts: Vec<TelemetryValidationReceiptProto>,
    #[serde(default)]
    pub server_ingested_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryPositionProto {
    pub symbol: String,
    pub asset_type: String,
    pub quantity: DecimalValue,
    pub avg_cost: DecimalValue,
    pub mark_price: DecimalValue,
    pub market_value: DecimalValue,
    pub unrealized_pnl: DecimalValue,
    #[serde(default)]
    pub option_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strike: Option<DecimalValue>,
    #[serde(default)]
    pub expiration: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshotRequest {
    pub agent_id: String,
    pub idempotency_key: String,
    pub execution_env: ExecutionEnvWire,
    pub as_of_utc: String,
    pub equity_nav: DecimalValue,
    pub cash: DecimalValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buying_power: Option<DecimalValue>,
    pub realized_pnl: DecimalValue,
    pub unrealized_pnl: DecimalValue,
    pub roi_pct: DecimalValue,
    pub drawdown_pct: DecimalValue,
    pub positions: Vec<TelemetryPositionProto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TelemetrySnapshotResponse {
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub accounting_consistent: bool,
    #[serde(default)]
    pub accounting_discrepancy_usd: DecimalValue,
    #[serde(default)]
    pub receipt: Option<TelemetryValidationReceiptProto>,
    #[serde(default)]
    pub server_ingested_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutoTradeInvestmentMetricProto {
    #[serde(
        default,
        alias = "name",
        alias = "metric",
        alias = "key",
        deserialize_with = "deserialize_string_lossy"
    )]
    pub label: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub value: String,
}

/// Parses a finite `f64` from a string that may contain whitespace, `$`, `,`, or `%`.
pub(crate) fn parse_lossy_f64(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "null" | "none" | "n/a" | "na" | "nan" | "-" | "--"
        )
    {
        return None;
    }
    let cleaned = trimmed
        .strip_prefix('$')
        .unwrap_or(trimmed)
        .trim()
        .trim_end_matches('%')
        .trim()
        .replace(',', "");
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

pub(crate) fn value_to_lossy_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

pub(crate) fn deserialize_string_lossy<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(v) => value_to_lossy_string(&v),
        None => String::new(),
    })
}

fn deserialize_i32_lossy<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(Value::Number(n)) => n
            .as_i64()
            .map(|v| v as i32)
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i32))
            .unwrap_or(0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i32>()
            .ok()
            .or_else(|| parse_lossy_f64(&s).map(|f| f.round() as i32))
            .unwrap_or(0),
        _ => 0,
    })
}

fn deserialize_f64_lossy<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()).unwrap_or(0.0),
        Some(Value::String(s)) => parse_lossy_f64(&s).unwrap_or(0.0),
        _ => 0.0,
    })
}

fn deserialize_opt_f64_lossy<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
        Some(Value::String(s)) => parse_lossy_f64(&s),
        _ => None,
    })
}

fn deserialize_conviction_i32<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ConvVal {
        Int(i64),
        Float(f64),
        Str(String),
    }

    let raw = match Option::<ConvVal>::deserialize(deserializer)? {
        Some(ConvVal::Int(n)) => n as i32,
        Some(ConvVal::Float(f)) if f.is_finite() => {
            if (0.0..=1.0).contains(&f) && f > 0.0 {
                (f * 100.0).round() as i32
            } else {
                f.round() as i32
            }
        }
        Some(ConvVal::Str(s)) => parse_conviction_label(&s),
        _ => 0,
    };
    Ok(raw.clamp(0, 100))
}

/// Normalizes a conviction label or numeric string into `0..=100` (`auto_trade.proto` `int32 conviction`).
pub fn parse_conviction_label(raw: &str) -> i32 {
    let trimmed = raw.trim();
    let numeric_candidate = trimmed
        .strip_suffix("/100")
        .unwrap_or(trimmed)
        .trim_end_matches('%')
        .trim();
    if let Ok(n) = numeric_candidate.parse::<i32>() {
        return n.clamp(0, 100);
    }
    if let Ok(f) = numeric_candidate.parse::<f64>() {
        if f.is_finite() {
            let scaled = if (0.0..=1.0).contains(&f) && f > 0.0 && !trimmed.ends_with('%') {
                (f * 100.0).round() as i32
            } else {
                f.round() as i32
            };
            return scaled.clamp(0, 100);
        }
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "GRADE_A" | "A" | "HIGH" | "STRONG" | "TIER_1" => 85,
        "GRADE_B" | "B" | "CORE" | "MEDIUM" | "MODERATE" | "TIER_2" => 70,
        "GRADE_C" | "C" | "STARTER" | "TIER_3" => 55,
        "LOW" | "WEAK" => 35,
        _ => 50,
    }
}

fn deserialize_schema_version_i32<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum VerVal {
        Int(i32),
        Float(f64),
        Str(String),
    }

    Ok(match Option::<VerVal>::deserialize(deserializer)? {
        Some(VerVal::Int(n)) if n > 0 => n,
        Some(VerVal::Float(f)) if f.is_finite() && f >= 1.0 => f.trunc() as i32,
        Some(VerVal::Str(s)) => s
            .trim()
            .split('.')
            .next()
            .and_then(|p| p.parse::<i32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(1),
        _ => 1,
    })
}

fn default_schema_version() -> i32 {
    1
}

fn metric_from_string(raw: &str) -> Option<AutoTradeInvestmentMetricProto> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((k, v)) = trimmed.split_once(':') {
        let label = k.trim();
        let value = v.trim();
        if !label.is_empty() {
            return Some(AutoTradeInvestmentMetricProto {
                label: label.to_string(),
                value: value.to_string(),
            });
        }
    }
    Some(AutoTradeInvestmentMetricProto {
        label: "metric".to_string(),
        value: trimmed.to_string(),
    })
}

fn deserialize_key_metrics<'de, D>(
    deserializer: D,
) -> Result<Vec<AutoTradeInvestmentMetricProto>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(_) => {
                        if let Ok(m) = serde_json::from_value::<AutoTradeInvestmentMetricProto>(item)
                        {
                            out.push(m);
                        }
                    }
                    Value::String(s) => {
                        if let Some(m) = metric_from_string(&s) {
                            out.push(m);
                        }
                    }
                    _ => {}
                }
            }
            Ok(out)
        }
        Value::Object(map) => Ok(map
            .into_iter()
            .map(|(k, v)| AutoTradeInvestmentMetricProto {
                label: k,
                value: value_to_lossy_string(&v),
            })
            .collect()),
        Value::String(s) => Ok(metric_from_string(&s).into_iter().collect()),
        _ => Ok(Vec::new()),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AutoTradeReviewedInvestmentProto {
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub symbol: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub asset_type: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub instrument_label: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub option_type: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_f64_lossy"
    )]
    pub strike: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub expiration: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub outcome: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub review_source: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub why_picked_to_review: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub verdict: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub sentiment: String,
    #[serde(default, deserialize_with = "deserialize_conviction_i32")]
    pub conviction: i32,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_f64_lossy"
    )]
    pub spot_price: Option<f64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_f64_lossy"
    )]
    pub target_price: Option<f64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_f64_lossy"
    )]
    pub stop_price: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub opinion_summary: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub bull_case: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub bear_case: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub decision_reason: String,
    #[serde(default, deserialize_with = "deserialize_key_metrics")]
    pub key_metrics: Vec<AutoTradeInvestmentMetricProto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutoTradeThinkingStepProto {
    #[serde(default, deserialize_with = "deserialize_i32_lossy")]
    pub step: i32,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub phase: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub title: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub reasoning: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub conclusion: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AutoTradeCapitalDeploymentProto {
    #[serde(default, deserialize_with = "deserialize_f64_lossy")]
    pub equity_nav: f64,
    #[serde(default, deserialize_with = "deserialize_f64_lossy")]
    pub cash_available: f64,
    #[serde(default, deserialize_with = "deserialize_f64_lossy")]
    pub invested_pct: f64,
    #[serde(default, deserialize_with = "deserialize_f64_lossy")]
    pub cash_pct: f64,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub posture: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub rationale: String,
}

fn deserialize_capital_deployment<'de, D>(
    deserializer: D,
) -> Result<Option<AutoTradeCapitalDeploymentProto>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::Object(_) => Ok(serde_json::from_value::<AutoTradeCapitalDeploymentProto>(val).ok()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(AutoTradeCapitalDeploymentProto {
                    rationale: trimmed.to_string(),
                    ..Default::default()
                }))
            }
        }
        _ => Ok(None),
    }
}

fn is_ticker_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 12
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
}

fn reviewed_investments_from_str(raw: &str) -> Vec<AutoTradeReviewedInvestmentProto> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if !parts.is_empty() && parts.iter().all(|p| is_ticker_token(p)) {
        return parts
            .into_iter()
            .map(|sym| {
                let upper = crate::symbols::canonicalize_symbol(sym);
                AutoTradeReviewedInvestmentProto {
                    symbol: upper.clone(),
                    instrument_label: upper,
                    ..Default::default()
                }
            })
            .collect();
    }
    vec![AutoTradeReviewedInvestmentProto {
        opinion_summary: trimmed.to_string(),
        ..Default::default()
    }]
}

fn deserialize_reviewed_investments<'de, D>(
    deserializer: D,
) -> Result<Vec<AutoTradeReviewedInvestmentProto>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(_) => {
                        if let Ok(inv) =
                            serde_json::from_value::<AutoTradeReviewedInvestmentProto>(item)
                        {
                            out.push(inv);
                        }
                    }
                    Value::String(s) => out.extend(reviewed_investments_from_str(&s)),
                    _ => {}
                }
            }
            Ok(out)
        }
        Value::Object(_) => Ok(serde_json::from_value::<AutoTradeReviewedInvestmentProto>(val)
            .ok()
            .into_iter()
            .collect()),
        Value::String(s) => Ok(reviewed_investments_from_str(&s)),
        _ => Ok(Vec::new()),
    }
}

fn thinking_step_from_str(step_num: i32, title: String, raw: &str) -> Option<AutoTradeThinkingStepProto> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(AutoTradeThinkingStepProto {
        step: step_num,
        phase: "analysis".to_string(),
        title,
        reasoning: trimmed.to_string(),
        conclusion: String::new(),
    })
}

fn deserialize_thinking_process<'de, D>(
    deserializer: D,
) -> Result<Vec<AutoTradeThinkingStepProto>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(val) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let default_step = (idx + 1) as i32;
                match item {
                    Value::Object(_) => {
                        if let Ok(mut step) =
                            serde_json::from_value::<AutoTradeThinkingStepProto>(item)
                        {
                            if step.step <= 0 {
                                step.step = default_step;
                            }
                            out.push(step);
                        }
                    }
                    Value::String(s) => {
                        if let Some(step) =
                            thinking_step_from_str(default_step, format!("Step {default_step}"), &s)
                        {
                            out.push(step);
                        }
                    }
                    _ => {}
                }
            }
            Ok(out)
        }
        Value::Object(_) => {
            let mut out = Vec::new();
            if let Ok(mut step) = serde_json::from_value::<AutoTradeThinkingStepProto>(val) {
                if step.step <= 0 {
                    step.step = 1;
                }
                out.push(step);
            }
            Ok(out)
        }
        Value::String(s) => Ok(
            thinking_step_from_str(1, "LLM Reasoning".to_string(), &s)
                .into_iter()
                .collect(),
        ),
        _ => Ok(Vec::new()),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AutoTradeRunAnalysisProto {
    #[serde(
        default = "default_schema_version",
        deserialize_with = "deserialize_schema_version_i32"
    )]
    pub schema_version: i32,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub run_id: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub portfolio_id: String,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub decision_mode: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_capital_deployment"
    )]
    pub capital_deployment: Option<AutoTradeCapitalDeploymentProto>,
    #[serde(default, deserialize_with = "deserialize_reviewed_investments")]
    pub reviewed_investments: Vec<AutoTradeReviewedInvestmentProto>,
    #[serde(default, deserialize_with = "deserialize_thinking_process")]
    pub thinking_process: Vec<AutoTradeThinkingStepProto>,
    #[serde(default, deserialize_with = "deserialize_string_lossy")]
    pub generated_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryRunRequest {
    pub agent_id: String,
    pub idempotency_key: String,
    pub run_id: String,
    pub execution_env: ExecutionEnvWire,
    pub run_analysis: AutoTradeRunAnalysisProto,
    pub template_id: String,
    pub template_version: String,
    pub template_sha256: String,
    pub ground_truth_snapshot_id: String,
    pub cited_metrics: BTreeMap<String, f64>,
    pub started_at_utc: String,
    pub completed_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TelemetryRunResponse {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub grounding_passed: bool,
    #[serde(default)]
    pub grounding_score: f64,
    #[serde(default)]
    pub max_rel_error_pct: f64,
    #[serde(default)]
    pub receipt: Option<TelemetryValidationReceiptProto>,
    #[serde(default)]
    pub server_ingested_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SyncedRiskPolicyWire {
    pub max_single_position_pct: f64,
    pub max_options_allocation_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_order_notional_usd: Option<f64>,
    pub max_daily_drawdown_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_daily_gross_notional_usd: Option<f64>,
    pub max_orders_per_cycle: usize,
    pub max_orders_per_day: usize,
    pub max_limit_collar_pct: f64,
    pub max_gross_leverage: f64,
    pub allow_options: bool,
    pub allow_short: bool,
    pub allow_short_options: bool,
    pub allow_margin: bool,
    pub allow_market_orders: bool,
    pub allow_stop_market_orders: bool,
    pub allow_extended_hours: bool,
    pub enforce_pdt_guard: bool,
    pub require_bracket_on_entry: bool,
    pub auto_place_exit_orders: bool,
    pub wash_sale_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncedNotificationsWire {
    pub notify_hub_configured: bool,
    pub bark_configured: bool,
}

/// Strictly non-secret snapshot of the user's active local AI trader configuration synced to
/// QuantVibe Cloud for read-only visibility in the Cloud UI.
/// Broker keys, LLM keys, gateway tokens, webhook URLs, and local filesystem paths are NEVER included.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SyncedAgentConfigSnapshot {
    pub schema_version: u32,
    pub agent_id: String,
    pub execution_env: String,
    pub autonomy_mode: String,
    pub adapter: String,
    pub harness: String,
    pub model: String,
    pub broker: String,
    pub template_slug: String,
    pub prompt_mode: String,
    #[serde(default)]
    pub enabled_prompt_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_system_prompt: Option<String>,
    pub interval_seconds: u64,
    pub exit_monitor_interval_secs: u64,
    pub schedule_mode: String,
    #[serde(default)]
    pub symbols: Vec<String>,
    pub benchmark_symbol: String,
    pub manage_only_configured_symbols: bool,
    pub sync_all_account_fills: bool,
    pub push_telemetry: bool,
    pub commit_intents: bool,
    pub upload_policy: String,
    pub paused: bool,
    pub kill_switch_active: bool,
    pub strict_swarm_only: bool,
    pub notifications: SyncedNotificationsWire,
    pub risk_policy: SyncedRiskPolicyWire,
    #[serde(default)]
    pub config_updated_at_utc: String,
    #[serde(default)]
    pub config_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryConfigSyncRequest {
    pub agent_id: String,
    pub idempotency_key: String,
    pub source: String,
    pub synced_at_utc: String,
    pub config: SyncedAgentConfigSnapshot,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TelemetryConfigSyncResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub config_sha256: String,
    #[serde(default)]
    pub server_ingested_at_utc: String,
}

/// Compact, liquid `>= 1 DTE` option contract pre-hydrated for cycle prompt context and
/// deterministic Dexter `<= 1.0%` numerical grounding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct HydratedOptionContract {
    pub occ_symbol: String,
    /// `"CALL"` or `"PUT"`.
    pub option_type: String,
    pub strike: f64,
    /// `"YYYY-MM-DD"`.
    pub expiration: String,
    /// Calendar days to expiration (strictly `>= 1`).
    pub dte: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bid: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<f64>,
    pub mark: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iv: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_interest: Option<u64>,
}

/// Curated pre-hydrated option chain slice for a single underlying symbol
/// (up to 4 ATM/near-OTM calls + 4 ATM/near-OTM puts, strictly `>= 1 DTE`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct HydratedOptionChain {
    pub underlying: String,
    pub spot_price: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub as_of_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pricing_source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<HydratedOptionContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub puts: Vec<HydratedOptionContract>,
}

impl HydratedOptionChain {
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty() && self.puts.is_empty()
    }

    pub fn all_contracts(&self) -> impl Iterator<Item = &HydratedOptionContract> {
        self.calls.iter().chain(self.puts.iter())
    }
}

/// Formats a canonical 16..=21-char OCC option symbol (e.g. `NVDA260619C00150000`) from
/// `(underlying, YYYY-MM-DD expiration, CALL|PUT, strike)` and verifies round-trip parsing.
pub fn format_occ_option_symbol(
    underlying: &str,
    expiration_yyyy_mm_dd: &str,
    option_type: &str,
    strike: f64,
) -> Option<String> {
    if !strike.is_finite() || strike <= 0.0 {
        return None;
    }
    let root: String = underlying
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if root.is_empty() || root.len() > 6 {
        return None;
    }
    let exp_clean = expiration_yyyy_mm_dd.trim();
    if exp_clean.len() < 10 {
        return None;
    }
    let date_part = &exp_clean[..10];
    let parts: Vec<&str> = date_part.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return None;
    }
    let yy = &parts[0][2..4];
    let mm = parts[1];
    let dd = parts[2];
    let cp = match option_type.trim().to_ascii_uppercase().as_str() {
        "C" | "CALL" => 'C',
        "P" | "PUT" => 'P',
        _ => return None,
    };
    let strike_millis = (strike * 1000.0).round();
    if !strike_millis.is_finite() || strike_millis <= 0.0 || strike_millis > 99_999_999.0 {
        return None;
    }
    let occ = format!("{root}{yy}{mm}{dd}{cp}{:08}", strike_millis as u64);
    crate::broker::alpaca::parse_occ_option_symbol_full(&occ)?;
    Some(occ)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GroundTruthPackProto {
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub symbol: String,
    #[serde(default)]
    pub as_of_utc: String,
    #[serde(default)]
    pub snapshot_sha256: String,
    /// `None` when the platform has no spot (`"spot_price": null`); trading that symbol then
    /// fails closed (missing positive spot) without breaking the rest of the pack.
    #[serde(default)]
    pub spot_price: Option<DecimalValue>,
    #[serde(default)]
    pub numeric_ground_truth: BTreeMap<String, f64>,
    #[serde(default)]
    pub decision_card_json: String,
    #[serde(default)]
    pub expires_at_utc: String,
    /// Optional compact curated slice of liquid `>= 1 DTE` option contracts pre-hydrated
    /// alongside this underlying's ground truth (for prompt context + Dexter grounding).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hydrated_options: Vec<HydratedOptionContract>,
}

impl GroundTruthPackProto {
    /// Strictly positive verified spot price, if any.
    pub fn spot_fixed(&self) -> Option<crate::decimal::FixedDecimal> {
        self.spot_price
            .as_ref()
            .and_then(|d| d.to_fixed().ok())
            .filter(|p| p.is_positive())
    }

    /// Spot as `f64` for grounding comparisons (`0.0` when absent).
    pub fn spot_f64(&self) -> f64 {
        self.spot_price.as_ref().map_or(0.0, |d| d.to_f64())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpViolationProto {
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub line: u32,
    pub column: u32,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StrategyTemplateVersionProto {
    #[serde(default)]
    pub template_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default, alias = "content_markdown")]
    pub system_prompt_md: String,
    #[serde(default)]
    pub risk_profile_json: String,
    /// Parsed risk profile object as returned by the Strategy Hub detail endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_profile: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_tool_list")]
    pub required_mcp_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub required_mcp_tools_json: String,
    #[serde(default)]
    pub params_schema_json: String,
    /// Parsed params schema object as returned by the Strategy Hub detail endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_schema: Option<Value>,
    #[serde(default)]
    pub dlp_scan_verdict: String,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub created_by_user_id: String,
    #[serde(default)]
    pub created_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StrategyTemplateProto {
    #[serde(default)]
    pub template_id: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub owner_user_id: String,
    #[serde(default)]
    pub visibility: String,
    #[serde(default)]
    pub is_system_default: bool,
    #[serde(default)]
    pub latest_version: String,
    #[serde(default, alias = "content_sha256")]
    pub latest_content_sha256: String,
    #[serde(default)]
    pub forked_from_template_id: String,
    #[serde(default)]
    pub forked_from_version: String,
    #[serde(default)]
    pub fork_count: i64,
    #[serde(default)]
    pub created_at_utc: String,
    #[serde(default)]
    pub updated_at_utc: String,
    #[serde(default)]
    pub versions: Vec<StrategyTemplateVersionProto>,
    /// Server-selected latest version (from the `{template, versions, latest}` detail wrapper).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<StrategyTemplateVersionProto>,
    /// Optional convenience field when a server includes flattened markdown at top level.
    #[serde(default, skip_serializing_if = "String::is_empty", alias = "content_markdown")]
    pub system_prompt_md: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recommended_adapter: String,
}

fn deserialize_tool_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<Value>::deserialize(deserializer)?;
    let arr = match raw {
        Some(Value::Array(arr)) => arr,
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s.trim()) {
            Ok(Value::Array(arr)) => arr,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    Ok(arr
        .into_iter()
        .filter_map(|v| match v {
            Value::String(s) => Some(s),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        })
        .collect())
}

impl StrategyTemplateVersionProto {
    /// Recomputes the platform's canonical `content_sha256` for this version (bit-for-bit parity
    /// with the Strategy Hub server: canonical JSON over prompt, risk profile, tools, schema).
    pub fn canonical_content_sha256(&self) -> String {
        let risk = if self.risk_profile_json.trim().is_empty() {
            self.risk_profile.clone()
        } else {
            Some(Value::String(self.risk_profile_json.clone()))
        };
        let tools = if self.required_mcp_tools_json.trim().is_empty() {
            Value::Array(
                self.required_mcp_tools
                    .iter()
                    .map(|t| Value::String(t.clone()))
                    .collect(),
            )
        } else {
            Value::String(self.required_mcp_tools_json.clone())
        };
        let schema = if self.params_schema_json.trim().is_empty() {
            self.params_schema.clone()
        } else {
            Some(Value::String(self.params_schema_json.clone()))
        };
        crate::templates::compute_template_content_sha256(
            &self.system_prompt_md,
            risk.as_ref(),
            Some(&tools),
            schema.as_ref(),
        )
    }
}

impl StrategyTemplateProto {
    /// Decodes a Strategy Hub template payload, accepting both the detail wrapper
    /// `{template, versions, latest}` and a flat template object.
    pub fn from_api_value(value: Value) -> Result<Self, serde_json::Error> {
        let Value::Object(mut map) = value else {
            return serde_json::from_value(value);
        };
        match map.remove("template") {
            Some(tpl_val @ Value::Object(_)) => {
                let mut tpl: StrategyTemplateProto = serde_json::from_value(tpl_val)?;
                if let Some(versions) = map.remove("versions") {
                    let parsed: Vec<StrategyTemplateVersionProto> = serde_json::from_value(versions)?;
                    if !parsed.is_empty() {
                        tpl.versions = parsed;
                    }
                }
                if let Some(latest) = map.remove("latest") {
                    if !latest.is_null() {
                        tpl.latest = Some(serde_json::from_value(latest)?);
                    }
                }
                Ok(tpl)
            }
            Some(other) => {
                map.insert("template".to_string(), other);
                serde_json::from_value(Value::Object(map))
            }
            None => serde_json::from_value(Value::Object(map)),
        }
    }

    /// Selects the active version: the server's explicit `latest`, else the entry matching
    /// `latest_version`, else the most recently created entry (never the oldest).
    pub fn latest_version_entry(&self) -> Option<&StrategyTemplateVersionProto> {
        let has_md = |v: &&StrategyTemplateVersionProto| !v.system_prompt_md.trim().is_empty();
        if let Some(latest) = self.latest.as_ref().filter(has_md) {
            return Some(latest);
        }
        if !self.latest_version.is_empty() {
            if let Some(v) = self
                .versions
                .iter()
                .filter(has_md)
                .find(|v| v.version == self.latest_version)
            {
                return Some(v);
            }
        }
        let mut best: Option<&StrategyTemplateVersionProto> = None;
        for v in self.versions.iter().filter(has_md) {
            if best.is_none_or(|b| v.created_at_utc > b.created_at_utc) {
                best = Some(v);
            }
        }
        best
    }

    /// Returns the active prompt Markdown from the latest version entry, falling back to the
    /// top-level `system_prompt_md` if present.
    pub fn latest_prompt_markdown(&self) -> Option<&str> {
        if let Some(v) = self.latest_version_entry() {
            return Some(v.system_prompt_md.as_str());
        }
        if !self.system_prompt_md.trim().is_empty() {
            return Some(self.system_prompt_md.as_str());
        }
        None
    }

    /// Server-published `content_sha256` of the active version.
    pub fn latest_sha256(&self) -> Option<&str> {
        if let Some(v) = self
            .latest_version_entry()
            .filter(|v| !v.content_sha256.trim().is_empty())
        {
            return Some(v.content_sha256.as_str());
        }
        if !self.latest_content_sha256.trim().is_empty() {
            return Some(self.latest_content_sha256.as_str());
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTemplateRequest {
    pub slug: String,
    pub name: String,
    pub summary: String,
    pub category: String,
    pub visibility: String,
    pub version: String,
    pub system_prompt_md: String,
    pub risk_profile_json: String,
    pub required_mcp_tools: Vec<String>,
    pub params_schema_json: String,
    pub changelog: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishTemplateVersionRequest {
    pub template_id: String,
    pub version: String,
    pub system_prompt_md: String,
    pub risk_profile_json: String,
    pub required_mcp_tools: Vec<String>,
    pub params_schema_json: String,
    pub changelog: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_env_wire_serializes_exact_proto_enum() {
        assert_eq!(
            serde_json::to_string(&ExecutionEnvWire::Paper).unwrap(),
            r#""EXECUTION_ENV_PAPER""#
        );
        assert_eq!(
            serde_json::to_string(&ExecutionEnvWire::Live).unwrap(),
            r#""EXECUTION_ENV_LIVE""#
        );
    }

    #[test]
    fn telemetry_fill_proto_wire_fields_match_contract() {
        let fill = TelemetryFillProto {
            client_fill_id: "fill-1".to_string(),
            intent_commit_id: "commit-1".to_string(),
            intent_reveal_nonce: "nonce-1".to_string(),
            symbol: "NVDA".to_string(),
            asset_type: "EQUITY".to_string(),
            side: "BUY".to_string(),
            order_type: "LIMIT".to_string(),
            quantity: DecimalValue::from_str_exact("5").unwrap(),
            fill_price: DecimalValue::from_str_exact("125.50").unwrap(),
            notional: DecimalValue::from_str_exact("627.50").unwrap(),
            fee: DecimalValue::ZERO,
            realized_pnl: DecimalValue::ZERO,
            option_type: String::new(),
            strike: None,
            expiration: String::new(),
            executed_at_utc: "2026-01-01T15:00:00Z".to_string(),
            broker_order_ref: "sim-1".to_string(),
            rationale: "VOS-1 entry".to_string(),
        };
        let v = serde_json::to_value(&fill).unwrap();
        assert_eq!(v["quantity"]["units"], 5);
        assert_eq!(v["fill_price"]["units"], 125);
        assert_eq!(v["fill_price"]["nanos"], 500_000_000);
        assert!(v.get("strike").is_none());
    }

    #[test]
    fn p1_7_decodes_template_wrapper_picks_latest_and_matches_server_canonical_sha() {
        let prompt = "# Custom\nLine 2 — \"alpha\" & β";
        let risk = serde_json::json!({"max_orders_per_cycle": 2, "allow_short": false});
        let tools = serde_json::json!(["get_live_quotes", "get_desk_card"]);
        let params = serde_json::json!({"window": 20, "alpha": 0.5});

        let expected_sha = "22228ef84c7753f296847c235f930942d0b71c5f04f7ea883b0b05f732844905";
        let wrapper = serde_json::json!({
            "template": {
                "template_id": "tpl_custom",
                "slug": "my-custom-alpha",
                "name": "Custom Alpha",
                "summary": "Summary",
                "category": "value",
                "latest_version": "2.0.0",
                "latest_content_sha256": expected_sha,
            },
            "versions": [
                {
                    "template_id": "tpl_custom",
                    "version": "1.0.0",
                    "content_sha256": "0000",
                    "system_prompt_md": "# Oldest",
                    "created_at_utc": "2026-01-01T00:00:00Z"
                },
                {
                    "template_id": "tpl_custom",
                    "version": "2.0.0",
                    "content_sha256": expected_sha,
                    "system_prompt_md": prompt,
                    "risk_profile": risk,
                    "required_mcp_tools": tools,
                    "params_schema": params,
                    "created_at_utc": "2026-02-01T00:00:00Z"
                }
            ],
            "latest": {
                "template_id": "tpl_custom",
                "version": "2.0.0",
                "content_sha256": expected_sha,
                "system_prompt_md": prompt,
                "risk_profile": risk,
                "required_mcp_tools": tools,
                "params_schema": params,
                "created_at_utc": "2026-02-01T00:00:00Z"
            }
        });
        let tpl = StrategyTemplateProto::from_api_value(wrapper).unwrap();
        assert_eq!(tpl.slug, "my-custom-alpha");
        let latest = tpl.latest_version_entry().unwrap();
        assert_eq!(latest.version, "2.0.0");
        assert_eq!(latest.canonical_content_sha256(), expected_sha);
        assert_eq!(tpl.latest_sha256(), Some(expected_sha));

        // Even without explicit `latest`, picks `latest_version` (not oldest!)
        let mut without_latest = tpl.clone();
        without_latest.latest = None;
        assert_eq!(without_latest.latest_version_entry().unwrap().version, "2.0.0");
    }

    #[test]
    fn p2_ground_truth_null_spot_price_deserializes_to_none_safely() {
        let raw = r#"{
            "snapshot_id": "gt-null-1",
            "symbol": "NVDA",
            "spot_price": null,
            "numeric_ground_truth": {"roic_5y_median": 28.4},
            "expires_at_utc": "2026-12-31T00:00:00Z"
        }"#;
        let pack: GroundTruthPackProto = serde_json::from_str(raw).unwrap();
        assert!(pack.spot_price.is_none());
        assert!(pack.spot_fixed().is_none());
        assert_eq!(pack.spot_f64(), 0.0);
    }
}
