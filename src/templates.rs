use crate::config::{AdapterKind, AgentConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const TPL_LONG_TERM_PLAYER: &str = include_str!("../templates/system-long-term-player.md");
const TPL_SHORT_TERM_ALPHA: &str = include_str!("../templates/system-short-term-alpha.md");
const TPL_VALUE_CORE: &str = include_str!("../templates/system-value-core.md");
const TPL_VALUE_CORE_QUANT: &str = include_str!("../templates/system-value-core-quant.md");
const TPL_TACTICAL_CORE: &str = include_str!("../templates/system-tactical-core.md");

#[derive(Debug, Error)]
pub enum TemplateError {
    #[error("missing YAML frontmatter delimited by `---`")]
    MissingFrontmatter,
    #[error("malformed YAML frontmatter on line {line}: {message}")]
    MalformedFrontmatter { line: usize, message: String },
    #[error("missing required frontmatter field `{0}`")]
    MissingField(&'static str),
    #[error("invalid frontmatter field `{field}`: {reason}")]
    InvalidField { field: String, reason: String },
    #[error("template `{0}` not found")]
    NotFound(String),
}

fn default_true_risk() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRiskProfile {
    pub allow_options: bool,
    pub allow_short: bool,
    pub max_single_position_pct: f64,
    pub max_options_allocation_pct: f64,
    pub max_orders_per_cycle: usize,
    pub allow_market_orders: bool,
    pub allow_stop_market_orders: bool,
    pub max_limit_collar_pct: f64,
    #[serde(default = "default_true_risk")]
    pub allow_extended_hours: bool,
    #[serde(default = "default_true_risk")]
    pub require_bracket_on_entry: bool,
    #[serde(default = "default_true_risk")]
    pub auto_place_exit_orders: bool,
    #[serde(default)]
    pub wash_sale_policy: crate::wash_sale::WashSalePolicy,
}

impl Default for TemplateRiskProfile {
    fn default() -> Self {
        Self {
            allow_options: false,
            allow_short: false,
            max_single_position_pct: 0.10,
            max_options_allocation_pct: 0.0,
            max_orders_per_cycle: 4,
            allow_market_orders: false,
            allow_stop_market_orders: false,
            max_limit_collar_pct: 0.05,
            allow_extended_hours: true,
            require_bracket_on_entry: true,
            auto_place_exit_orders: true,
            wash_sale_policy: crate::wash_sale::WashSalePolicy::Block,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedTemplate {
    pub slug: String,
    pub name: String,
    pub summary: String,
    pub category: String,
    pub version: String,
    pub recommended_adapter: AdapterKind,
    pub risk_profile: TemplateRiskProfile,
    pub required_mcp_tools: Vec<String>,
    pub body_markdown: String,
    pub raw_markdown: String,
    pub content_sha256: String,
}

pub fn compute_content_sha256(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hex::encode(hasher.finalize())
}

fn encode_json_string_ascii(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) <= 0x7E => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// Serializes a JSON value byte-identically to the platform's canonical encoder
/// (`json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`).
pub fn encode_canonical_json_ascii(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => encode_json_string_ascii(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_canonical_json_ascii(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_json_string_ascii(k, out);
                out.push(':');
                encode_canonical_json_ascii(v, out);
            }
            out.push('}');
        }
    }
}

fn canonical_json_obj_from_value(raw: Option<&Value>, fallback: Value) -> Value {
    match raw {
        None | Some(Value::Null) => fallback,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                fallback
            } else {
                serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| Value::String(s.clone()))
            }
        }
        Some(other) => other.clone(),
    }
}

/// Computes the platform Strategy Hub's canonical template `content_sha256`: SHA-256 over the
/// canonical ASCII JSON of `{system_prompt_md, risk_profile, required_mcp_tools, params_schema}`
/// (JSON-string fields are parsed; tool entries are trimmed strings; empty/`null` fall back to
/// `{}` / `[]`). Bit-for-bit parity with the server so remote templates verify cleanly.
pub fn compute_template_content_sha256(
    system_prompt_md: &str,
    risk_profile: Option<&Value>,
    required_mcp_tools: Option<&Value>,
    params_schema: Option<&Value>,
) -> String {
    let norm_risk = canonical_json_obj_from_value(risk_profile, Value::Object(Map::new()));
    let norm_tools: Vec<Value> =
        match canonical_json_obj_from_value(required_mcp_tools, Value::Array(Vec::new())) {
            Value::Array(arr) => arr
                .into_iter()
                .filter_map(|item| {
                    let s = match item {
                        Value::String(s) => s,
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => return None,
                    };
                    let clean = s.trim();
                    if clean.is_empty() {
                        None
                    } else {
                        Some(Value::String(clean.to_owned()))
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
    let norm_schema = canonical_json_obj_from_value(params_schema, Value::Object(Map::new()));
    let payload = json!({
        "system_prompt_md": system_prompt_md,
        "risk_profile": norm_risk,
        "required_mcp_tools": norm_tools,
        "params_schema": norm_schema,
    });
    let mut encoded = String::with_capacity(256 + system_prompt_md.len());
    encode_canonical_json_ascii(&payload, &mut encoded);
    let mut hasher = Sha256::new();
    hasher.update(encoded.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn get_bundled_template(slug: &str) -> Option<ParsedTemplate> {
    let normalized = AgentConfig::normalize_template_slug(slug);
    let raw = match normalized.as_str() {
        "system-long-term-player" => TPL_LONG_TERM_PLAYER,
        "system-short-term-alpha" => TPL_SHORT_TERM_ALPHA,
        "system-value-core" => TPL_VALUE_CORE,
        "system-value-core-quant" => TPL_VALUE_CORE_QUANT,
        "system-tactical-core" => TPL_TACTICAL_CORE,
        _ => return None,
    };
    parse_template_markdown(raw).ok()
}

pub fn list_bundled_templates() -> Vec<ParsedTemplate> {
    [
        TPL_LONG_TERM_PLAYER,
        TPL_SHORT_TERM_ALPHA,
        TPL_VALUE_CORE,
        TPL_VALUE_CORE_QUANT,
        TPL_TACTICAL_CORE,
    ]
    .iter()
    .map(|raw| parse_template_markdown(raw).expect("bundled template must parse cleanly"))
    .collect()
}

pub fn parse_template_markdown(raw: &str) -> Result<ParsedTemplate, TemplateError> {
    let normalized = raw.replace("\r\n", "\n");
    let content_sha256 = compute_content_sha256(&normalized);

    let trimmed_start = normalized.trim_start_matches('\u{feff}');
    let first_nl = trimmed_start
        .find('\n')
        .ok_or(TemplateError::MissingFrontmatter)?;
    if trimmed_start[..first_nl].trim() != "---" {
        return Err(TemplateError::MissingFrontmatter);
    }
    let after_first = &trimmed_start[first_nl + 1..];

    let mut frontmatter_end: Option<(usize, usize)> = None;
    let mut offset = 0usize;
    for raw_line in after_first.split_inclusive('\n') {
        let line_no_nl = raw_line.trim_end_matches('\n');
        if line_no_nl.trim() == "---" {
            frontmatter_end = Some((offset, offset + raw_line.len()));
            break;
        }
        offset += raw_line.len();
    }
    let Some((fm_end, body_start)) = frontmatter_end else {
        return Err(TemplateError::MissingFrontmatter);
    };

    let frontmatter = &after_first[..fm_end];
    let body_markdown = after_first[body_start..].trim().to_string();

    let mut slug = String::new();
    let mut name = String::new();
    let mut summary = String::new();
    let mut category = String::new();
    let mut version = "1.0.0".to_string();
    let mut recommended_adapter = AdapterKind::OpenAiCompatible;
    let mut risk_profile = TemplateRiskProfile::default();
    let mut required_mcp_tools: Vec<String> = Vec::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Root,
        RiskProfile,
        RequiredTools,
    }
    let mut section = Section::Root;

    for (idx, line) in frontmatter.lines().enumerate() {
        let line_no = idx + 2;
        let stripped_comment = strip_yaml_comment(line);
        let trimmed = stripped_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ').count();

        if indent == 0 {
            section = Section::Root;
            let Some((k, v)) = trimmed.split_once(':') else {
                return Err(TemplateError::MalformedFrontmatter {
                    line: line_no,
                    message: "expected `key: value`".to_string(),
                });
            };
            let key = k.trim();
            let val = unquote_yaml(v.trim());
            match key {
                "slug" => slug = val,
                "name" => name = val,
                "summary" => summary = val,
                "category" => category = val,
                "version" => version = val,
                "recommended_adapter" => {
                    recommended_adapter =
                        AdapterKind::parse(&val).map_err(|reason| TemplateError::InvalidField {
                            field: "recommended_adapter".into(),
                            reason,
                        })?;
                }
                "risk_profile" => {
                    section = Section::RiskProfile;
                }
                "required_mcp_tools" => {
                    if val.starts_with('[') && val.ends_with(']') {
                        for item in val[1..val.len() - 1].split(',') {
                            let t = unquote_yaml(item.trim());
                            if !t.is_empty() {
                                required_mcp_tools.push(t);
                            }
                        }
                    } else {
                        section = Section::RequiredTools;
                    }
                }
                _ => {}
            }
        } else {
            match section {
                Section::RiskProfile => {
                    let Some((k, v)) = trimmed.split_once(':') else {
                        return Err(TemplateError::MalformedFrontmatter {
                            line: line_no,
                            message: "expected indented `key: value` in risk_profile".to_string(),
                        });
                    };
                    let key = k.trim();
                    let val = unquote_yaml(v.trim());
                    match key {
                        "allow_options" => {
                            risk_profile.allow_options = parse_yaml_bool(key, &val)?;
                        }
                        "allow_short" => {
                            risk_profile.allow_short = parse_yaml_bool(key, &val)?;
                        }
                        "max_single_position_pct" => {
                            risk_profile.max_single_position_pct = parse_yaml_f64(key, &val)?;
                        }
                        "max_options_allocation_pct" => {
                            risk_profile.max_options_allocation_pct = parse_yaml_f64(key, &val)?;
                        }
                        "max_orders_per_cycle" => {
                            risk_profile.max_orders_per_cycle = parse_yaml_usize(key, &val)?;
                        }
                        "allow_market_orders" => {
                            risk_profile.allow_market_orders = parse_yaml_bool(key, &val)?;
                        }
                        "allow_stop_market_orders" => {
                            risk_profile.allow_stop_market_orders = parse_yaml_bool(key, &val)?;
                        }
                        "max_limit_collar_pct" => {
                            risk_profile.max_limit_collar_pct = parse_yaml_f64(key, &val)?;
                        }
                        "allow_extended_hours" => {
                            risk_profile.allow_extended_hours = parse_yaml_bool(key, &val)?;
                        }
                        "require_bracket_on_entry" | "require_protective_exit_on_entry" => {
                            risk_profile.require_bracket_on_entry = parse_yaml_bool(key, &val)?;
                        }
                        "auto_place_exit_orders" => {
                            risk_profile.auto_place_exit_orders = parse_yaml_bool(key, &val)?;
                        }
                        "wash_sale_policy" => {
                            let clean = unquote_yaml(val.trim());
                            risk_profile.wash_sale_policy =
                                crate::wash_sale::WashSalePolicy::parse_str(&clean).map_err(
                                    |reason| TemplateError::InvalidField {
                                        field: "wash_sale_policy".to_string(),
                                        reason,
                                    },
                                )?;
                        }
                        _ => {}
                    }
                }
                Section::RequiredTools => {
                    if let Some(item) = trimmed.strip_prefix('-') {
                        let tool = unquote_yaml(item.trim());
                        if !tool.is_empty() {
                            required_mcp_tools.push(tool);
                        }
                    }
                }
                Section::Root => {}
            }
        }
    }

    if slug.is_empty() {
        return Err(TemplateError::MissingField("slug"));
    }
    if name.is_empty() {
        return Err(TemplateError::MissingField("name"));
    }
    validate_ratio_field(
        "max_single_position_pct",
        risk_profile.max_single_position_pct,
        0.0,
        1.0,
    )?;
    validate_ratio_field(
        "max_options_allocation_pct",
        risk_profile.max_options_allocation_pct,
        0.0,
        1.0,
    )?;
    validate_ratio_field(
        "max_limit_collar_pct",
        risk_profile.max_limit_collar_pct,
        0.0,
        0.5,
    )?;

    Ok(ParsedTemplate {
        slug,
        name,
        summary,
        category,
        version,
        recommended_adapter,
        risk_profile,
        required_mcp_tools,
        body_markdown,
        raw_markdown: normalized,
        content_sha256,
    })
}

fn validate_ratio_field(
    field: &str,
    val: f64,
    min: f64,
    max: f64,
) -> Result<(), TemplateError> {
    if !val.is_finite() || val < min || val > max {
        return Err(TemplateError::InvalidField {
            field: field.into(),
            reason: format!("must be finite and within [{min}, {max}], got {val}"),
        });
    }
    Ok(())
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double && escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_yaml(s: &str) -> String {
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        inner
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
            .replace("\\n", "\n")
    } else if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        s[1..s.len() - 1].replace("''", "'")
    } else {
        s.to_string()
    }
}

fn parse_yaml_bool(field: &str, v: &str) -> Result<bool, TemplateError> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        other => Err(TemplateError::InvalidField {
            field: field.into(),
            reason: format!("invalid boolean `{other}`"),
        }),
    }
}

fn parse_yaml_f64(field: &str, v: &str) -> Result<f64, TemplateError> {
    v.parse::<f64>().map_err(|e| TemplateError::InvalidField {
        field: field.into(),
        reason: e.to_string(),
    })
}

fn parse_yaml_usize(field: &str, v: &str) -> Result<usize, TemplateError> {
    v.parse::<usize>().map_err(|e| TemplateError::InvalidField {
        field: field.into(),
        reason: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_five_bundled_templates_parse_and_resolve_with_short_and_canonical_slugs() {
        let all = list_bundled_templates();
        assert_eq!(all.len(), 5);

        let pairs = [
            ("long-term-player", "system-long-term-player", AdapterKind::OpenAiCompatible),
            ("short-term-alpha", "system-short-term-alpha", AdapterKind::OpenAiCompatible),
            ("value-core", "system-value-core", AdapterKind::OpenAiCompatible),
            ("value-core-quant", "system-value-core-quant", AdapterKind::Deterministic),
            ("tactical-core", "system-tactical-core", AdapterKind::Deterministic),
        ];

        for (short, canonical, expected_adapter) in pairs {
            let t1 = get_bundled_template(short).expect("short alias must resolve");
            let t2 = get_bundled_template(canonical).expect("canonical slug must resolve");
            assert_eq!(t1.slug, canonical);
            assert_eq!(t1.content_sha256, t2.content_sha256);
            assert_eq!(t1.content_sha256.len(), 64);
            assert_eq!(t1.recommended_adapter, expected_adapter);
            assert!(!t1.risk_profile.allow_market_orders);
            assert!(!t1.risk_profile.allow_stop_market_orders);
            assert!(!t1.body_markdown.is_empty());
        }
    }

    #[test]
    fn yaml_frontmatter_handles_crlf_trailing_spaces_escaped_quotes_and_rejects_bad_bounds() {
        let md = "---  \r\nslug: custom-test\r\nname: \"Alpha: \\\"Quoted\\\" #1\" # trailing comment\r\nsummary: 'Colons: ok'\r\ncategory: value\r\nversion: 1.0.0\r\nrecommended_adapter: deterministic\r\nrisk_profile:\r\n  max_single_position_pct: 0.25\r\n---   \r\n\r\n# Body\r\nRule 1.\r\n";
        let parsed = parse_template_markdown(md).unwrap();
        assert_eq!(parsed.slug, "custom-test");
        assert_eq!(parsed.name, "Alpha: \"Quoted\" #1");
        assert_eq!(parsed.summary, "Colons: ok");
        assert!((parsed.risk_profile.max_single_position_pct - 0.25).abs() < 1e-9);
        assert!(parsed.body_markdown.contains("Rule 1."));

        let bad_bounds = "---\nslug: bad\nname: Bad\nrisk_profile:\n  max_single_position_pct: 1.5\n---\nBody\n";
        assert!(matches!(
            parse_template_markdown(bad_bounds),
            Err(TemplateError::InvalidField { .. })
        ));
    }
}
