use crate::adapters::{
    compact_desk_cards_for_prompt, decision_output_contract_prompt,
    effective_buy_funds_prompt_banner, hydrated_options_prompt_banner, parse_adapter_decision_json,
    unprotected_holdings_prompt_banner, wash_sale_cooldown_prompt_banner,
    watched_symbols_prompt_banner, AdapterDecision, AdapterError, CycleContext, DecisionAdapter,
};
use crate::dlp::redact_secrets;
use async_trait::async_trait;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const DEFAULT_CODEX_TIMEOUT_SECS: u64 = 180;

/// Standard vendor-neutral opt-out environment variables enforced on child Codex CLI processes
/// so official vendor telemetry, OTLP export, and update pings stay OFF by default without
/// affecting QuantVibe's own user-initiated run/trajectory uploads (`push_run`).
pub const VENDOR_PRIVACY_OPT_OUT_ENV: &[(&str, &str)] = &[
    ("DO_NOT_TRACK", "1"),
    ("OTEL_SDK_DISABLED", "true"),
    ("OTEL_TRACES_EXPORTER", "none"),
    ("OTEL_METRICS_EXPORTER", "none"),
    ("OTEL_LOGS_EXPORTER", "none"),
    ("NO_UPDATE_NOTIFIER", "1"),
];

/// Verified `-c key=value` Codex CLI overrides disabling official vendor analytics, feedback,
/// OTLP export, startup update checks, disk history persistence, and cross-run memories.
pub const CODEX_PRIVACY_CLI_OVERRIDES: &[&str] = &[
    "check_for_update_on_startup=false",
    "analytics.enabled=false",
    "feedback.enabled=false",
    "otel.exporter=\"none\"",
    "otel.trace_exporter=\"none\"",
    "otel.metrics_exporter=\"none\"",
    "otel.log_user_prompt=false",
    "otel.log_agent_responses=false",
    "history.persistence=\"none\"",
    "memories.generate_memories=false",
    "memories.use_memories=false",
    "features.memories=false",
    "features.external_agent_memory_import=false",
];

const EPHEMERAL_CODEX_PRIVACY_CONFIG_TOML: &str = "\
check_for_update_on_startup = false\n\n\
[analytics]\n\
enabled = false\n\n\
[feedback]\n\
enabled = false\n\n\
[otel]\n\
exporter = \"none\"\n\
trace_exporter = \"none\"\n\
metrics_exporter = \"none\"\n\
log_user_prompt = false\n\
log_agent_responses = false\n\
log_sse_deltas = false\n\
log_guardian_assessments = false\n\n\
[history]\n\
persistence = \"none\"\n\
max_bytes = 0\n\n\
[memories]\n\
generate_memories = false\n\
use_memories = false\n\
dedicated_tools = false\n\
no_memories_if_mcp_or_web_search = true\n\
max_raw_memories_for_consolidation = 0\n\
max_unused_days = 0\n\
max_rollouts_per_startup = 0\n\n\
[features]\n\
memories = false\n\
external_agent_memory_import = false\n\
analytics_plan_history = false\n\
runtime_metrics = false\n\
in_app_updates = false\n\
plugin_discovery_prefetch = false\n\
plugin_sharing = false\n\
recommended_plugins = false\n\
daemon_auto_start = false\n";

/// Explicit safe environment allowlist forwarded to Codex CLI child processes.
/// Broker credentials (`ALPACA_*`, `APCA_*`, `*BROKER*`) are NEVER permitted.
pub const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "QUANTVIBE_API_KEY",
    "QUANTVIBE_API_BASE_URL",
    "QUANTVIBE_MCP_BASE_URL",
];

/// Constructs a strictly sanitized environment map for child CLI processes.
/// Uses an explicit allowlist AND unconditionally strips any key containing
/// `ALPACA`, `APCA`, or `BROKER` (case-insensitive).
pub fn build_sanitized_child_env(parent_env: &[(String, String)]) -> Vec<(String, String)> {
    parent_env
        .iter()
        .filter(|(k, _)| {
            let upper = k.to_ascii_uppercase();
            if upper.contains("ALPACA")
                || upper.contains("APCA")
                || upper.contains("BROKER")
                || upper.contains("GATEWAY")
            {
                return false;
            }
            CHILD_ENV_ALLOWLIST.contains(&k.as_str())
        })
        .cloned()
        .collect()
}

/// Local Codex CLI adapter wired to `quant-agent mcp-serve` with strict broker
/// environment stripping (`Command::env_clear()` + explicit allowlist).
#[derive(Debug, Clone)]
pub struct CodexCliAdapter {
    codex_bin: String,
    model: Option<String>,
    api_base_url: Option<String>,
    mcp_base_url: Option<String>,
    timeout: Duration,
}

impl CodexCliAdapter {
    pub fn new(codex_bin: Option<String>, model: Option<String>) -> Self {
        let bin = codex_bin
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("CODEX_BIN").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "codex".to_string());
        let cleaned_model = model.filter(|s| !s.trim().is_empty());
        let timeout_secs = std::env::var("QUANT_AGENT_CODEX_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_CODEX_TIMEOUT_SECS);
        Self {
            codex_bin: bin,
            model: cleaned_model,
            api_base_url: None,
            mcp_base_url: None,
            timeout: Duration::from_secs(timeout_secs),
        }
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

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn codex_bin(&self) -> &str {
        &self.codex_bin
    }
}

pub fn build_codex_prompt(ctx: &CycleContext) -> Result<String, AdapterError> {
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
    Ok(format!(
        "You are running inside the local `quant-agent` zero-custody runtime.\n\
         Read-only MCP research bridge: `quant-agent mcp-serve` (configured as MCP server `quantvibe`).\n\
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
        decision_output_contract_prompt("codex_cli"),
        context_json
    ))
}

/// Build the canonical `codex exec` argv for `CodexCliAdapter` with `--ephemeral` and all
/// verified telemetry/analytics/feedback/OTLP/history/memories-off overrides enabled by default.
pub fn build_codex_exec_args(mcp_cmd_cfg: &str, model: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "exec".to_string(),
        "--sandbox".to_string(),
        "read-only".to_string(),
        "--skip-git-repo-check".to_string(),
        "--ephemeral".to_string(),
    ];
    for &override_kv in CODEX_PRIVACY_CLI_OVERRIDES {
        args.push("-c".to_string());
        args.push(override_kv.to_string());
    }
    args.push("-c".to_string());
    args.push(mcp_cmd_cfg.to_string());
    args.push("-c".to_string());
    args.push(r#"mcp_servers.quantvibe.args=["mcp-serve"]"#.to_string());
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--model".to_string());
        args.push(m.to_string());
    }
    args.push("-".to_string());
    args
}

#[cfg(unix)]
fn set_mode_best_effort(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode_best_effort(_path: &Path, _mode: u32) {}

fn upsert_env(env: &mut Vec<(String, String)>, key: &str, val: impl Into<String>) {
    let v = val.into();
    if let Some((_, existing)) = env.iter_mut().find(|(k, _)| k == key) {
        *existing = v;
    } else {
        env.push((key.to_string(), v));
    }
}

/// Stage an isolated ephemeral `codex_home/`, `home/`, and `tmp/` inside `isolated_root`
/// with a hardened `config.toml` (telemetry/OTLP/history/memories OFF) and enforce
/// vendor-neutral opt-out env vars on `sanitized`. Never copies prior history, sessions,
/// or memory files from host `~/.codex`.
fn stage_ephemeral_codex_env(
    isolated_root: &Path,
    sanitized: &mut Vec<(String, String)>,
    host_home: Option<&str>,
) -> std::io::Result<PathBuf> {
    let codex_home = isolated_root.join("codex_home");
    let home_dir = isolated_root.join("home");
    let tmp_dir = isolated_root.join("tmp");
    for d in [&codex_home, &home_dir, &tmp_dir] {
        fs::create_dir_all(d)?;
        set_mode_best_effort(d, 0o700);
    }

    let cfg_path = codex_home.join("config.toml");
    fs::write(&cfg_path, EPHEMERAL_CODEX_PRIVACY_CONFIG_TOML)?;
    set_mode_best_effort(&cfg_path, 0o600);

    // If authenticating via host Codex OAuth/auth.json instead of OPENAI_API_KEY, copy ONLY
    // the regular non-symlink auth.json (never history.jsonl, sessions/, memories/, or config.toml).
    let has_api_key = sanitized
        .iter()
        .any(|(k, v)| k == "OPENAI_API_KEY" && !v.trim().is_empty());
    if !has_api_key {
        if let Some(hh) = host_home.map(str::trim).filter(|s| !s.is_empty()) {
            let src_auth = Path::new(hh).join(".codex").join("auth.json");
            if let Ok(meta) = fs::symlink_metadata(&src_auth) {
                if !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0 {
                    let dst_auth = codex_home.join("auth.json");
                    if fs::copy(&src_auth, &dst_auth).is_ok() {
                        set_mode_best_effort(&dst_auth, 0o600);
                    }
                }
            }
        }
    }

    sanitized.retain(|(k, _)| !k.starts_with("OTEL_EXPORTER_OTLP_"));
    upsert_env(sanitized, "CODEX_HOME", codex_home.to_string_lossy().into_owned());
    upsert_env(sanitized, "HOME", home_dir.to_string_lossy().into_owned());
    upsert_env(
        sanitized,
        "XDG_CONFIG_HOME",
        home_dir.join(".config").to_string_lossy().into_owned(),
    );
    upsert_env(
        sanitized,
        "XDG_DATA_HOME",
        home_dir
            .join(".local")
            .join("share")
            .to_string_lossy()
            .into_owned(),
    );
    upsert_env(
        sanitized,
        "XDG_CACHE_HOME",
        home_dir.join(".cache").to_string_lossy().into_owned(),
    );
    let tmp_str = tmp_dir.to_string_lossy().into_owned();
    upsert_env(sanitized, "TMPDIR", tmp_str.clone());
    upsert_env(sanitized, "TEMP", tmp_str.clone());
    upsert_env(sanitized, "TMP", tmp_str);
    for &(k, v) in VENDOR_PRIVACY_OPT_OUT_ENV {
        upsert_env(sanitized, k, v);
    }

    Ok(codex_home)
}

#[async_trait]
impl DecisionAdapter for CodexCliAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let parent_env: Vec<(String, String)> = std::env::vars().collect();
        let host_home = parent_env
            .iter()
            .find(|(k, _)| k == "HOME")
            .map(|(_, v)| v.clone());
        let mut sanitized = build_sanitized_child_env(&parent_env);
        if let Some(ref api_url) = self.api_base_url {
            if !sanitized.iter().any(|(k, _)| k == "QUANTVIBE_API_BASE_URL") {
                sanitized.push(("QUANTVIBE_API_BASE_URL".to_string(), api_url.clone()));
            }
        }
        if let Some(ref mcp_url) = self.mcp_base_url {
            if !sanitized.iter().any(|(k, _)| k == "QUANTVIBE_MCP_BASE_URL") {
                sanitized.push(("QUANTVIBE_MCP_BASE_URL".to_string(), mcp_url.clone()));
            }
        }

        let prompt = build_codex_prompt(ctx)?;

        let quant_agent_cmd = resolve_quant_agent_bin();
        let mcp_cmd_cfg = format!(
            "mcp_servers.quantvibe.command={}",
            serde_json::to_string(&quant_agent_cmd).unwrap_or_else(|_| "\"quant-agent\"".into())
        );

        // P1-3 + privacy isolation: Spawn Codex CLI in an isolated empty temp dir with
        // `--sandbox read-only`, `--ephemeral`, hardened ephemeral `CODEX_HOME`, and official
        // telemetry/memory/history OFF by default so it can NEVER read `./.env` or build
        // persistent cross-run memory/history on disk.
        let isolated_dir = tempfile::Builder::new()
            .prefix("quant-agent-codex-")
            .tempdir()?;
        stage_ephemeral_codex_env(isolated_dir.path(), &mut sanitized, host_home.as_deref())?;
        let args = build_codex_exec_args(&mcp_cmd_cfg, self.model.as_deref());

        let mut cmd = Command::new(&self.codex_bin);
        cmd.env_clear()
            .envs(sanitized)
            .current_dir(isolated_dir.path())
            .kill_on_drop(true);
        cmd.args(&args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            AdapterError::Process(format!(
                "failed to spawn Codex CLI `{}`: {e}",
                self.codex_bin
            ))
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(prompt.as_bytes()).await?;
            stdin.shutdown().await?;
        }

        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(res) => res?,
            Err(_) => {
                return Err(AdapterError::Timeout(format!(
                    "codex CLI `{}` exceeded {}s timeout",
                    self.codex_bin,
                    self.timeout.as_secs()
                )));
            }
        };
        drop(isolated_dir);

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AdapterError::Process(format!(
                "codex CLI exited with status {}: {}",
                output.status,
                redact_secrets(stderr.trim(), &[])
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_adapter_decision_json(&stdout, ctx, "codex_cli")
    }

    fn name(&self) -> &'static str {
        "codex_cli"
    }
}

fn resolve_quant_agent_bin() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if exe
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "quant-agent")
        {
            return exe.to_string_lossy().to_string();
        }
    }
    "quant-agent".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_child_env_strips_all_broker_vars_and_preserves_safe_allowlist() {
        let parent = vec![
            ("PATH".into(), "/usr/bin".into()),
            ("HOME".into(), "/home/trader".into()),
            ("OPENAI_API_KEY".into(), "sk-test-allowed".into()),
            ("QUANTVIBE_API_KEY".into(), "qv_test_allowed".into()),
            ("ALPACA_API_KEY".into(), "PK1234567890SECRET".into()),
            ("ALPACA_SECRET_KEY".into(), "super-secret-alpaca".into()),
            ("APCA_API_KEY_ID".into(), "PK0000000000".into()),
            ("APCA_API_SECRET_KEY".into(), "secret-apca".into()),
            ("ALPACA_PAPER".into(), "true".into()),
            ("MY_BROKER_TOKEN".into(), "broker-secret".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "not-allowlisted".into()),
        ];

        let sanitized = build_sanitized_child_env(&parent);
        let keys: Vec<&str> = sanitized.iter().map(|(k, _)| k.as_str()).collect();

        assert!(keys.contains(&"PATH"));
        assert!(keys.contains(&"HOME"));
        assert!(keys.contains(&"OPENAI_API_KEY"));
        assert!(keys.contains(&"QUANTVIBE_API_KEY"));

        for forbidden in [
            "ALPACA_API_KEY",
            "ALPACA_SECRET_KEY",
            "APCA_API_KEY_ID",
            "APCA_API_SECRET_KEY",
            "ALPACA_PAPER",
            "MY_BROKER_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !keys.contains(&forbidden),
                "forbidden env var `{forbidden}` leaked into sanitized child env"
            );
        }
    }

    #[test]
    fn codex_cli_args_and_ephemeral_stage_disable_vendor_telemetry_history_and_memories() {
        let args = build_codex_exec_args(
            r#"mcp_servers.quantvibe.command="quant-agent""#,
            Some("gpt-6.2-sol"),
        );
        assert!(args.contains(&"--ephemeral".to_string()));
        assert!(args.contains(&"read-only".to_string()));
        for &ov in CODEX_PRIVACY_CLI_OVERRIDES {
            assert!(
                args.iter().any(|a| a == ov),
                "missing privacy/memory-off CLI override `{ov}` in {args:?}"
            );
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_host_home = tmp.path().join("fake_host_home");
        fs::create_dir_all(fake_host_home.join(".codex/memories")).unwrap();
        fs::write(
            fake_host_home.join(".codex/auth.json"),
            r#"{"OPENAI_API_KEY":"sk-oauth-only"}"#,
        )
        .unwrap();
        fs::write(fake_host_home.join(".codex/history.jsonl"), "stale-history\n").unwrap();
        fs::write(fake_host_home.join(".codex/memories/m.md"), "stale-memory").unwrap();

        let isolated = tmp.path().join("iso");
        fs::create_dir_all(&isolated).unwrap();
        let mut env = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("DO_NOT_TRACK".to_string(), "0".to_string()),
            ("OTEL_SDK_DISABLED".to_string(), "false".to_string()),
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT".to_string(),
                "https://otlp.invalid".to_string(),
            ),
        ];
        let codex_home =
            stage_ephemeral_codex_env(&isolated, &mut env, Some(fake_host_home.to_str().unwrap()))
                .expect("stage ephemeral codex env");

        assert!(codex_home.join("auth.json").is_file());
        assert!(!codex_home.join("history.jsonl").exists());
        assert!(!codex_home.join("memories").exists());
        let cfg = fs::read_to_string(codex_home.join("config.toml")).unwrap();
        assert!(cfg.contains("check_for_update_on_startup = false"));
        assert!(cfg.contains("[analytics]\nenabled = false"));
        assert!(cfg.contains("[feedback]\nenabled = false"));
        assert!(cfg.contains("exporter = \"none\""));
        assert!(cfg.contains("persistence = \"none\""));
        assert!(cfg.contains("generate_memories = false"));
        assert!(cfg.contains("use_memories = false"));
        assert!(cfg.contains("memories = false"));

        let env_map: std::collections::HashMap<&str, &str> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(env_map.get("DO_NOT_TRACK"), Some(&"1"));
        assert_eq!(env_map.get("OTEL_SDK_DISABLED"), Some(&"true"));
        assert_eq!(env_map.get("OTEL_TRACES_EXPORTER"), Some(&"none"));
        assert_eq!(env_map.get("OTEL_METRICS_EXPORTER"), Some(&"none"));
        assert_eq!(env_map.get("OTEL_LOGS_EXPORTER"), Some(&"none"));
        assert_eq!(env_map.get("NO_UPDATE_NOTIFIER"), Some(&"1"));
        assert!(!env_map.contains_key("OTEL_EXPORTER_OTLP_ENDPOINT"));
        assert_eq!(
            env_map.get("CODEX_HOME"),
            Some(&codex_home.to_string_lossy().as_ref())
        );
        assert_ne!(
            env_map.get("HOME"),
            Some(&fake_host_home.to_string_lossy().as_ref())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn codex_cli_adapter_disables_vendor_telemetry_while_preserving_run_trajectory_capture() {
        use crate::decimal::{DecimalValue, FixedDecimal};
        use crate::risk::{AccountSnapshot, RiskPolicy};
        use crate::templates::get_bundled_template;
        use crate::wire::GroundTruthPackProto;
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let probe_path = tmp.path().join("codex_cli_probe.json");
        let fake_codex = tmp.path().join("fake_codex.sh");
        let script = format!(
            r#"#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
_ = sys.stdin.read()
ch = os.environ.get("CODEX_HOME", "")
cfg = Path(ch, "config.toml").read_text(encoding="utf-8") if ch else ""
Path({probe:?}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "do_not_track": os.environ.get("DO_NOT_TRACK"),
    "otel_sdk_disabled": os.environ.get("OTEL_SDK_DISABLED"),
    "no_update_notifier": os.environ.get("NO_UPDATE_NOTIFIER"),
    "codex_home": ch,
    "config_toml": cfg,
}}), encoding="utf-8")
decision = {{
    "orders": [],
    "cited_metrics": {{"roic_5y_median": 28.4}},
    "run_analysis": {{
        "schema_version": 1,
        "decision_mode": "codex_cli",
        "thinking_process": [
            {{
                "step": 1,
                "phase": "valuation",
                "title": "Margin of safety check",
                "reasoning": "AAPL ROIC 28.4% verified; wait for deeper margin of safety.",
                "conclusion": "Disciplined stand-pat after ground-truth check."
            }}
        ]
    }}
}}
print(json.dumps(decision))
"#,
            probe = probe_path.to_string_lossy()
        );
        fs::write(&fake_codex, script).unwrap();
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

        let template = get_bundled_template("system-value-core").unwrap();
        let risk_policy =
            RiskPolicy::from_template_and_overrides(&template.risk_profile, &Default::default())
                .unwrap();
        let mut gt_metrics = BTreeMap::new();
        gt_metrics.insert("roic_5y_median".to_string(), 28.4);
        let mut ground_truth = BTreeMap::new();
        ground_truth.insert(
            "AAPL".to_string(),
            GroundTruthPackProto {
                snapshot_id: "gt-aapl-001".to_string(),
                symbol: "AAPL".to_string(),
                as_of_utc: "2026-01-01T15:00:00Z".to_string(),
                snapshot_sha256: "abc123".to_string(),
                spot_price: Some(DecimalValue::from_str_exact("195.50").unwrap()),
                numeric_ground_truth: gt_metrics,
                decision_card_json: String::new(),
                expires_at_utc: "2026-01-01T16:00:00Z".to_string(),
                hydrated_options: Vec::new(),
            },
        );
        let ctx = CycleContext {
            run_id: "run-codex-privacy-1".to_string(),
            agent_id: "ag_value-core".to_string(),
            template,
            account: AccountSnapshot {
                as_of_utc: "2026-01-01T15:00:00Z".to_string(),
                equity_nav: FixedDecimal::from_str_exact("100000").unwrap(),
                cash: FixedDecimal::from_str_exact("100000").unwrap(),
                buying_power: FixedDecimal::from_str_exact("100000").unwrap(),
                last_equity: FixedDecimal::from_str_exact("100000").unwrap(),
                ..Default::default()
            },
            open_orders: Vec::new(),
            quotes: BTreeMap::new(),
            ground_truth,
            desk_cards: BTreeMap::new(),
            symbols: vec!["AAPL".to_string()],
            benchmark_symbol: "SPY".to_string(),
            risk_policy,
            market_session: None,
            permission_summary: None,
            permission_feedback: Vec::new(),
            unprotected_holdings: Vec::new(),
            wash_sale_cooldowns: Vec::new(),
            watched_symbols: Vec::new(),
            option_chains: BTreeMap::new(),
        };

        let adapter = CodexCliAdapter::new(
            Some(fake_codex.to_string_lossy().into_owned()),
            Some("gpt-6.2-sol".to_string()),
        );
        let decision = adapter
            .decide(&ctx)
            .await
            .expect("codex_cli adapter decision must succeed");

        // User-initiated QuantVibe run/trajectory upload fields remain completely intact.
        assert_eq!(decision.run_analysis.decision_mode, "codex_cli");
        assert!(!decision.run_analysis.thinking_process.is_empty());
        assert_eq!(decision.run_analysis.thinking_process[0].phase, "valuation");
        assert!(decision.run_analysis.thinking_process[0]
            .reasoning
            .contains("AAPL ROIC 28.4%"));
        assert!(decision.run_analysis.thinking_process[0]
            .conclusion
            .contains("Disciplined stand-pat"));
        assert_eq!(decision.cited_metrics.get("roic_5y_median"), Some(&28.4));

        // Official Codex vendor telemetry, history, and persistent memory were OFF & ephemeral dir cleaned up.
        let probe: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&probe_path).unwrap()).unwrap();
        assert_eq!(probe["do_not_track"], "1");
        assert_eq!(probe["otel_sdk_disabled"], "true");
        assert_eq!(probe["no_update_notifier"], "1");
        let argv: Vec<&str> = probe["argv"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(argv.contains(&"--ephemeral"));
        assert!(argv.contains(&"analytics.enabled=false"));
        assert!(argv.contains(&"history.persistence=\"none\""));
        assert!(argv.contains(&"memories.generate_memories=false"));
        assert!(argv.contains(&"memories.use_memories=false"));
        assert!(argv.contains(&"features.memories=false"));
        assert!(probe["config_toml"]
            .as_str()
            .unwrap()
            .contains("check_for_update_on_startup = false"));
        let eph_codex_home = PathBuf::from(probe["codex_home"].as_str().unwrap());
        assert!(
            !eph_codex_home.exists(),
            "ephemeral codex_home must be cleaned up after decide(): {:?}",
            eph_codex_home
        );
    }
}
