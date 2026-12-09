use crate::adapters::agent_swarm::{AgentSwarmAdapter, SwarmAdapterMode};
use crate::adapters::codex::build_sanitized_child_env;
use crate::approvals::ApprovalQueue;
use crate::broker::alpaca::resolve_alpaca_endpoint;
use crate::broker::Broker;
use crate::config::{
    load_effective_config, AdapterKind, AgentConfig, BrokerKind, ExecutionEnv, UploadPolicy,
    DEFAULT_TEMPLATE_SLUG, DEFAULT_UI_BIND,
};
use crate::dlp::{redact_secrets, scan_text, DlpScanMode};
use crate::engine::{
    build_adapter_from_config, build_adapter_from_config_with_secrets, build_broker_from_config,
    build_broker_from_config_with_secrets, env_flag_is_truthy, is_kill_switch_active,
    is_turbo_revoked, resolve_template, resolve_velocity_ledger_path, run_once_cycle, CycleOptions,
};
use crate::exit_manager::{
    spawn_callback_listener, spawn_exit_monitor_task, FillCallbackHandlerContext,
};
use crate::mcp_server::run_stdio_server;
use crate::permission::{
    classify_policy_diff, compute_sliding_window_totals, PermissionPolicyConfig, PolicyDiffKind,
    VelocityLedger,
};
use crate::quantvibe_client::{assert_no_broker_headers, QuantVibeClient};
use crate::risk::RiskPolicy;
use crate::secrets::{resolve_secret_or_env, SecretKeyName};
use crate::state::RuntimeStateStore;
use crate::templates::{get_bundled_template, list_bundled_templates, parse_template_markdown};
use crate::ui::{spawn_ui_server, UiControlState};
use crate::ui_config::{apply_ui_overrides, UiOverridesStore};
use crate::wire::{CreateTemplateRequest, StrategyTemplateProto};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "quant-agent",
    version,
    about = "Zero-custody open-source BYOA trading runtime and read-only MCP bridge"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scaffold a local workspace (`agent_config.txtpb` and `.env.example`)
    Init(InitArgs),
    /// Run security, config hygiene, API, broker, and self-test diagnostics
    Doctor(DoctorArgs),
    /// Execute a single trading & telemetry cycle
    Run(RunArgs),
    /// Run continuously on `interval_seconds` with embedded local Web UI and graceful SIGINT/SIGTERM shutdown
    Daemon(DaemonArgs),
    /// Start the local Pure-Rust Web UI control center (and optional trading scheduler)
    Ui(UiArgs),
    /// Start the strictly read-only stdio JSON-RPC 2.0 MCP research server
    McpServe(McpServeArgs),
    /// Manage and publish strategy templates
    Template(TemplateArgs),
    /// Inspect, approve, or reject pending Stage B human-review trade intents
    Approvals(ApprovalsArgs),
    /// Inspect or instantly revoke/restore Stage B Turbo Mode autonomy (0ms local sentinel)
    Turbo(TurboArgs),
    /// Engage, clear, or inspect the 0ms local emergency kill-switch sentinel
    KillSwitch(KillSwitchArgs),
    /// Validate or diff Stage B `TradePermissionPolicy v2` configurations
    Policy(PolicyArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Strategy template slug (canonical `system-<slug>` or short alias `<slug>`; defaults to Long-Term Agent)
    #[arg(long, default_value = DEFAULT_TEMPLATE_SLUG)]
    pub template: String,
    /// Target output directory
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// Agent identifier
    #[arg(long)]
    pub agent_id: Option<String>,
    /// Overwrite existing files in target directory
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Unlock live Alpaca doctor checks (requires execution_env=live, alpaca_paper=false, and confirmation lock)
    #[arg(long, default_value_t = false)]
    pub allow_live: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Run a single decision cycle and exit
    #[arg(long, default_value_t = false)]
    pub once: bool,
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Evaluate decisions, risk checks, and grounding without submitting broker orders
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Disable outbound telemetry pushes for this cycle
    #[arg(long, default_value_t = false)]
    pub no_telemetry: bool,
    /// Unlock live broker execution (requires execution_env=live AND alpaca_paper=false)
    #[arg(long, default_value_t = false)]
    pub allow_live: bool,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Optional path to `agent_config.txtpb` (auto-resolves env & /etc/quantvibe when omitted)
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Disable outbound telemetry pushes
    #[arg(long, default_value_t = false)]
    pub no_telemetry: bool,
    /// Unlock live broker execution (requires execution_env=live AND alpaca_paper=false)
    #[arg(long, default_value_t = false)]
    pub allow_live: bool,
    /// Local Web UI bind address (e.g. `127.0.0.1:8787`, or `QUANTVIBE_UI_BIND`)
    #[arg(long)]
    pub ui_bind: Option<String>,
    /// Disable the embedded local Web UI server
    #[arg(long, default_value_t = false)]
    pub no_ui: bool,
    /// Dedicated bind address for HMAC-signed fill callbacks in headless `--no-ui` mode (e.g. `0.0.0.0:8789`)
    #[arg(long, env = "QUANTVIBE_CALLBACK_BIND")]
    pub callback_bind: Option<String>,
    /// Reachable callback URL registered with `quantvibe-trade-gateway` (e.g. `http://quant-agent:8787/v1/callbacks/order-filled`)
    #[arg(long, env = "QUANTVIBE_FILL_CALLBACK_URL")]
    pub fill_callback_url: Option<String>,
    /// Independent post-order fill monitor polling interval in seconds (default 60s, decoupled from AI cycle)
    #[arg(long, env = "QUANTVIBE_EXIT_MONITOR_INTERVAL_SECS")]
    pub exit_monitor_interval_secs: Option<u64>,
}

#[derive(Debug, Args)]
pub struct UiArgs {
    /// Optional path to `agent_config.txtpb` (auto-resolves env & /etc/quantvibe when omitted)
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Local Web UI bind address (default `127.0.0.1:8787`, env `QUANTVIBE_UI_BIND`)
    #[arg(long, env = "QUANTVIBE_UI_BIND", default_value = DEFAULT_UI_BIND)]
    pub ui_bind: String,
    /// Disable outbound telemetry pushes
    #[arg(long, default_value_t = false)]
    pub no_telemetry: bool,
    /// Unlock live broker execution (requires execution_env=live AND confirmation lock)
    #[arg(long, default_value_t = false)]
    pub allow_live: bool,
    /// Serve the Web UI only without automatic background trading cycles (manual Run Cycle Now still works)
    #[arg(long, default_value_t = false)]
    pub no_scheduler: bool,
}

#[derive(Debug, Args)]
pub struct McpServeArgs {
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TemplateArgs {
    #[command(subcommand)]
    pub command: TemplateSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum TemplateSubcommand {
    /// Validate (DLP + prompt injection scan) and publish a Markdown strategy template
    Publish(TemplatePublishArgs),
    /// List bundled public system strategy templates
    List,
}

#[derive(Debug, Args)]
pub struct TemplatePublishArgs {
    /// Path to Markdown strategy template file with YAML frontmatter
    pub file: PathBuf,
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Override template slug from frontmatter
    #[arg(long)]
    pub slug: Option<String>,
    /// Override template display name from frontmatter
    #[arg(long)]
    pub name: Option<String>,
    /// Override template version from frontmatter
    #[arg(long)]
    pub version: Option<String>,
    /// Visibility (`public` or `private`)
    #[arg(long, default_value = "public")]
    pub visibility: String,
    /// Optional release changelog note
    #[arg(long, default_value = "Initial template release")]
    pub changelog: String,
    /// Run full frontmatter + DLP + prompt-injection validation without sending HTTP request
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ApprovalsArgs {
    #[command(subcommand)]
    pub command: ApprovalsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ApprovalsSubcommand {
    /// List pending and historical human-review trade intents
    List(ApprovalsListArgs),
    /// Verify SHA-256, live quote collar, and Stage A risk checks, then submit an approved intent
    Approve(ApprovalsApproveArgs),
    /// Reject and cancel a pending human-review trade intent
    Reject(ApprovalsRejectArgs),
}

#[derive(Debug, Args)]
pub struct ApprovalsListArgs {
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ApprovalsApproveArgs {
    /// Pending approval `intent_id` (from `quant-agent approvals list`)
    pub id: String,
    /// Required exact `intent_sha256` hash to prevent approving a tampered or wrong order
    #[arg(long)]
    pub sha256: String,
    /// Mandatory explicit confirmation flag for LIVE real-money intents
    #[arg(long, default_value_t = false)]
    pub confirm_live: bool,
    /// Unlock live broker connection (required alongside --confirm-live for LIVE intents)
    #[arg(long, default_value_t = false)]
    pub allow_live: bool,
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ApprovalsRejectArgs {
    /// Pending approval `intent_id`
    pub id: String,
    /// Optional operator reason
    #[arg(long)]
    pub reason: Option<String>,
    /// Optional path to `agent_config.txtpb`
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TurboArgs {
    #[command(subcommand)]
    pub command: TurboSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum TurboSubcommand {
    /// Show configured Turbo Mode, lease expiry, policy hash, and rolling velocity totals
    Status {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Immediately revoke Turbo Mode via 0ms local sentinel file (reverts to HUMAN_REVIEW)
    Revoke {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Clear the local Turbo revocation sentinel file
    Restore {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct KillSwitchArgs {
    #[command(subcommand)]
    pub command: KillSwitchSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum KillSwitchSubcommand {
    /// Engage 0ms local kill-switch sentinel file (halts all risk-increasing orders)
    On {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Clear local kill-switch sentinel file
    Off {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print current kill-switch status
    Status {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicySubcommand {
    /// Validate Stage B TradePermissionPolicy v2 and print canonical policy_sha256
    Validate {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Classify diff between current and candidate policy (TIGHTENED vs UNCHANGED vs LOOSENED)
    Diff {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        candidate: PathBuf,
    },
}

pub async fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init(args) => handle_init(args),
        Commands::Doctor(args) => handle_doctor(args).await,
        Commands::Run(args) => handle_run(args).await,
        Commands::Daemon(args) => handle_daemon(args).await,
        Commands::Ui(args) => handle_ui(args).await,
        Commands::McpServe(args) => handle_mcp_serve(args).await,
        Commands::Template(args) => match args.command {
            TemplateSubcommand::List => {
                for tpl in list_bundled_templates() {
                    println!(
                        "{:<26} adapter={:<18} category={:<30} v{}",
                        tpl.slug, tpl.recommended_adapter, tpl.category, tpl.version
                    );
                }
                Ok(())
            }
            TemplateSubcommand::Publish(pub_args) => handle_template_publish(pub_args).await,
        },
        Commands::Approvals(args) => handle_approvals(args).await,
        Commands::Turbo(args) => handle_turbo(args),
        Commands::KillSwitch(args) => handle_kill_switch(args),
        Commands::Policy(args) => handle_policy(args),
    }
}

pub fn handle_init(args: InitArgs) -> Result<()> {
    let normalized = AgentConfig::normalize_template_slug(&args.template);
    let Some(tpl) = get_bundled_template(&normalized) else {
        let available: Vec<String> = list_bundled_templates()
            .into_iter()
            .map(|t| t.slug)
            .collect();
        bail!(
            "unknown template `{}`; available bundled templates: {}",
            args.template,
            available.join(", ")
        );
    };

    fs::create_dir_all(&args.dir)
        .with_context(|| format!("failed to create directory {}", args.dir.display()))?;

    let agent_id = args
        .agent_id
        .unwrap_or_else(|| format!("byoa-{}", tpl.slug.trim_start_matches("system-")));

    let config_path = args.dir.join("agent_config.txtpb");
    let env_path = args.dir.join(".env.example");

    for path in [&config_path, &env_path] {
        if path.exists() && !args.force {
            bail!(
                "refusing to overwrite existing file {} (pass --force to overwrite)",
                path.display()
            );
        }
    }

    let effective_adapter = if tpl.recommended_adapter == AdapterKind::Deterministic {
        AdapterKind::Deterministic
    } else {
        AdapterKind::OpenAiCompatible
    };

    let llm_lines = if effective_adapter == AdapterKind::Deterministic {
        "# Zero-LLM deterministic mode: no LLM key or sidecar required.\nopenai_base_url: \"\"\nopenai_model: \"\"".to_string()
    } else {
        "# OpenAI-compatible BYOK LLM API (default 2-container Docker mode; or switch adapter to `agent_acp` / `agent_codex` / `deterministic`).\n\
         openai_base_url: \"https://api.openai.com/v1\"\n\
         openai_model: \"gpt-5-mini\"\n\
         # Optional isolated AI sidecar over Protobuf (when adapter is `agent_acp` | `agent_codex` | `agent_swarm`):\n\
         # swarm_endpoint: \"http://agent-acp:7777\"\n\
         # swarm_harness: \"auto\""
            .to_string()
    };

    let config_content = format!(
        "# QuantVibe BYOA Agent Configuration (Non-Secret Protobuf Text Format)\n\
         # SECRET ISOLATION:\n\
         #   - `quant-agent` holds ONLY QUANTVIBE_API_KEY + TRADE_GATEWAY_TOKEN + optional AGENT_AI_API_KEY (saved via write-only local Web UI).\n\
         #   - `quantvibe-trade-gateway` holds ONLY broker API keys and enforces all trade guardrails, mandatory GTC brackets, preferences & alerts.\n\
         #   - Optional isolated `agent-acp` / `agent-codex` sidecars keep LLM keys strictly outside `quant-agent` when QUANTVIBE_STRICT_SWARM_ONLY=1.\n\n\
         agent_id: \"{agent_id}\"\n\
         template_slug: \"{}\"\n\
         adapter: \"{}\"\n\
         interval_seconds: 900\n\
         execution_env: \"paper\"\n\
         api_base_url: \"https://api.quantvibe.app\"\n\
         mcp_base_url: \"https://mcp.quantvibe.app\"\n\
         alpaca_paper: true\n\
         ui_bind: \"{DEFAULT_UI_BIND}\"\n\
         {llm_lines}\n\n\
         # Mandatory Protobuf Trade API Gateway (broker keys & trade guardrails live strictly in the gateway)\n\
         broker: \"trade_gateway\"\n\
         trade_gateway_url: \"http://quantvibe-trade-gateway:8788\"\n\
         # Watchlist (leave empty for automatic discovery + curated liquid core fallback)\n\
         symbols: []\n\
         benchmark_symbol: \"SPY\"\n\
         push_telemetry: true\n\
         commit_intents: true\n\
         starting_cash_usd: 10000.0\n",
        tpl.slug,
        effective_adapter.as_str()
    );

    let env_content = "# QuantVibe Agent Secrets (KEEP LOCAL — NEVER COMMIT .env)\n\
         # STRICT BROKER ISOLATION: broker keys belong ONLY in quantvibe-trade-gateway.\n\
         # AGENT_AI_API_KEY (or OPENAI_API_KEY) is used for BYOK LLM inference or forwarded to an isolated agent-swarm sidecar.\n\
         # You can also save/rotate these keys via the local write-only Web UI (http://127.0.0.1:8787).\n\n\
         QUANTVIBE_API_KEY=\n\
         TRADE_GATEWAY_URL=http://quantvibe-trade-gateway:8788\n\
         TRADE_GATEWAY_TOKEN=\n\
         AGENT_AI_API_KEY=\n\
         # Optional shared auth token for agent-swarm orchestrator:\n\
         # QUANTVIBE_SWARM_TOKEN=\n\
         # Optional personal push alerts (HTTPS Bark URL or self-hosted NotifyHub):\n\
         # QUANT_BARK_URL=https://api.day.app/YOUR_BARK_DEVICE_KEY\n\
         # Local Web UI bind address (default 127.0.0.1:8787):\n\
         # QUANTVIBE_UI_BIND=127.0.0.1:8787\n";

    fs::write(&config_path, config_content)?;
    fs::write(&env_path, env_content)?;

    println!("Initialized quant-agent workspace in {}", args.dir.display());
    println!("  template : {} ({})", tpl.slug, tpl.name);
    println!("  adapter  : {}", effective_adapter);
    println!("  config   : {}", config_path.display());
    println!("  env      : {}", env_path.display());
    Ok(())
}

async fn handle_doctor(args: DoctorArgs) -> Result<()> {
    let mut failures = 0usize;

    // 1. Config resolution & secret hygiene
    let (mut cfg, resolved_path) = match load_effective_config(args.config.as_deref()) {
        Ok(pair) => {
            let src = pair
                .1
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<defaults + env>".to_string());
            println!("[OK]   config hygiene & validation ({src})");
            pair
        }
        Err(err) => {
            println!(
                "[FAIL] config hygiene & validation: {}",
                redact_secrets(&err.to_string(), &[])
            );
            bail!("doctor failed on configuration check");
        }
    };
    if let Ok(ov) = UiOverridesStore::from_config(&cfg).load() {
        apply_ui_overrides(&mut cfg, &ov);
    }

    // 2. Adapter readiness (Zero-LLM deterministic mode passes cleanly with no OpenAI vars)
    match cfg.adapter {
        AdapterKind::Deterministic => {
            println!(
                "[OK]   adapter: deterministic ($0 LLM mode — OPENAI_API_KEY / openai_model not required)"
            );
        }
        AdapterKind::OpenAiCompatible => {
            let has_key = resolve_secret_or_env(SecretKeyName::AgentAiApiKey).is_some()
                || std::env::var("OPENAI_API_KEY")
                    .ok()
                    .is_some_and(|v| !v.trim().is_empty());
            if has_key {
                println!(
                    "[OK]   adapter: openai_compatible (base_url={}, model={})",
                    cfg.openai_base_url, cfg.openai_model
                );
            } else {
                println!(
                    "[FAIL] adapter: openai_compatible requires AGENT_AI_API_KEY or OPENAI_API_KEY (or switch to deterministic / agent_acp / agent_codex)"
                );
                failures += 1;
            }
        }
        AdapterKind::CodexCli => {
            let bin = std::env::var("CODEX_BIN").unwrap_or_else(|_| "codex".to_string());
            println!("[OK]   adapter: codex_cli (bin={bin})");
        }
        AdapterKind::McpExternal => {
            match crate::adapters::mcp_external::McpExternalAdapter::validate_loopback_addr(
                &cfg.mcp_external_bind,
            ) {
                Ok(addr) => println!("[OK]   adapter: mcp_external (loopback bind={addr})"),
                Err(err) => {
                    println!("[FAIL] adapter: mcp_external bind validation failed: {err}");
                    failures += 1;
                }
            }
        }
        AdapterKind::AgentSwarm | AdapterKind::AgentCodex | AdapterKind::AgentAcp => {
            let mode = match cfg.adapter {
                AdapterKind::AgentCodex => SwarmAdapterMode::Codex,
                AdapterKind::AgentAcp => SwarmAdapterMode::Acp,
                _ => SwarmAdapterMode::Swarm,
            };
            let auth_token = resolve_secret_or_env(SecretKeyName::QuantvibeSwarmToken).or_else(
                || {
                    std::env::var("AGENT_SWARM_TOKEN")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                },
            );
            let probe_res = match (cfg.effective_swarm_endpoint(), cfg.effective_swarm_harness()) {
                (Some(endpoint), Ok(harness)) => {
                    match AgentSwarmAdapter::new(
                        mode,
                        endpoint.clone(),
                        harness,
                        cfg.effective_swarm_model(),
                        auth_token,
                    ) {
                        Ok(adapter) => match adapter.probe_health().await {
                            Ok(rep) => Ok((endpoint, rep)),
                            Err(err) => Err(format!("endpoint `{endpoint}` unreachable: {err}")),
                        },
                        Err(err) => Err(err.to_string()),
                    }
                }
                (None, _) => Err(
                    "swarm_endpoint (or QUANTVIBE_SWARM_ENDPOINT) is required for agent_swarm adapter"
                        .to_string(),
                ),
                (_, Err(err)) => Err(err.to_string()),
            };
            match probe_res {
                Ok((endpoint, rep)) => println!(
                    "[OK]   adapter: {} (endpoint={}, harness={}, healthz={}, slots={}/{} idle, queue_depth={}, live_sessions={})",
                    cfg.adapter,
                    endpoint,
                    rep.configured_harness,
                    rep.healthz_status,
                    rep.idle_slots,
                    rep.slots_total,
                    rep.queue_depth,
                    rep.live_sessions
                ),
                Err(msg) => {
                    println!(
                        "[FAIL] adapter: {} probe failed: {}",
                        cfg.adapter,
                        redact_secrets(&msg, &[])
                    );
                    failures += 1;
                }
            }
        }
    }

    // 3. Zero-credential-egress header guard self-test
    let mut dirty_headers = HeaderMap::new();
    dirty_headers.insert(
        HeaderName::from_static("apca-api-key-id"),
        HeaderValue::from_static("PKTEST00000000000000"),
    );
    if assert_no_broker_headers(&dirty_headers).is_err() {
        println!("[OK]   zero-credential-egress self-test (APCA-* header blocked)");
    } else {
        println!("[FAIL] zero-credential-egress self-test did not block APCA-* header");
        failures += 1;
    }

    // 4. Child-process broker env-stripping self-test
    let synthetic_env = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("ALPACA_API_KEY".to_string(), "PK_SYNTHETIC_KEY".to_string()),
        (
            "ALPACA_SECRET_KEY".to_string(),
            "SYNTHETIC_SECRET".to_string(),
        ),
        ("APCA_API_SECRET_KEY".to_string(), "SYNTHETIC_APCA".to_string()),
        ("QUANTVIBE_API_KEY".to_string(), "qv_test_safe".to_string()),
    ];
    let sanitized = build_sanitized_child_env(&synthetic_env);
    let leaked = sanitized.iter().any(|(k, _)| {
        let up = k.to_ascii_uppercase();
        up.contains("ALPACA") || up.contains("APCA") || up.contains("BROKER")
    });
    if !leaked && sanitized.iter().any(|(k, _)| k == "PATH") {
        println!("[OK]   child-env broker stripping self-test (all ALPACA_*/APCA_* stripped)");
    } else {
        println!("[FAIL] child-env broker stripping self-test failed");
        failures += 1;
    }

    // 5. Local DLP self-test (blocks synthetic secret and emits zero secret characters)
    let synthetic_secret = "sk-proj-SyntheticDoctorCheckValue1234567890";
    let dlp_report = scan_text(synthetic_secret, DlpScanMode::TelemetryPayload);
    let dlp_leaked = dlp_report
        .violations
        .iter()
        .any(|v| v.message.contains(synthetic_secret));
    if !dlp_report.passed && !dlp_leaked {
        println!("[OK]   local DLP scrubber self-test (secret blocked, 0 chars leaked)");
    } else {
        println!("[FAIL] local DLP scrubber self-test failed");
        failures += 1;
    }

    // 6. Live Safety 4-Lock Gate self-test
    let locked_no_flag = resolve_alpaca_endpoint(ExecutionEnv::Live, false, false, true).is_err();
    let locked_no_confirm =
        resolve_alpaca_endpoint(ExecutionEnv::Live, false, true, false).is_err();
    if locked_no_flag && locked_no_confirm {
        println!(
            "[OK]   live safety 4-lock gate self-test (live blocked without --allow-live AND confirmation lock)"
        );
    } else {
        println!("[FAIL] live safety 4-lock gate self-test failed");
        failures += 1;
    }

    // 6b. Upload policy, kill-switch & Stage B permission policy summary
    let mode_banner = if cfg.execution_env == ExecutionEnv::Live {
        "[LIVE REAL-MONEY]"
    } else {
        "[PAPER]"
    };
    println!(
        "[INFO] mode: {mode_banner} | upload_policy={} | kill_switch_active={} | permission_rules={}",
        cfg.upload_policy,
        is_kill_switch_active(&cfg),
        cfg.permission_policy.as_ref().map_or(0, |p| p.rules.len())
    );

    // 7. QuantVibe API connectivity check (only fails if QUANTVIBE_API_KEY is explicitly set and fails)
    let qv_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey);
    match cfg.validate_telemetry_policy(qv_key.is_some(), false, false) {
        Ok(()) => {
            let scope = if qv_key.is_some() && cfg.upload_policy != UploadPolicy::LocalOnly {
                "mandatory Cloud full-account reporting active"
            } else {
                "local/anonymous mode"
            };
            println!(
                "[OK]   telemetry policy: push_telemetry={} ({scope})",
                cfg.push_telemetry
            );
        }
        Err(err) => {
            println!("[FAIL] telemetry policy: {err}");
            failures += 1;
        }
    }
    let client = QuantVibeClient::from_config(&cfg, qv_key.clone())?;
    if qv_key.is_some() {
        match client.check_health_and_scope().await {
            Ok(msg) => println!("[OK]   QuantVibe API: {msg}"),
            Err(err) => {
                println!(
                    "[FAIL] QuantVibe API connectivity/scope check failed: {}",
                    redact_secrets(&err.to_string(), &[])
                );
                failures += 1;
            }
        }
    } else {
        println!(
            "[INFO] QuantVibe API: QUANTVIBE_API_KEY not set (standalone mode — platform intel & telemetry skipped; local broker quotes active)"
        );
    }

    // 8. Local broker check (strictly requires real Alpaca credentials; no paper_sim fallback)
    let doctor_opts = CycleOptions {
        dry_run: false,
        no_telemetry: true,
        allow_live: args.allow_live,
    };
    match build_broker_from_config(&cfg, doctor_opts) {
        Ok(broker) => {
            let resolved_url = broker.resolved_base_url().unwrap_or("<local>");
            let broker_banner = if broker.is_live() {
                "[LIVE REAL-MONEY]"
            } else {
                "[PAPER]"
            };
            match broker.health_check().await {
                Ok(status) => {
                    println!("[OK]   local broker {broker_banner} ({resolved_url}): {status}");
                }
                Err(err) => {
                    println!(
                        "[FAIL] local broker {broker_banner} ({resolved_url}) health check failed: {}",
                        redact_secrets(&err.to_string(), &[])
                    );
                    failures += 1;
                }
            }
        }
        Err(err) => {
            println!(
                "[FAIL] local broker check failed: {}",
                redact_secrets(&err.to_string(), &[])
            );
            failures += 1;
        }
    }

    let queue_path = crate::state::resolve_approval_queue_path(&cfg);
    let ledger_path = resolve_velocity_ledger_path(&cfg);
    let state_path = crate::state::resolve_runtime_state_path(&cfg);
    for (label, path) in [
        ("approval_queue", &queue_path),
        ("velocity_ledger", &ledger_path),
        ("runtime_state", &state_path),
    ] {
        match crate::state::probe_state_path_writable(path) {
            Ok(()) => {
                if cfg.execution_env == ExecutionEnv::Live && crate::state::path_looks_ephemeral(path) {
                    println!(
                        "[FAIL] state {label} ({}) resolves to an ephemeral/relative path in LIVE mode (mount persistent storage and configure an explicit path)",
                        path.display()
                    );
                    failures += 1;
                } else {
                    println!("[OK]   state {label} writable ({})", path.display());
                }
            }
            Err(err) => {
                println!("[FAIL] state {label} ({}) is not writable: {err}", path.display());
                failures += 1;
            }
        }
    }

    let _ = resolved_path;
    if failures > 0 {
        bail!("doctor completed with {failures} failure(s)");
    }
    println!("All quant-agent doctor checks passed.");
    Ok(())
}

async fn handle_run(args: RunArgs) -> Result<()> {
    let (mut cfg, _resolved) = load_effective_config(args.config.as_deref())?;
    if let Ok(ov) = UiOverridesStore::from_config(&cfg).load() {
        apply_ui_overrides(&mut cfg, &ov);
    }
    let qv_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey);
    let opts = CycleOptions {
        dry_run: args.dry_run,
        no_telemetry: args.no_telemetry,
        allow_live: args.allow_live,
    };
    cfg.validate_telemetry_policy(qv_key.is_some(), opts.no_telemetry, opts.dry_run)?;
    let client = QuantVibeClient::from_config(&cfg, qv_key)?;
    let broker = build_broker_from_config(&cfg, opts)?;
    let adapter = build_adapter_from_config(&cfg)?;
    tracing::debug!(once = args.once, dry_run = args.dry_run, "executing single quant-agent cycle");

    let summary = run_once_cycle(&cfg, &client, broker.as_ref(), adapter.as_ref(), opts).await?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

async fn handle_ui(args: UiArgs) -> Result<()> {
    let (base_cfg, resolved) = load_effective_config(args.config.as_deref())?;
    run_daemon_loop(
        base_cfg,
        resolved,
        args.allow_live,
        args.no_telemetry,
        Some(args.ui_bind),
        true,
        true,
        !args.no_scheduler,
    )
    .await
}

async fn handle_daemon(args: DaemonArgs) -> Result<()> {
    let (mut base_cfg, resolved) = load_effective_config(args.config.as_deref())?;
    if let Some(cb_bind) = args.callback_bind.filter(|s| !s.trim().is_empty()) {
        base_cfg.callback_bind = Some(cb_bind);
    }
    if let Some(cb_url) = args.fill_callback_url.filter(|s| !s.trim().is_empty()) {
        base_cfg.fill_callback_url = Some(cb_url);
    }
    if let Some(secs) = args.exit_monitor_interval_secs {
        base_cfg.exit_monitor_interval_secs = secs.max(5);
    }
    let wait_for_setup = env_flag_is_truthy("QUANTVIBE_UI_WAIT_FOR_SETUP");
    let explicit_ui_bind = args.ui_bind.is_some();
    let ui_bind = if args.no_ui {
        None
    } else {
        let candidate = args
            .ui_bind
            .unwrap_or_else(|| base_cfg.ui_bind.clone())
            .trim()
            .to_string();
        if candidate.is_empty() {
            None
        } else {
            Some(candidate)
        }
    };
    run_daemon_loop(
        base_cfg,
        resolved,
        args.allow_live,
        args.no_telemetry,
        ui_bind,
        explicit_ui_bind,
        wait_for_setup,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon_loop(
    base_cfg: AgentConfig,
    resolved: Option<PathBuf>,
    allow_live: bool,
    no_telemetry: bool,
    ui_bind: Option<String>,
    require_ui_bind: bool,
    wait_for_setup: bool,
    scheduler_enabled: bool,
) -> Result<()> {
    let ui_bind_display = ui_bind
        .clone()
        .unwrap_or_else(|| "disabled".to_string());
    let control = Arc::new(UiControlState::from_config(
        base_cfg.clone(),
        ui_bind_display.clone(),
        allow_live,
        no_telemetry,
        scheduler_enabled,
    ));

    let (initial_cfg, initial_ov) = control.effective_config_and_overrides();
    tracing::info!(
        agent_id = %initial_cfg.agent_id,
        template = %initial_cfg.normalized_template_slug(),
        adapter = %initial_cfg.adapter,
        execution_env = %initial_cfg.execution_env,
        interval_seconds = initial_cfg.interval_seconds,
        ui_bind = %ui_bind_display,
        wait_for_setup,
        scheduler_enabled,
        config_path = ?resolved,
        "starting quant-agent daemon"
    );

    let opts = CycleOptions {
        dry_run: false,
        no_telemetry,
        allow_live,
    };

    // Fail-closed paper_sim rejection ALWAYS applies regardless of wait_for_setup.
    if initial_cfg.broker == Some(BrokerKind::PaperSim) {
        bail!(
            "broker `paper_sim` is strictly limited to `--dry-run` simulation previews and unit tests; configure `broker: \"trade_gateway\"` with TRADE_GATEWAY_URL"
        );
    }

    // Standard CLI fail-closed startup verification when NOT in interactive Web UI setup-wait mode.
    if !wait_for_setup {
        let qv_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey);
        initial_cfg.validate_telemetry_policy(qv_key.is_some(), opts.no_telemetry, opts.dry_run)?;
        let _client = QuantVibeClient::from_config(&initial_cfg, qv_key)?;
        let startup_broker = build_broker_from_config(&initial_cfg, opts)?;
        let _startup_adapter = build_adapter_from_config(&initial_cfg)?;

        if crate::permission::velocity_ledger_enforced(
            initial_cfg.permission_policy.as_ref(),
            initial_cfg.execution_env,
            opts.allow_live,
        ) {
            for (label, path) in [
                ("approval_queue", crate::state::resolve_approval_queue_path(&initial_cfg)),
                ("velocity_ledger", resolve_velocity_ledger_path(&initial_cfg)),
                ("runtime_state", crate::state::resolve_runtime_state_path(&initial_cfg)),
            ] {
                crate::state::probe_state_path_writable(&path).with_context(|| {
                    format!(
                        "daemon startup state writability probe failed for {label} at {}",
                        path.display()
                    )
                })?;
                if initial_cfg.execution_env == ExecutionEnv::Live
                    && crate::state::path_looks_ephemeral(&path)
                {
                    tracing::warn!(
                        label,
                        path = %path.display(),
                        "LIVE state path appears ephemeral; mount a persistent volume for velocity/approvals"
                    );
                }
            }
        }
        let health = startup_broker
            .health_check()
            .await
            .context("daemon startup broker health_check failed")?;
        tracing::info!(broker = %startup_broker.name(), health = %health, "verified runtime broker backend");
    }

    // Install single pre-loop SIGINT/SIGTERM signal watcher so active cycles finish cleanly.
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    // Start embedded pure-Rust local Web UI server when enabled.
    let mut ui_handle = None;
    if let Some(ref bind_addr) = ui_bind {
        match spawn_ui_server(bind_addr, Arc::clone(&control), shutdown_rx.clone()).await {
            Ok(handle) => {
                tracing::info!(
                    addr = %handle.local_addr,
                    "local quant-agent Web UI listening (write-only credential vault enabled)"
                );
                ui_handle = Some(handle);
            }
            Err(err) => {
                if require_ui_bind || wait_for_setup {
                    bail!("{err}");
                }
                tracing::warn!(
                    bind_addr = %bind_addr,
                    error = %err,
                    "local Web UI bind unavailable; continuing daemon without Web UI (pass --ui-bind to customize)"
                );
            }
        }
    }

    // Push initial non-secret local config snapshot to Cloud UI on startup (non-blocking, best-effort)
    // so Cloud UI displays live local config immediately even before the first cycle completes.
    {
        let startup_ctl = Arc::clone(&control);
        tokio::spawn(async move {
            match crate::ui::sync_config_to_cloud(&startup_ctl, "startup").await {
                Ok(Some(resp)) => tracing::info!(
                    config_sha256 = %resp.config_sha256,
                    "synced initial local agent configuration snapshot to QuantVibe Cloud"
                ),
                Ok(None) => {}
                Err(err) => tracing::debug!(
                    error = %err,
                    "initial cloud config sync deferred until next cycle or UI save"
                ),
            }
        });
    }

    // Start standalone HMAC-authenticated fill callback listener when `--no-ui` is used with `--callback-bind`,
    // register `fill_callback_url` with `trade-gateway`, and launch the independent 60s background fill monitor!
    let mut callback_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut exit_monitor_handle: Option<tokio::task::JoinHandle<()>> = None;
    if let Ok(bg_broker_box) =
        build_broker_from_config_with_secrets(&initial_cfg, opts, &control.secret_store)
    {
        let bg_broker: Arc<dyn Broker> = Arc::from(bg_broker_box);
        let tpl_profile = get_bundled_template(&initial_cfg.normalized_template_slug())
            .map(|t| t.risk_profile)
            .unwrap_or_default();
        let bg_policy =
            RiskPolicy::from_template_and_overrides(&tpl_profile, &initial_cfg.risk_overrides)
                .unwrap_or_default();
        let bg_state_store = RuntimeStateStore::from_config(&initial_cfg);

        if ui_bind.is_none() {
            if let Some(ref cb_bind) = initial_cfg.callback_bind {
                let handler_ctx = Arc::new(FillCallbackHandlerContext {
                    broker: Arc::clone(&bg_broker),
                    state_store: bg_state_store.clone(),
                    policy: bg_policy.clone(),
                    secret_store: control.secret_store.clone(),
                    priority_review_notify: Some(Arc::clone(&control.run_now_notify)),
                });
                match spawn_callback_listener(cb_bind, handler_ctx, shutdown_rx.clone()).await {
                    Ok((addr, h)) => {
                        tracing::info!(
                            addr = %addr,
                            "headless HMAC-signed order-fill callback listener started"
                        );
                        callback_handle = Some(h);
                    }
                    Err(err) => {
                        tracing::warn!(
                            callback_bind = %cb_bind,
                            error = %err,
                            "failed starting headless fill callback listener; 60s background fill monitor remains active"
                        );
                    }
                }
            }
        }

        if let Some(ref cb_url) = initial_cfg.fill_callback_url {
            let reg_broker = Arc::clone(&bg_broker);
            let reg_url = cb_url.clone();
            let mut reg_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut backoff_secs = 2u64;
                for attempt in 1..=10u32 {
                    match reg_broker.register_fill_callback(&reg_url).await {
                        Ok(()) => {
                            tracing::info!(
                                callback_url = %reg_url,
                                attempt,
                                "registered programmatic order-fill callback URL with trade-gateway"
                            );
                            return;
                        }
                        Err(err) => {
                            tracing::warn!(
                                callback_url = %reg_url,
                                attempt,
                                next_retry_secs = backoff_secs,
                                error = %err,
                                "trade-gateway fill callback registration attempt failed; retrying with bounded backoff"
                            );
                            tokio::select! {
                                _ = reg_shutdown.changed() => {
                                    if *reg_shutdown.borrow() {
                                        return;
                                    }
                                }
                                _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {}
                            }
                            backoff_secs = (backoff_secs.saturating_mul(2)).min(30);
                        }
                    }
                }
                tracing::warn!(
                    callback_url = %reg_url,
                    "trade-gateway fill callback registration exhausted retries (static QUANT_GATEWAY_FILL_CALLBACK_URL and 60s fill monitor remain active)"
                );
            });
        }

        if bg_policy.auto_place_exit_orders {
            let interval_secs = initial_cfg.exit_monitor_interval_secs.max(5);
            tracing::info!(
                exit_monitor_interval_secs = interval_secs,
                "starting independent high-frequency post-order fill monitor"
            );
            exit_monitor_handle = Some(spawn_exit_monitor_task(
                bg_broker,
                bg_state_store,
                bg_policy,
                interval_secs,
                Some(Arc::clone(&control.run_now_notify)),
                shutdown_rx.clone(),
            ));
        }
    }

    if initial_ov.paused {
        let mut rt = control.runtime_status.write().await;
        rt.state = "paused".to_string();
    } else if !scheduler_enabled {
        let mut rt = control.runtime_status.write().await;
        rt.state = "idle".to_string();
    }

    // If `--no-scheduler`, stay alive serving Web UI until shutdown signal.
    if !scheduler_enabled {
        let _ = shutdown_rx.changed().await;
        if let Some(handle) = ui_handle {
            let _ = handle.join_handle.await;
        }
        if let Some(h) = callback_handle {
            let _ = h.await;
        }
        if let Some(h) = exit_monitor_handle {
            let _ = h.await;
        }
        return Ok(());
    }

    loop {
        if *shutdown_rx.borrow() {
            tracing::info!("shutdown flag set before cycle start; exiting quant-agent daemon cleanly");
            break;
        }

        let (cfg, overrides) = control.effective_config_and_overrides();
        let sleep_dur = Duration::from_secs(cfg.interval_seconds.max(10));

        if overrides.paused {
            {
                let mut rt = control.runtime_status.write().await;
                rt.state = "paused".to_string();
            }
            tokio::select! {
                _ = control.run_now_notify.notified() => {}
                _ = control.config_changed_notify.notified() => continue,
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        // Build fresh client/broker/adapter from live config + local 0600 secret vault so any
        // strategy, prompt, broker, or key rotation via Web UI takes effect immediately.
        type CycleHandles = (
            QuantVibeClient,
            Box<dyn crate::broker::Broker>,
            Box<dyn crate::adapters::DecisionAdapter>,
        );
        let qv_key = control
            .secret_store
            .resolve_runtime_secret(SecretKeyName::QuantvibeApiKey);
        let ready = (|| -> Result<CycleHandles> {
            cfg.validate_telemetry_policy(qv_key.is_some(), opts.no_telemetry, opts.dry_run)?;
            let client = QuantVibeClient::from_config(&cfg, qv_key)?;
            let broker = build_broker_from_config_with_secrets(&cfg, opts, &control.secret_store)?;
            let adapter = build_adapter_from_config_with_secrets(&cfg, &control.secret_store)?;
            Ok((client, broker, adapter))
        })();

        match ready {
            Ok((client, broker, adapter)) => {
                {
                    let mut rt = control.runtime_status.write().await;
                    rt.state = "running_cycle".to_string();
                }
                match run_once_cycle(&cfg, &client, broker.as_ref(), adapter.as_ref(), opts).await {
                    Ok(summary) => {
                        if !summary.telemetry_errors.is_empty() {
                            tracing::warn!(
                                run_id = %summary.run_id,
                                telemetry_errors = ?summary.telemetry_errors,
                                "cycle completed with non-fatal telemetry warnings"
                            );
                        }
                        let rejected_codes: Vec<String> = summary
                            .orders_rejected
                            .iter()
                            .map(|r| format!("{}:{}:{}", r.order.symbol, r.order.side.as_wire_str(), r.code))
                            .collect();
                        tracing::info!(
                            run_id = %summary.run_id,
                            template = %summary.template_slug,
                            orders_proposed = summary.orders_proposed,
                            orders_approved = summary.orders_approved,
                            orders_rejected = summary.orders_rejected.len(),
                            rejected_codes = ?rejected_codes,
                            orders_pending_approval = summary.orders_pending_approval.len(),
                            fills = summary.fills_executed.len(),
                            delayed_fills = summary.delayed_fills_synced,
                            dexter_passed = summary.dexter_report.passed,
                            grounding_score = summary.dexter_report.grounding_score,
                            equity_nav = %summary.post_trade_snapshot.equity_nav,
                            realized_pnl = %summary.post_trade_snapshot.realized_pnl,
                            "completed daemon cycle"
                        );
                        let mut rt = control.runtime_status.write().await;
                        rt.state = "active".to_string();
                        rt.last_cycle_utc = Some(Utc::now().to_rfc3339());
                        rt.last_error = summary.telemetry_errors.first().cloned();
                        rt.cycles_completed += 1;
                    }
                    Err(err) => {
                        let stored = control.secret_store.stored_values_for_redaction();
                        let refs: Vec<&str> = stored.iter().map(String::as_str).collect();
                        let scrubbed = redact_secrets(&format!("{err:#}"), &refs);
                        tracing::error!(error = %scrubbed, "daemon cycle failed; will retry after interval");
                        crate::notify::notify_cycle_failure(&cfg, &scrubbed).await;
                        let mut rt = control.runtime_status.write().await;
                        rt.state = "active".to_string();
                        rt.last_error = Some(scrubbed);
                    }
                }
            }
            Err(err) => {
                let stored = control.secret_store.stored_values_for_redaction();
                let refs: Vec<&str> = stored.iter().map(String::as_str).collect();
                let scrubbed = redact_secrets(&format!("{err:#}"), &refs);
                tracing::warn!(
                    error = %scrubbed,
                    "agent awaiting valid credentials/configuration via local Web UI"
                );
                {
                    let mut rt = control.runtime_status.write().await;
                    rt.state = "awaiting_credentials".to_string();
                    rt.last_error = Some(scrubbed);
                }
                tokio::select! {
                    _ = control.config_changed_notify.notified() => continue,
                    _ = control.run_now_notify.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => continue,
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }

        if *shutdown_rx.borrow() {
            tracing::info!("received shutdown signal during cycle; exiting quant-agent daemon cleanly");
            break;
        }

        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            _ = control.run_now_notify.notified() => {
                tracing::info!("received immediate cycle trigger from local Web UI");
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("received shutdown signal; exiting quant-agent daemon cleanly");
                    break;
                }
            }
        }
    }

    if let Some(handle) = ui_handle {
        let _ = handle.join_handle.await;
    }
    if let Some(h) = callback_handle {
        let _ = h.await;
    }
    if let Some(h) = exit_monitor_handle {
        let _ = h.await;
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn handle_mcp_serve(args: McpServeArgs) -> Result<()> {
    let (cfg, _) = load_effective_config(args.config.as_deref())?;
    let qv_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey);
    let client = QuantVibeClient::from_config(&cfg, qv_key)?;
    run_stdio_server(&client).await?;
    Ok(())
}

async fn handle_approvals(args: ApprovalsArgs) -> Result<()> {
    match args.command {
        ApprovalsSubcommand::List(list_args) => {
            let (mut cfg, _) = load_effective_config(list_args.config.as_deref())?;
            if let Ok(ov) = UiOverridesStore::from_config(&cfg).load() {
                apply_ui_overrides(&mut cfg, &ov);
            }
            let queue = ApprovalQueue::from_config(&cfg);
            let records = queue.list(Utc::now())?;
            println!("{}", serde_json::to_string_pretty(&records)?);
            Ok(())
        }
        ApprovalsSubcommand::Reject(rej_args) => {
            let (mut cfg, _) = load_effective_config(rej_args.config.as_deref())?;
            if let Ok(ov) = UiOverridesStore::from_config(&cfg).load() {
                apply_ui_overrides(&mut cfg, &ov);
            }
            let queue = ApprovalQueue::from_config(&cfg);
            let rec = queue.reject(&rej_args.id, rej_args.reason.as_deref(), Utc::now())?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
            Ok(())
        }
        ApprovalsSubcommand::Approve(app_args) => {
            let (mut cfg, _) = load_effective_config(app_args.config.as_deref())?;
            if let Ok(ov) = UiOverridesStore::from_config(&cfg).load() {
                apply_ui_overrides(&mut cfg, &ov);
            }
            let qv_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey);
            let client = QuantVibeClient::from_config(&cfg, qv_key)?;
            let opts = CycleOptions {
                dry_run: false,
                no_telemetry: true,
                allow_live: app_args.allow_live,
            };
            let broker = build_broker_from_config(&cfg, opts)?;
            let template = resolve_template(&cfg, &client).await?;
            let risk_policy = RiskPolicy::from_template_and_overrides(
                &template.risk_profile,
                &cfg.risk_overrides,
            )?;
            let queue = ApprovalQueue::from_config(&cfg);
            let (rec, submission) = queue
                .approve_and_execute(
                    &app_args.id,
                    &app_args.sha256,
                    app_args.confirm_live,
                    &cfg,
                    &client,
                    broker.as_ref(),
                    &risk_policy,
                    Utc::now(),
                )
                .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "approval": rec,
                    "submission": submission
                }))?
            );
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct PublishTemplateOptions {
    pub slug_override: Option<String>,
    pub name_override: Option<String>,
    pub version_override: Option<String>,
    pub visibility: String,
    pub changelog: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub enum PublishTemplateOutcome {
    DryRunValidated {
        slug: String,
        version: String,
        content_sha256: String,
    },
    Published(Box<StrategyTemplateProto>),
}

/// Validates (frontmatter + local DLP + prompt-injection scan) and optionally publishes a
/// Markdown strategy template to QuantVibe. Fails closed BEFORE any HTTP call on DLP failure.
pub async fn publish_template_file(
    file: &Path,
    client: &QuantVibeClient,
    opts: PublishTemplateOptions,
) -> Result<PublishTemplateOutcome> {
    let raw = fs::read_to_string(file)
        .with_context(|| format!("failed to read template file {}", file.display()))?;

    let dlp_report = scan_text(&raw, DlpScanMode::TemplatePublish);
    if !dlp_report.passed {
        let rules: Vec<String> = dlp_report
            .violations
            .iter()
            .map(|v| format!("{} (line {}, col {}): {}", v.rule_id, v.line, v.column, v.message))
            .collect();
        bail!(
            "local DLP / prompt-injection pre-flight check blocked template publish:\n  - {}",
            rules.join("\n  - ")
        );
    }

    let parsed = parse_template_markdown(&raw)?;
    let slug = opts.slug_override.unwrap_or(parsed.slug);
    let name = opts.name_override.unwrap_or(parsed.name);
    let version = opts.version_override.unwrap_or(parsed.version);

    let visibility = opts.visibility.trim().to_ascii_lowercase();
    if visibility != "public" && visibility != "private" {
        bail!("visibility must be `public` or `private`, got `{visibility}`");
    }

    if opts.dry_run {
        return Ok(PublishTemplateOutcome::DryRunValidated {
            slug,
            version,
            content_sha256: parsed.content_sha256,
        });
    }

    let risk_profile_json = serde_json::to_string(&parsed.risk_profile)?;
    let req = CreateTemplateRequest {
        slug,
        name,
        summary: parsed.summary,
        category: parsed.category,
        visibility,
        version,
        system_prompt_md: parsed.raw_markdown,
        risk_profile_json,
        required_mcp_tools: parsed.required_mcp_tools,
        params_schema_json: "{}".to_string(),
        changelog: opts.changelog,
    };

    let created = client.publish_template(&req).await?;
    Ok(PublishTemplateOutcome::Published(Box::new(created)))
}

async fn handle_template_publish(args: TemplatePublishArgs) -> Result<()> {
    let (cfg, _) = load_effective_config(args.config.as_deref())?;
    let qv_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey);
    let client = QuantVibeClient::from_config(&cfg, qv_key)?;

    let outcome = publish_template_file(
        &args.file,
        &client,
        PublishTemplateOptions {
            slug_override: args.slug,
            name_override: args.name,
            version_override: args.version,
            visibility: args.visibility,
            changelog: args.changelog,
            dry_run: args.dry_run,
        },
    )
    .await?;

    match outcome {
        PublishTemplateOutcome::DryRunValidated {
            slug,
            version,
            content_sha256,
        } => {
            println!(
                "Template validated cleanly (dry-run): slug={slug} version={version} sha256={content_sha256}"
            );
        }
        PublishTemplateOutcome::Published(tpl) => {
            println!("{}", serde_json::to_string_pretty(&tpl)?);
        }
    }
    Ok(())
}

fn resolve_sentinel_path(
    cfg: &AgentConfig,
    configured: Option<&str>,
    env_key: &str,
    default_filename: &str,
) -> PathBuf {
    crate::state::resolve_sentinel_path(cfg, configured, env_key, default_filename)
}

fn handle_turbo(args: TurboArgs) -> Result<()> {
    match args.command {
        TurboSubcommand::Status { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            let revoked = is_turbo_revoked(&cfg);
            let now = Utc::now();
            let ledger = VelocityLedger::new(resolve_velocity_ledger_path(&cfg));
            let entries = match ledger.load_entries() {
                Ok(e) => e,
                Err(err) => {
                    eprintln!(
                        "WARNING: velocity ledger {} unreadable ({}); live/turbo trading fails closed until repaired",
                        ledger.path().display(),
                        redact_secrets(&err.to_string(), &[])
                    );
                    Vec::new()
                }
            };
            let snap_24h = compute_sliding_window_totals(
                &entries,
                &[],
                &std::collections::BTreeMap::new(),
                crate::decimal::FixedDecimal::ZERO,
                &cfg.agent_id,
                cfg.execution_env,
                "",
                86_400,
                now,
            );
            let policy = cfg.permission_policy.clone().unwrap_or_default();
            println!("Execution Env   : {}", cfg.execution_env);
            println!("Turbo Mode      : {}", policy.turbo_mode.mode);
            println!("Turbo Revoked   : {}", revoked);
            println!(
                "Lease Expires   : {}",
                policy
                    .turbo_mode
                    .expires_at_utc
                    .as_deref()
                    .unwrap_or("<none>")
            );
            println!("Policy SHA-256  : {}", policy.policy_sha256());
            println!(
                "Rolling 24h     : notional=${:.2} orders={}",
                snap_24h.total_notional_usd.to_f64(),
                snap_24h.order_count
            );
            Ok(())
        }
        TurboSubcommand::Revoke { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            let path = resolve_sentinel_path(
                &cfg,
                cfg.turbo_revoke_file.as_deref(),
                "QUANTVIBE_TURBO_REVOKE_FILE",
                "turbo_revoked",
            );
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&path, format!("revoked_at_utc={}\n", Utc::now().to_rfc3339()))?;
            println!(
                "Turbo Mode REVOKED immediately (0ms sentinel created at {}).",
                path.display()
            );
            Ok(())
        }
        TurboSubcommand::Restore { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            let path = resolve_sentinel_path(
                &cfg,
                cfg.turbo_revoke_file.as_deref(),
                "QUANTVIBE_TURBO_REVOKE_FILE",
                "turbo_revoked",
            );
            if path.exists() {
                fs::remove_file(&path)?;
                println!("Turbo Mode revocation sentinel removed ({}).", path.display());
            } else {
                println!("Turbo Mode revocation sentinel not present ({}).", path.display());
            }
            Ok(())
        }
    }
}

fn handle_kill_switch(args: KillSwitchArgs) -> Result<()> {
    match args.command {
        KillSwitchSubcommand::On { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            let path = resolve_sentinel_path(
                &cfg,
                cfg.kill_switch_file.as_deref(),
                "QUANTVIBE_KILL_SWITCH_FILE",
                "kill_switch",
            );
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&path, format!("engaged_at_utc={}\n", Utc::now().to_rfc3339()))?;
            println!(
                "Kill-switch ENGAGED immediately (0ms sentinel created at {}).",
                path.display()
            );
            Ok(())
        }
        KillSwitchSubcommand::Off { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            let path = resolve_sentinel_path(
                &cfg,
                cfg.kill_switch_file.as_deref(),
                "QUANTVIBE_KILL_SWITCH_FILE",
                "kill_switch",
            );
            if path.exists() {
                fs::remove_file(&path)?;
                println!("Kill-switch sentinel removed ({}).", path.display());
            } else {
                println!("Kill-switch sentinel not present ({}).", path.display());
            }
            Ok(())
        }
        KillSwitchSubcommand::Status { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            println!(
                "Kill-switch active: {} (allow_risk_reducing={})",
                is_kill_switch_active(&cfg),
                cfg.kill_switch_allow_risk_reducing
            );
            Ok(())
        }
    }
}

fn handle_policy(args: PolicyArgs) -> Result<()> {
    match args.command {
        PolicySubcommand::Validate { config } => {
            let (cfg, _) = load_effective_config(config.as_deref())?;
            let policy = cfg.permission_policy.unwrap_or_default();
            policy
                .validate()
                .map_err(|e| anyhow::anyhow!("policy validation failed: {e}"))?;
            println!(
                "Policy valid: schema_version={} turbo_mode={} rules={} sha256={}",
                policy.schema_version,
                policy.turbo_mode.mode,
                policy.rules.len(),
                policy.policy_sha256()
            );
            Ok(())
        }
        PolicySubcommand::Diff { config, candidate } => {
            let (current_cfg, _) = load_effective_config(config.as_deref())?;
            let candidate_cfg = AgentConfig::load_from_path(&candidate)?;
            let old_pol: PermissionPolicyConfig = current_cfg.permission_policy.unwrap_or_default();
            let new_pol: PermissionPolicyConfig = candidate_cfg.permission_policy.unwrap_or_default();
            new_pol
                .validate()
                .map_err(|e| anyhow::anyhow!("candidate policy invalid: {e}"))?;
            let report = classify_policy_diff(&old_pol, &new_pol);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.kind == PolicyDiffKind::Loosened
                && current_cfg.execution_env == ExecutionEnv::Live
            {
                println!(
                    "NOTE: Candidate policy LOOSENS live limits — explicit confirmation (--confirm-loosen --sha256 {}) required before live rollout.",
                    report.new_sha256
                );
            }
            Ok(())
        }
    }
}
