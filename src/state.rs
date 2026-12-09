//! Local persistent agent state: `(agent_id, execution_env)`-scoped state file paths,
//! advisory exclusive file locks, atomic `0600` JSON persistence, and the small runtime
//! state file that survives restarts (fill-sync cursor, resting-order intent commits, and
//! auto-demote streak counters).

use crate::broker::BrokerFill;
use crate::config::{AgentConfig, ExecutionEnv};
use crate::decimal::FixedDecimal;
use crate::dlp::mask_sensitive_for_persistence;
use crate::risk::{AssetType, OrderSide};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// Maximum time any caller waits for an advisory state-file lock before failing closed.
pub const STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_LOCK_POLL: Duration = Duration::from_millis(10);

/// Upper bound on remembered synced / permanently-unverifiable fill ids (oldest evicted first).
pub const MAX_TRACKED_FILL_IDS: usize = 4_096;
/// Resting-order intent-commit records older than this are pruned.
pub const PENDING_ORDER_RETENTION_SECONDS: i64 = 7 * 86_400;
/// Upper bound on remembered resting-order records.
pub const MAX_PENDING_ORDER_RECORDS: usize = 1_024;

/// Filesystem-safe, collision-resistant scope tag for `(agent_id, execution_env)`.
///
/// Characters outside `[A-Za-z0-9_-]` are replaced with `_`; when any replacement happened
/// (or the id is empty) a short SHA-256 suffix of the raw id keeps distinct agents apart.
pub fn agent_state_scope(agent_id: &str, env: ExecutionEnv) -> String {
    let raw = agent_id.trim();
    let mut clean: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean != raw {
        let mut h = Sha256::new();
        h.update(raw.as_bytes());
        let digest = hex::encode(h.finalize());
        if clean.is_empty() {
            clean = "agent".to_string();
        }
        clean.push('-');
        clean.push_str(&digest[..8]);
    }
    format!("{clean}_{}", env.as_str().to_ascii_lowercase())
}

/// Resolves the persistent state directory in priority order:
/// 1. `QUANTVIBE_STATE_DIR` or `QUANT_AGENT_STATE_DIR` (explicit override)
/// 2. `/var/lib/quant-agent` if present and writable (Docker Compose persistent volume)
/// 3. `$HOME/.local/state/quant-agent`
pub fn default_state_dir() -> Option<PathBuf> {
    for env_key in ["QUANTVIBE_STATE_DIR", "QUANT_AGENT_STATE_DIR"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    let container_dir = Path::new("/var/lib/quant-agent");
    if container_dir.is_dir() && probe_state_path_writable(&container_dir.join(".probe")).is_ok() {
        return Some(container_dir.to_path_buf());
    }
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join(".local")
            .join("state")
            .join("quant-agent"),
    )
}

fn scoped_default_path(config: &AgentConfig, stem: &str) -> PathBuf {
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    match default_state_dir() {
        Some(dir) => dir.join(format!("{stem}_{scope}.json")),
        None => PathBuf::from(format!("./.quant-agent-{stem}_{scope}.json")),
    }
}

fn non_empty(opt: Option<&String>) -> Option<&str> {
    opt.map(|s| s.trim()).filter(|s| !s.is_empty())
}

/// Resolves the local human-approval queue path. An explicit `approval_queue_path` is honored
/// verbatim; the default is scoped per `(agent_id, execution_env)` so PAPER and LIVE queues
/// (and different agents) NEVER share a file.
pub fn resolve_approval_queue_path(config: &AgentConfig) -> PathBuf {
    if let Some(custom) = non_empty(config.approval_queue_path.as_ref()) {
        return PathBuf::from(custom);
    }
    scoped_default_path(config, "pending_approvals")
}

/// Resolves the persistent sliding-window velocity ledger path. This single helper is used by
/// BOTH the trading engine and the approval executor so they always read/write the same ledger.
///
/// Priority: explicit `velocity_ledger_path` > `QUANT_AGENT_VELOCITY_LEDGER_PATH` > scoped
/// sibling of an explicit `approval_queue_path` > scoped default state directory.
pub fn resolve_velocity_ledger_path(config: &AgentConfig) -> PathBuf {
    if let Some(custom) = non_empty(config.velocity_ledger_path.as_ref()) {
        return PathBuf::from(custom);
    }
    if let Ok(env_p) = std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    if let Some(appr) = non_empty(config.approval_queue_path.as_ref()) {
        if let Some(parent) = Path::new(appr).parent() {
            return parent.join(format!("velocity_ledger_{scope}.json"));
        }
    }
    scoped_default_path(config, "velocity_ledger")
}

/// Resolves the small persistent runtime state file (sibling of the velocity ledger).
pub fn resolve_runtime_state_path(config: &AgentConfig) -> PathBuf {
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    let ledger = resolve_velocity_ledger_path(config);
    match ledger.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(format!("agent_state_{scope}.json")),
        None => PathBuf::from(format!("agent_state_{scope}.json")),
    }
}

/// Resolves the sentinel path used by CLI commands (`kill-switch on`, `turbo revoke`):
/// explicit config field > env var > `(agent_id, execution_env)`-scoped default.
pub fn resolve_sentinel_path(
    config: &AgentConfig,
    configured: Option<&str>,
    env_key: &str,
    stem: &str,
) -> PathBuf {
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var(env_key) {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    match default_state_dir() {
        Some(dir) => dir.join(format!("{stem}_{scope}")),
        None => PathBuf::from(format!("./.quant-agent-{stem}_{scope}")),
    }
}

/// Returns every sentinel path checked at runtime (configured, env var, and scoped default) so
/// toggling via CLI, config, or environment always engages immediately.
pub fn candidate_sentinel_paths(
    config: &AgentConfig,
    configured: Option<&str>,
    env_key: &str,
    stem: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(3);
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(p));
    }
    if let Ok(p) = std::env::var(env_key) {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            let pb = PathBuf::from(trimmed);
            if !out.contains(&pb) {
                out.push(pb);
            }
        }
    }
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    let scoped = match default_state_dir() {
        Some(dir) => dir.join(format!("{stem}_{scope}")),
        None => PathBuf::from(format!("./.quant-agent-{stem}_{scope}")),
    };
    if !out.contains(&scoped) {
        out.push(scoped);
    }
    out
}

/// True when `path` appears to live on an ephemeral/tmpfs filesystem (`/tmp`, `/var/tmp`,
/// `/dev/shm`, `/run`, or a relative `./` path).
pub fn path_looks_ephemeral(path: &Path) -> bool {
    if !path.is_absolute() {
        return true;
    }
    let s = path.to_string_lossy();
    s.starts_with("/tmp/")
        || s == "/tmp"
        || s.starts_with("/var/tmp/")
        || s.starts_with("/dev/shm/")
        || s.starts_with("/run/")
}

/// Probes that the parent directory of `data_path` exists (or can be created) and supports
/// atomic `0600` tempfile creation + `sync_all`, without modifying `data_path` itself.
pub fn probe_state_path_writable(data_path: &Path) -> std::io::Result<()> {
    let parent = ensure_private_parent(data_path)?;
    let mut tmp = NamedTempFile::new_in(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(b"probe")?;
    tmp.as_file().sync_all()?;
    Ok(())
}

fn ensure_private_parent(path: &Path) -> std::io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if !parent.exists() {
        fs::create_dir_all(&parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(parent)
}

/// RAII guard for an exclusive advisory lock on `<data_path>.lock`. The lock is released when
/// the guard (and its file descriptor) is dropped.
#[derive(Debug)]
pub struct StateLockGuard {
    file: File,
    path: PathBuf,
}

impl StateLockGuard {
    pub fn lock_path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        if let Err(err) = self.file.unlock() {
            tracing::warn!(lock = %self.path.display(), error = %err, "failed to release state lock");
        }
    }
}

pub fn lock_path_for(data_path: &Path) -> PathBuf {
    let mut os = data_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Acquires an exclusive advisory lock (std `File::try_lock`, `flock`/`LockFileEx`) on a sidecar
/// `<data_path>.lock` file. A sidecar is required because atomic tempfile-rename persistence
/// replaces the data file's inode. Fails closed with `TimedOut` after `timeout`.
pub fn acquire_exclusive_lock(data_path: &Path, timeout: Duration) -> std::io::Result<StateLockGuard> {
    ensure_private_parent(data_path)?;
    let lock_path = lock_path_for(data_path);
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => {
                return Ok(StateLockGuard {
                    file,
                    path: lock_path,
                })
            }
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "timed out after {}ms waiting for exclusive lock {}",
                            timeout.as_millis(),
                            lock_path.display()
                        ),
                    ));
                }
                std::thread::sleep(STATE_LOCK_POLL);
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

/// Reads a JSON state file. Missing or whitespace-only files yield `T::default()`; malformed
/// JSON is a hard `InvalidData` error (never silently treated as empty).
pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(&raw).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Atomically persists pretty JSON (tempfile + `sync_all` + rename) with `0600` permissions and
/// a `0700` parent directory on Unix.
pub fn atomic_write_json_0600<T: Serialize>(path: &Path, data: &T) -> std::io::Result<()> {
    let parent = ensure_private_parent(path)?;
    let mut tmp = NamedTempFile::new_in(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    let serialized = serde_json::to_string_pretty(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    tmp.write_all(serialized.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Persistent runtime state (fill-sync cursor, resting-order commits, streaks)
// ---------------------------------------------------------------------------

/// A resting (non-terminal) agent order submitted in an earlier cycle. Keyed by broker order id
/// so a delayed fill picked up by `list_recent_fills` can reveal the exact pre-trade commit and
/// update the realized-loss streak exactly once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOrderRecord {
    pub client_order_id: String,
    pub symbol: String,
    pub side: OrderSide,
    #[serde(default)]
    pub intent_commit_id: String,
    #[serde(default)]
    pub intent_reveal_nonce: String,
    /// Average cost of the position this order closes (only set for RISK_REDUCING exits).
    #[serde(default)]
    pub close_avg_cost: Option<FixedDecimal>,
    pub created_at_utc: String,
    #[serde(default)]
    pub streak_applied: bool,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub run_id: String,
    /// True once at least one delayed fill for this order was revealed/completed.
    /// Commit/reveal fields are cleared on completion while `rationale` and `close_avg_cost`
    /// remain retained until normal 7-day pruning so later partial fills still hydrate reasoning.
    #[serde(default)]
    pub completed: bool,
}

/// Lifecycle status of a durable [`PendingExitPlan`] attached to an opening equity/option order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PendingExitPlanStatus {
    #[default]
    AwaitingEntryFill,
    /// Partial entry fill armed; keep monitoring for additional fills to upsize the resting exit.
    PartiallyProtected,
    ProtectedByNativeBracket,
    ExitOrderPlaced,
    Closed,
    Canceled,
}

impl PendingExitPlanStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Canceled)
    }

    pub fn is_protected(self) -> bool {
        matches!(self, Self::ProtectedByNativeBracket | Self::ExitOrderPlaced)
    }

    pub fn needs_entry_fill_monitoring(self) -> bool {
        matches!(self, Self::AwaitingEntryFill | Self::PartiallyProtected)
    }
}

/// Durable exit plan persisted when an opening BUY/entry order (equity or option) is submitted.
/// Keyed by `entry_order_id` (and indexed by `client_order_id`) so real-time signed fill callbacks,
/// the 60s background fill monitor, and the cycle-start reconciler can immediately attach resting
/// exit orders and allow AI target adjustments without duplicate sells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingExitPlan {
    pub entry_order_id: String,
    pub client_order_id: String,
    pub symbol: String,
    pub asset_type: AssetType,
    pub side: OrderSide,
    pub qty: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take_profit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_limit_price: Option<FixedDecimal>,
    #[serde(default)]
    pub bracket_attached_natively: bool,
    #[serde(default)]
    pub exit_order_ids: Vec<String>,
    #[serde(default)]
    pub status: PendingExitPlanStatus,
    pub created_at_utc: String,
    #[serde(default)]
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRuntimeState {
    #[serde(default = "default_runtime_schema")]
    pub schema_version: u32,
    /// Fill ids accepted by telemetry (oldest first, bounded).
    #[serde(default)]
    pub synced_fill_ids: Vec<String>,
    /// Fill ids the server permanently rejected with HTTP 422 (e.g. outside the price band).
    #[serde(default)]
    pub unverifiable_fill_ids: Vec<String>,
    /// Fill ids already accounted locally (realized P&L, streak, UI history) even when telemetry
    /// is disabled, preventing double-counting on subsequent cycles without blocking future sync.
    #[serde(default)]
    pub locally_recorded_fill_ids: Vec<String>,
    #[serde(default)]
    pub pending_orders: BTreeMap<String, PendingOrderRecord>,
    /// Durable post-fill exit plans keyed by `entry_order_id`.
    #[serde(default)]
    pub pending_exit_plans: BTreeMap<String, PendingExitPlan>,
    /// Idempotent deduplication ledger for fill callback / monitor `fill_id`s (bounded).
    #[serde(default)]
    pub processed_callback_fill_ids: Vec<String>,
    /// Durable realized-loss closes over the trailing 35 days for IRS 30-day wash-sale checks
    /// (merged with live broker fill history on every cycle so recovery survives wipes).
    #[serde(default)]
    pub wash_sale_losses: Vec<crate::wash_sale::WashSaleLossRecord>,
    #[serde(default)]
    pub consecutive_losses: u32,
    #[serde(default)]
    pub consecutive_grounding_failures: u32,
    /// Cumulative realized P&L across synced/executed fills in fixed-point `10^-9` nanos.
    #[serde(default)]
    pub cumulative_realized_pnl_nanos: i128,
    #[serde(default)]
    pub updated_at_utc: String,
}

fn default_runtime_schema() -> u32 {
    1
}

fn push_bounded_unique(list: &mut Vec<String>, ids: &[String]) {
    let mut existing: BTreeSet<String> = list.iter().cloned().collect();
    for id in ids {
        let trimmed = id.trim();
        if trimmed.is_empty() || existing.contains(trimmed) {
            continue;
        }
        existing.insert(trimmed.to_string());
        list.push(trimmed.to_string());
    }
    if list.len() > MAX_TRACKED_FILL_IDS {
        let excess = list.len() - MAX_TRACKED_FILL_IDS;
        list.drain(..excess);
    }
}

/// Outcome of applying a fill to the realized-loss streak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillOutcome {
    Loss,
    NonLoss,
    /// Opening fill or no cost basis available: streak unchanged.
    Neutral,
}

/// Classifies a closing fill as a realized loss or non-loss. A non-zero broker `realized_pnl`
/// wins; otherwise a SELL below (or BUY-to-cover above) the closed position's average cost is
/// a loss.
pub fn classify_fill_outcome(fill: &BrokerFill, close_avg_cost: Option<FixedDecimal>) -> FillOutcome {
    if fill.realized_pnl.is_negative() {
        return FillOutcome::Loss;
    }
    if fill.realized_pnl.is_positive() {
        return FillOutcome::NonLoss;
    }
    let Some(avg) = close_avg_cost.filter(|a| a.is_positive()) else {
        return FillOutcome::Neutral;
    };
    if !fill.fill_price.is_positive() {
        return FillOutcome::Neutral;
    }
    let loss = match fill.side {
        OrderSide::Sell => fill.fill_price < avg,
        OrderSide::Buy => fill.fill_price > avg,
    };
    if loss {
        FillOutcome::Loss
    } else {
        FillOutcome::NonLoss
    }
}

impl AgentRuntimeState {
    pub fn is_fill_known(&self, client_fill_id: &str) -> bool {
        self.synced_fill_ids.iter().any(|f| f == client_fill_id)
            || self.unverifiable_fill_ids.iter().any(|f| f == client_fill_id)
    }

    pub fn mark_synced(&mut self, ids: &[String]) {
        push_bounded_unique(&mut self.synced_fill_ids, ids);
    }

    pub fn mark_unverifiable(&mut self, ids: &[String]) {
        push_bounded_unique(&mut self.unverifiable_fill_ids, ids);
    }

    pub fn is_fill_locally_recorded(&self, client_fill_id: &str) -> bool {
        self.locally_recorded_fill_ids
            .iter()
            .any(|f| f == client_fill_id)
    }

    pub fn mark_locally_recorded(&mut self, ids: &[String]) {
        push_bounded_unique(&mut self.locally_recorded_fill_ids, ids);
    }

    pub fn has_active_pending_orders(&self) -> bool {
        self.pending_orders.values().any(|rec| !rec.completed)
    }

    pub fn is_callback_fill_processed(&self, fill_id: &str) -> bool {
        let clean = fill_id.trim();
        !clean.is_empty() && self.processed_callback_fill_ids.iter().any(|f| f == clean)
    }

    pub fn mark_callback_fill_processed(&mut self, fill_id: &str) {
        let clean = fill_id.trim();
        if !clean.is_empty() {
            push_bounded_unique(&mut self.processed_callback_fill_ids, &[clean.to_string()]);
        }
    }

    pub fn record_pending_exit_plan(&mut self, plan: PendingExitPlan) {
        let key = if !plan.entry_order_id.trim().is_empty() {
            plan.entry_order_id.trim().to_string()
        } else {
            plan.client_order_id.trim().to_string()
        };
        if key.is_empty() {
            return;
        }
        self.pending_exit_plans.insert(key, plan);
        while self.pending_exit_plans.len() > MAX_PENDING_ORDER_RECORDS {
            let oldest = self
                .pending_exit_plans
                .iter()
                .filter(|(_, p)| p.status.is_terminal())
                .min_by(|a, b| a.1.created_at_utc.cmp(&b.1.created_at_utc))
                .or_else(|| {
                    self.pending_exit_plans
                        .iter()
                        .min_by(|a, b| a.1.created_at_utc.cmp(&b.1.created_at_utc))
                })
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.pending_exit_plans.remove(&k);
                }
                None => break,
            }
        }
    }

    pub fn find_exit_plan_key(
        &self,
        order_id: &str,
        client_order_id: &str,
    ) -> Option<String> {
        let oid = order_id.trim();
        if !oid.is_empty() && self.pending_exit_plans.contains_key(oid) {
            return Some(oid.to_string());
        }
        let cid = client_order_id.trim();
        if !cid.is_empty() {
            if self.pending_exit_plans.contains_key(cid) {
                return Some(cid.to_string());
            }
            if let Some((k, _)) = self
                .pending_exit_plans
                .iter()
                .find(|(_, p)| p.client_order_id == cid || p.entry_order_id == oid)
            {
                return Some(k.clone());
            }
        }
        None
    }

    pub fn has_awaiting_exit_plans(&self) -> bool {
        self.pending_exit_plans
            .values()
            .any(|p| p.status.needs_entry_fill_monitoring())
    }

    /// Merge newly discovered realized-loss closes into the bounded 35-day wash-sale loss ledger.
    pub fn record_wash_sale_losses(
        &mut self,
        incoming: &[crate::wash_sale::WashSaleLossRecord],
        now_utc: DateTime<Utc>,
    ) {
        if !incoming.is_empty() {
            let mut seen: BTreeSet<String> = self
                .wash_sale_losses
                .iter()
                .map(|r| r.fill_id.clone())
                .collect();
            for rec in incoming {
                let fid = rec.fill_id.trim();
                if fid.is_empty() || !rec.realized_pnl.is_negative() || seen.contains(fid) {
                    continue;
                }
                seen.insert(fid.to_string());
                self.wash_sale_losses.push(rec.clone());
            }
        }
        let cutoff = now_utc - ChronoDuration::days(35);
        self.wash_sale_losses.retain(|rec| {
            DateTime::parse_from_rfc3339(rec.loss_executed_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        if self.wash_sale_losses.len() > MAX_TRACKED_FILL_IDS {
            self.wash_sale_losses
                .sort_by(|a, b| a.loss_executed_at_utc.cmp(&b.loss_executed_at_utc));
            let excess = self.wash_sale_losses.len() - MAX_TRACKED_FILL_IDS;
            self.wash_sale_losses.drain(..excess);
        }
    }

    /// Merges out-of-band `pending_orders`, `pending_exit_plans`, and `processed_callback_fill_ids`
    /// persisted on disk (for example from a concurrent manual approval, real-time fill callback,
    /// or 60s background exit monitor) without clobbering more advanced lifecycle states.
    pub fn merge_external_pending_orders(
        &mut self,
        disk: &AgentRuntimeState,
        completed_in_cycle: &BTreeSet<String>,
    ) {
        for (broker_ref, rec) in &disk.pending_orders {
            let key = broker_ref.trim();
            if key.is_empty()
                || self.pending_orders.contains_key(key)
                || completed_in_cycle.contains(key)
            {
                continue;
            }
            self.record_pending_order(key, rec.clone());
        }
        push_bounded_unique(
            &mut self.processed_callback_fill_ids,
            &disk.processed_callback_fill_ids,
        );
        self.record_wash_sale_losses(&disk.wash_sale_losses, Utc::now());
        for (plan_key, disk_plan) in &disk.pending_exit_plans {
            match self.pending_exit_plans.get_mut(plan_key) {
                None => {
                    self.pending_exit_plans
                        .insert(plan_key.clone(), disk_plan.clone());
                }
                Some(cur) => {
                    // Preserve whichever side advanced the plan further (e.g. callback placed exit
                    // while the AI turn was running).
                    let disk_rank = exit_plan_status_rank(disk_plan.status);
                    let cur_rank = exit_plan_status_rank(cur.status);
                    if disk_rank > cur_rank
                        || (disk_rank == cur_rank && disk_plan.updated_at_utc > cur.updated_at_utc)
                    {
                        cur.status = disk_plan.status;
                        cur.updated_at_utc = disk_plan.updated_at_utc.clone();
                        if disk_plan.take_profit_price.is_some() {
                            cur.take_profit_price = disk_plan.take_profit_price;
                        }
                        if disk_plan.stop_loss_price.is_some() {
                            cur.stop_loss_price = disk_plan.stop_loss_price;
                        }
                        if disk_plan.stop_loss_limit_price.is_some() {
                            cur.stop_loss_limit_price = disk_plan.stop_loss_limit_price;
                        }
                    }
                    for eid in &disk_plan.exit_order_ids {
                        if !eid.trim().is_empty() && !cur.exit_order_ids.contains(eid) {
                            cur.exit_order_ids.push(eid.clone());
                        }
                    }
                }
            }
        }
    }

    pub fn record_pending_order(&mut self, broker_order_ref: &str, record: PendingOrderRecord) {
        let key = broker_order_ref.trim();
        if key.is_empty() {
            return;
        }
        self.pending_orders.insert(key.to_string(), record);
        while self.pending_orders.len() > MAX_PENDING_ORDER_RECORDS {
            let oldest = self
                .pending_orders
                .iter()
                .min_by(|a, b| a.1.created_at_utc.cmp(&b.1.created_at_utc))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.pending_orders.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Returns `(intent_commit_id, intent_reveal_nonce)` for a delayed fill when a matching
    /// resting-order record exists (same canonical symbol and side) and carries a commit.
    pub fn commit_for_fill(&self, fill: &BrokerFill) -> Option<(String, String)> {
        let rec = self.pending_orders.get(fill.broker_order_ref.trim())?;
        if !crate::symbols::symbols_equal(&rec.symbol, &fill.symbol) || rec.side != fill.side {
            return None;
        }
        if rec.intent_commit_id.is_empty() || rec.intent_reveal_nonce.is_empty() {
            return None;
        }
        Some((rec.intent_commit_id.clone(), rec.intent_reveal_nonce.clone()))
    }

    /// Returns the stored `close_avg_cost` for a delayed closing fill when a matching
    /// resting-order record exists.
    pub fn close_avg_cost_for_fill(&self, fill: &BrokerFill) -> Option<FixedDecimal> {
        let rec = self.pending_orders.get(fill.broker_order_ref.trim())?;
        if !crate::symbols::symbols_equal(&rec.symbol, &fill.symbol) || rec.side != fill.side {
            return None;
        }
        rec.close_avg_cost.filter(|c| c.is_positive())
    }

    /// Returns the saved AI order rationale for a delayed fill when a matching resting-order
    /// record exists (`broker_order_ref`, canonical symbol via `symbols_equal`, and `side`)
    /// and carries a non-empty rationale.
    pub fn rationale_for_fill(&self, fill: &BrokerFill) -> Option<String> {
        let rec = self.pending_orders.get(fill.broker_order_ref.trim())?;
        if !crate::symbols::symbols_equal(&rec.symbol, &fill.symbol) || rec.side != fill.side {
            return None;
        }
        let trimmed = rec.rationale.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(trimmed.to_string())
    }

    /// Accumulates realized P&L into the persistent fixed-point nanos counter.
    pub fn add_realized_pnl(&mut self, delta: FixedDecimal) {
        if delta.is_zero() {
            return;
        }
        let cur = FixedDecimal::from_scaled_nanos(self.cumulative_realized_pnl_nanos);
        if let Ok(sum) = cur.checked_add(delta) {
            self.cumulative_realized_pnl_nanos = sum.scaled_nanos();
        }
    }

    pub fn cumulative_realized_pnl(&self) -> FixedDecimal {
        FixedDecimal::from_scaled_nanos(self.cumulative_realized_pnl_nanos)
    }

    /// Applies a realized fill to the consecutive-loss streak.
    pub fn apply_fill_outcome(&mut self, outcome: FillOutcome) {
        match outcome {
            FillOutcome::Loss => {
                self.consecutive_losses = self.consecutive_losses.saturating_add(1);
            }
            FillOutcome::NonLoss => self.consecutive_losses = 0,
            FillOutcome::Neutral => {}
        }
    }

    /// Applies a delayed fill of a previously-resting order to the streak exactly once.
    pub fn apply_delayed_fill_streak(&mut self, fill: &BrokerFill) {
        let key = fill.broker_order_ref.trim().to_string();
        let Some(rec) = self.pending_orders.get(&key).cloned() else {
            return;
        };
        if rec.streak_applied {
            return;
        }
        self.apply_fill_outcome(classify_fill_outcome(fill, rec.close_avg_cost));
        if let Some(r) = self.pending_orders.get_mut(&key) {
            r.streak_applied = true;
        }
    }

    /// Marks a resting-order record's commit as revealed/completed. Clears secret commit/reveal
    /// fields so commits are never revealed twice, while retaining `rationale` and
    /// `close_avg_cost` until normal 7-day pruning so later partial fills for the same
    /// `broker_order_ref` still hydrate AI reasoning and closing P&L.
    pub fn complete_pending_order(&mut self, broker_order_ref: &str) {
        let key = broker_order_ref.trim();
        let should_remove = match self.pending_orders.get_mut(key) {
            Some(rec) => {
                rec.intent_commit_id.clear();
                rec.intent_reveal_nonce.clear();
                rec.completed = true;
                rec.rationale.trim().is_empty() && rec.close_avg_cost.is_none()
            }
            None => false,
        };
        if should_remove {
            self.pending_orders.remove(key);
        }
    }

    /// Records the Dexter outcome of a cycle that actually gated orders on grounding.
    pub fn record_grounding_outcome(&mut self, passed: bool) {
        if passed {
            self.consecutive_grounding_failures = 0;
        } else {
            self.consecutive_grounding_failures =
                self.consecutive_grounding_failures.saturating_add(1);
        }
    }

    pub fn prune(&mut self, now_utc: DateTime<Utc>) {
        let cutoff = now_utc - ChronoDuration::seconds(PENDING_ORDER_RETENTION_SECONDS);
        self.pending_orders.retain(|_, rec| {
            DateTime::parse_from_rfc3339(rec.created_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        self.pending_exit_plans.retain(|_, plan| {
            if !plan.status.is_terminal() {
                return true;
            }
            DateTime::parse_from_rfc3339(plan.created_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        self.record_wash_sale_losses(&[], now_utc);
    }

    /// Mask any accidental secret/token patterns in string fields prior to disk persistence.
    pub fn sanitize_for_persistence(&mut self) {
        for id in &mut self.synced_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for id in &mut self.unverifiable_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for id in &mut self.locally_recorded_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for id in &mut self.processed_callback_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for rec in self.pending_orders.values_mut() {
            rec.client_order_id = mask_sensitive_for_persistence(&rec.client_order_id, &[]);
            rec.symbol = mask_sensitive_for_persistence(&rec.symbol, &[]);
            rec.intent_commit_id = mask_sensitive_for_persistence(&rec.intent_commit_id, &[]);
            rec.intent_reveal_nonce = mask_sensitive_for_persistence(&rec.intent_reveal_nonce, &[]);
            rec.rationale = mask_sensitive_for_persistence(&rec.rationale, &[]);
            rec.run_id = mask_sensitive_for_persistence(&rec.run_id, &[]);
        }
        for plan in self.pending_exit_plans.values_mut() {
            plan.entry_order_id = mask_sensitive_for_persistence(&plan.entry_order_id, &[]);
            plan.client_order_id = mask_sensitive_for_persistence(&plan.client_order_id, &[]);
            plan.symbol = mask_sensitive_for_persistence(&plan.symbol, &[]);
            for eid in &mut plan.exit_order_ids {
                *eid = mask_sensitive_for_persistence(eid, &[]);
            }
        }
        for loss in &mut self.wash_sale_losses {
            loss.symbol = mask_sensitive_for_persistence(&loss.symbol, &[]);
            loss.underlying = mask_sensitive_for_persistence(&loss.underlying, &[]);
            loss.fill_id = mask_sensitive_for_persistence(&loss.fill_id, &[]);
        }
    }
}

fn exit_plan_status_rank(status: PendingExitPlanStatus) -> u8 {
    match status {
        PendingExitPlanStatus::AwaitingEntryFill => 0,
        PendingExitPlanStatus::PartiallyProtected => 1,
        PendingExitPlanStatus::ProtectedByNativeBracket => 2,
        PendingExitPlanStatus::ExitOrderPlaced => 2,
        PendingExitPlanStatus::Closed => 3,
        PendingExitPlanStatus::Canceled => 3,
    }
}

/// Atomically quarantines a corrupted/truncated state file to `<file>.corrupt.<YYYYMMDDTHHMMSSZ>`
/// so the agent recovers cleanly without crash-looping or losing forensic evidence.
pub fn quarantine_corrupt_state_file(path: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let parent = path.parent()?;
    let base = path.file_name()?.to_string_lossy();
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut candidate = parent.join(format!("{base}.corrupt.{ts}"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{base}.corrupt.{ts}.{suffix}"));
        suffix = suffix.saturating_add(1);
    }
    match fs::rename(path, &candidate) {
        Ok(()) => Some(candidate),
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed quarantining corrupt runtime state file"
            );
            None
        }
    }
}

/// Lock-protected persistent store for [`AgentRuntimeState`].
#[derive(Debug, Clone)]
pub struct RuntimeStateStore {
    path: PathBuf,
}

impl RuntimeStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(config: &AgentConfig) -> Self {
        Self::new(resolve_runtime_state_path(config))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the state; a corrupt file is an `InvalidData` error (never silently reset here).
    pub fn load(&self) -> std::io::Result<AgentRuntimeState> {
        read_json_or_default(&self.path)
    }

    /// Atomically quarantines a corrupted/truncated state file to
    /// `<file>.corrupt.<YYYYMMDDTHHMMSSZ>` and returns clean default state so the agent
    /// never crash-loops and can re-hydrate live positions & open orders 100% from the broker.
    ///
    /// Returns `(state, Some(quarantined_path))` when corruption was detected & quarantined.
    pub fn load_or_quarantine(&self) -> (AgentRuntimeState, Option<PathBuf>) {
        match self.load() {
            Ok(st) => (st, None),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                tracing::error!(
                    path = %self.path.display(),
                    error = %err,
                    "corrupted runtime state file detected; quarantining and re-hydrating from broker truth"
                );
                let q = quarantine_corrupt_state_file(&self.path);
                (AgentRuntimeState::default(), q)
            }
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed reading runtime state file; falling back to empty state for broker re-hydration"
                );
                (AgentRuntimeState::default(), None)
            }
        }
    }

    /// Persists the state atomically under the exclusive advisory lock.
    pub fn save(&self, state: &AgentRuntimeState) -> std::io::Result<()> {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut copy = state.clone();
        copy.sanitize_for_persistence();
        copy.updated_at_utc = Utc::now().to_rfc3339();
        atomic_write_json_0600(&self.path, &copy)
    }

    /// Atomically loads, mutates, sanitizes, and persists state while holding a single
    /// exclusive advisory lock so concurrent writers (e.g. engine cycle + manual approval)
    /// cannot suffer TOCTOU clobber races.
    pub fn update<F>(&self, mutate: F) -> std::io::Result<AgentRuntimeState>
    where
        F: FnOnce(&mut AgentRuntimeState),
    {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut state: AgentRuntimeState = read_json_or_default(&self.path)?;
        mutate(&mut state);
        state.sanitize_for_persistence();
        state.updated_at_utc = Utc::now().to_rfc3339();
        atomic_write_json_0600(&self.path, &state)?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::{AssetType, OrderType};

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn fill(side: OrderSide, px: &str, pnl: &str, order_ref: &str) -> BrokerFill {
        BrokerFill {
            client_fill_id: format!("alpaca-{order_ref}"),
            broker_order_ref: order_ref.into(),
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side,
            order_type: OrderType::Limit,
            quantity: fd("1"),
            fill_price: fd(px),
            notional: fd(px),
            fee: FixedDecimal::ZERO,
            realized_pnl: fd(pnl),
            option_type: None,
            strike: None,
            expiration: None,
            executed_at_utc: Utc::now().to_rfc3339(),
            rationale: String::new(),
        }
    }

    fn cfg(agent: &str, env: ExecutionEnv) -> AgentConfig {
        AgentConfig {
            agent_id: agent.into(),
            execution_env: env,
            ..AgentConfig::default()
        }
    }

    #[test]
    fn default_state_paths_are_scoped_per_agent_and_env_and_never_shared() {
        let paper = cfg("bot-a", ExecutionEnv::Paper);
        let live = cfg("bot-a", ExecutionEnv::Live);
        let other = cfg("bot-b", ExecutionEnv::Paper);
        assert_ne!(resolve_approval_queue_path(&paper), resolve_approval_queue_path(&live));
        assert_ne!(resolve_approval_queue_path(&paper), resolve_approval_queue_path(&other));
        if std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH").is_err() {
            assert_ne!(resolve_velocity_ledger_path(&paper), resolve_velocity_ledger_path(&live));
            assert_ne!(resolve_velocity_ledger_path(&paper), resolve_velocity_ledger_path(&other));
        }
        assert_ne!(resolve_runtime_state_path(&paper), resolve_runtime_state_path(&live));
        let name = resolve_approval_queue_path(&paper)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(name.contains("bot-a_paper"), "{name}");
    }

    #[test]
    fn scope_sanitizes_path_traversal_and_keeps_distinct_ids_apart() {
        let a = agent_state_scope("../../etc/passwd", ExecutionEnv::Live);
        let b = agent_state_scope("__.._etc_passwd", ExecutionEnv::Live);
        assert!(!a.contains('/') && !a.contains(".."), "{a}");
        assert_ne!(a, b);
        assert!(a.ends_with("_live"));
    }

    #[test]
    fn explicit_queue_path_gets_scoped_sibling_ledger_shared_by_engine_and_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg("bot-a", ExecutionEnv::Live);
        c.approval_queue_path = Some(dir.path().join("q.json").to_string_lossy().to_string());
        if std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH").is_err() {
            let ledger = resolve_velocity_ledger_path(&c);
            assert_eq!(ledger.parent().unwrap(), dir.path());
            assert!(ledger.to_string_lossy().ends_with("velocity_ledger_bot-a_live.json"));
            let state = resolve_runtime_state_path(&c);
            assert_eq!(state.parent().unwrap(), dir.path());
        }
    }

    #[test]
    fn exclusive_lock_blocks_second_holder_until_released() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("ledger.json");
        let g1 = acquire_exclusive_lock(&data, STATE_LOCK_TIMEOUT).unwrap();
        let err = acquire_exclusive_lock(&data, Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(g1);
        let _g2 = acquire_exclusive_lock(&data, Duration::from_millis(500)).unwrap();
    }

    #[test]
    fn corrupt_state_file_is_hard_error_not_silent_default() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("s.json"));
        fs::write(store.path(), "{ not json").unwrap();
        let err = store.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn runtime_state_persists_synced_ids_pending_commits_and_streaks_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("nested").join("s.json"));
        let mut st = store.load().unwrap();
        st.mark_synced(&["alpaca-1".into(), "alpaca-1".into()]);
        st.mark_unverifiable(&["alpaca-old".into()]);
        st.record_pending_order(
            "ord-9",
            PendingOrderRecord {
                client_order_id: "qv-x".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Sell,
                intent_commit_id: "commit-1".into(),
                intent_reveal_nonce: "nonce-1".into(),
                close_avg_cost: Some(fd("130")),
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "Trim into resistance at 130 avg cost".into(),
                run_id: "run-9".into(),
                completed: false,
            },
        );
        st.record_grounding_outcome(false);
        st.record_grounding_outcome(false);
        store.save(&st).unwrap();

        let reloaded = store.load().unwrap();
        assert!(reloaded.is_fill_known("alpaca-1"));
        assert!(reloaded.is_fill_known("alpaca-old"));
        assert!(!reloaded.is_fill_known("alpaca-2"));
        assert_eq!(reloaded.synced_fill_ids.len(), 1);
        assert_eq!(reloaded.consecutive_grounding_failures, 2);
        let delayed = fill(OrderSide::Sell, "120", "0", "ord-9");
        assert_eq!(
            reloaded.commit_for_fill(&delayed),
            Some(("commit-1".to_string(), "nonce-1".to_string()))
        );
        let mut wrong_side = delayed.clone();
        wrong_side.side = OrderSide::Buy;
        assert_eq!(reloaded.commit_for_fill(&wrong_side), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn fill_id_tracking_is_bounded_lru() {
        let mut st = AgentRuntimeState::default();
        let ids: Vec<String> = (0..(MAX_TRACKED_FILL_IDS + 10)).map(|i| format!("f-{i}")).collect();
        st.mark_synced(&ids);
        assert_eq!(st.synced_fill_ids.len(), MAX_TRACKED_FILL_IDS);
        assert!(!st.is_fill_known("f-0"));
        assert!(st.is_fill_known(&format!("f-{}", MAX_TRACKED_FILL_IDS + 9)));
    }

    #[test]
    fn consecutive_loss_streak_counts_losses_resets_on_win_and_applies_delayed_fill_once() {
        let mut st = AgentRuntimeState::default();
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Sell, "90", "0", "a"), Some(fd("100"))));
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Sell, "50", "-3", "b"), None));
        assert_eq!(st.consecutive_losses, 2);
        // Opening buy without cost basis: neutral
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Buy, "50", "0", "c"), None));
        assert_eq!(st.consecutive_losses, 2);
        st.record_pending_order(
            "ord-d",
            PendingOrderRecord {
                client_order_id: "qv-d".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Sell,
                intent_commit_id: String::new(),
                intent_reveal_nonce: String::new(),
                close_avg_cost: Some(fd("100")),
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: String::new(),
                run_id: String::new(),
                completed: false,
            },
        );
        let delayed_loss = fill(OrderSide::Sell, "95", "0", "ord-d");
        st.apply_delayed_fill_streak(&delayed_loss);
        st.apply_delayed_fill_streak(&delayed_loss);
        assert_eq!(st.consecutive_losses, 3, "delayed fill must count exactly once");
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Sell, "110", "0", "e"), Some(fd("100"))));
        assert_eq!(st.consecutive_losses, 0);
    }

    #[test]
    fn stale_pending_order_records_are_pruned() {
        let mut st = AgentRuntimeState::default();
        st.record_pending_order(
            "old",
            PendingOrderRecord {
                client_order_id: "qv-old".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: "c".into(),
                intent_reveal_nonce: "n".into(),
                close_avg_cost: None,
                created_at_utc: (Utc::now() - ChronoDuration::days(8)).to_rfc3339(),
                streak_applied: false,
                rationale: String::new(),
                run_id: String::new(),
                completed: false,
            },
        );
        st.prune(Utc::now());
        assert!(st.pending_orders.is_empty());
    }

    #[test]
    fn runtime_state_save_masks_accidental_tokens_before_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("masked_state.json"));
        let mut st = AgentRuntimeState::default();
        st.mark_synced(&["fill-sk-proj-CanaryLeakToken1234567890".into()]);
        st.record_pending_order(
            "ord-mask",
            PendingOrderRecord {
                client_order_id: "qv-mask".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: String::new(),
                intent_reveal_nonce: String::new(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "Buy NVDA using sk-proj-RationaleSecretLeak9876543210".into(),
                run_id: "run-sk-proj-RunIdSecretLeak111122223333".into(),
                completed: false,
            },
        );
        store.save(&st).unwrap();
        let raw = fs::read_to_string(store.path()).unwrap();
        assert!(
            !raw.contains("CanaryLeakToken1234567890"),
            "persisted state leaked raw token: {raw}"
        );
        assert!(
            !raw.contains("RationaleSecretLeak9876543210"),
            "persisted rationale leaked raw token: {raw}"
        );
        assert!(
            !raw.contains("RunIdSecretLeak111122223333"),
            "persisted run_id leaked raw token: {raw}"
        );
        assert!(raw.contains("***7890"), "expected ***tail masking: {raw}");
    }

    #[test]
    fn pending_order_record_deserializes_legacy_json_without_rationale_or_run_id() {
        let legacy_json = r#"{
            "schema_version": 1,
            "synced_fill_ids": ["alpaca-old-1"],
            "unverifiable_fill_ids": [],
            "pending_orders": {
                "ord-legacy-1": {
                    "client_order_id": "qv-legacy",
                    "symbol": "BRK.B",
                    "side": "BUY",
                    "intent_commit_id": "c-legacy",
                    "intent_reveal_nonce": "n-legacy",
                    "close_avg_cost": null,
                    "created_at_utc": "2026-04-17T12:00:00Z",
                    "streak_applied": false
                }
            },
            "consecutive_losses": 0,
            "consecutive_grounding_failures": 0,
            "cumulative_realized_pnl_nanos": 0,
            "updated_at_utc": "2026-04-17T12:00:00Z"
        }"#;
        let state: AgentRuntimeState = serde_json::from_str(legacy_json).unwrap();
        let rec = state.pending_orders.get("ord-legacy-1").unwrap();
        assert_eq!(rec.client_order_id, "qv-legacy");
        assert_eq!(rec.symbol, "BRK.B");
        assert!(rec.rationale.is_empty());
        assert!(rec.run_id.is_empty());

        let mut f = fill(OrderSide::Buy, "480", "0", "ord-legacy-1");
        f.symbol = "BRK-B".into();
        assert_eq!(state.rationale_for_fill(&f), None);
    }

    #[test]
    fn rationale_for_fill_matches_symbol_parity_side_and_trims_non_empty() {
        let mut st = AgentRuntimeState::default();
        st.record_pending_order(
            "ord-brk",
            PendingOrderRecord {
                client_order_id: "qv-brk".into(),
                symbol: "BRK-B".into(),
                side: OrderSide::Buy,
                intent_commit_id: "c-brk".into(),
                intent_reveal_nonce: "n-brk".into(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "  Wide-moat compounder trading below intrinsic value.  ".into(),
                run_id: "run-brk-1".into(),
                completed: false,
            },
        );
        st.record_pending_order(
            "ord-blank",
            PendingOrderRecord {
                client_order_id: "qv-blank".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: String::new(),
                intent_reveal_nonce: String::new(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "   ".into(),
                run_id: "run-blank".into(),
                completed: false,
            },
        );

        // Dotted broker fill matches dashed pending record via symbols_equal.
        let mut brk_fill = fill(OrderSide::Buy, "485", "0", " ord-brk ");
        brk_fill.symbol = "BRK.B".into();
        assert_eq!(
            st.rationale_for_fill(&brk_fill).as_deref(),
            Some("Wide-moat compounder trading below intrinsic value.")
        );

        // Wrong side must not match.
        let mut wrong_side = brk_fill.clone();
        wrong_side.side = OrderSide::Sell;
        assert_eq!(st.rationale_for_fill(&wrong_side), None);

        // Wrong symbol must not match.
        let mut wrong_sym = brk_fill.clone();
        wrong_sym.symbol = "BRK.A".into();
        assert_eq!(st.rationale_for_fill(&wrong_sym), None);

        // Blank rationale returns None.
        let blank_fill = fill(OrderSide::Buy, "130", "0", "ord-blank");
        assert_eq!(st.rationale_for_fill(&blank_fill), None);

        // Unknown broker_order_ref returns None.
        let missing = fill(OrderSide::Buy, "485", "0", "ord-unknown");
        assert_eq!(st.rationale_for_fill(&missing), None);
    }

    #[test]
    fn complete_pending_order_clears_commit_but_retains_rationale_for_partial_fills() {
        let mut st = AgentRuntimeState::default();
        st.record_pending_order(
            "ord-part",
            PendingOrderRecord {
                client_order_id: "qv-part".into(),
                symbol: "BRK-B".into(),
                side: OrderSide::Sell,
                intent_commit_id: "c-part".into(),
                intent_reveal_nonce: "n-part".into(),
                close_avg_cost: Some(fd("500")),
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "Trim Berkshire into valuation stretch.".into(),
                run_id: "run-part".into(),
                completed: false,
            },
        );
        st.record_pending_order(
            "ord-empty",
            PendingOrderRecord {
                client_order_id: "qv-empty".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: "c-e".into(),
                intent_reveal_nonce: "n-e".into(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: String::new(),
                run_id: "run-e".into(),
                completed: false,
            },
        );
        assert!(st.has_active_pending_orders());
        let mut part_fill = fill(OrderSide::Sell, "490", "0", "ord-part");
        part_fill.symbol = "BRK.B".into();
        assert_eq!(
            st.commit_for_fill(&part_fill),
            Some(("c-part".into(), "n-part".into()))
        );

        st.complete_pending_order("ord-part");
        st.complete_pending_order("ord-empty");
        assert!(!st.has_active_pending_orders());
        assert!(!st.pending_orders.contains_key("ord-empty"));
        // Commit is cleared so a second partial fill never reveals twice.
        assert_eq!(st.commit_for_fill(&part_fill), None);
        // Rationale & close_avg_cost remain available for subsequent partial fills until 7d prune.
        assert_eq!(
            st.rationale_for_fill(&part_fill).as_deref(),
            Some("Trim Berkshire into valuation stretch.")
        );
        assert_eq!(st.close_avg_cost_for_fill(&part_fill), Some(fd("500")));
    }

    #[test]
    fn runtime_state_store_update_and_merge_preserve_concurrent_pending_orders() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("state.json"));
        store
            .update(|st| {
                st.record_pending_order(
                    "ord-approved",
                    PendingOrderRecord {
                        client_order_id: "qv-appr".into(),
                        symbol: "MSFT".into(),
                        side: OrderSide::Buy,
                        intent_commit_id: String::new(),
                        intent_reveal_nonce: String::new(),
                        close_avg_cost: None,
                        created_at_utc: Utc::now().to_rfc3339(),
                        streak_applied: false,
                        rationale: "Approved MSFT thesis".into(),
                        run_id: "appr-1".into(),
                        completed: false,
                    },
                );
            })
            .unwrap();

        let disk = store.load().unwrap();
        let mut stale_cycle = AgentRuntimeState::default();
        let completed = BTreeSet::new();
        stale_cycle.merge_external_pending_orders(&disk, &completed);
        let mut msft_fill = fill(OrderSide::Buy, "400", "0", "ord-approved");
        msft_fill.symbol = "MSFT".into();
        assert_eq!(
            stale_cycle.rationale_for_fill(&msft_fill).as_deref(),
            Some("Approved MSFT thesis")
        );
    }
}
