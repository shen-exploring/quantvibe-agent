use crate::adapters::extract_quote_price;
use crate::broker::{AssetSpec, Broker, BrokerError, OrderSubmission};
use crate::config::{AgentConfig, ExecutionEnv};
use crate::decimal::FixedDecimal;
use crate::dlp::{mask_sensitive_for_persistence, redact_secrets, scan_json, DlpScanMode};
use crate::exit_manager::{ExitOrderManager, OrderFillCallbackEvent};
use crate::permission::{
    build_order_permission_input, build_sector_by_symbol, evaluate_permission,
    extract_market_regime_and_vix, extract_symbol_sector_industry,
    infer_us_market_session_with_mode, ledger_required_for_effect,
    resolve_effective_schedule_mode, velocity_ledger_enforced, PermissionInputContext,
    PermissionOutcome, PermissionRiskEffect, ProFormaBook, VelocityEntry, VelocityLedger,
};
use crate::quantvibe_client::{is_loopback_host, QuantVibeClient};
use crate::risk::{
    compute_order_exposure_notional, evaluate_order_batch_with_context, AssetType, OrderClass,
    OrderIntent, OrderSide, RiskEvalContext, RiskPolicy,
};
use crate::state::{
    acquire_exclusive_lock, atomic_write_json_0600, read_json_or_default, PendingExitPlan,
    PendingExitPlanStatus, PendingOrderRecord, RuntimeStateStore, STATE_LOCK_TIMEOUT,
};
use crate::symbols::{canonicalize_symbol, symbols_equal};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("approval intent `{0}` not found")]
    NotFound(String),
    #[error("approval intent `{id}` is not pending (current status: {status:?})")]
    NotPending {
        id: String,
        status: PendingApprovalStatus,
    },
    #[error("approval intent SHA-256 verification failed: {0}")]
    Sha256Mismatch(String),
    #[error("approval intent `{0}` expired before approval")]
    Expired(String),
    #[error("live real-money approval requires explicit `--confirm-live` flag and live broker")]
    LiveConfirmationRequired,
    #[error("cannot verify live spot price for `{0}` at approval time")]
    MissingLiveSpot(String),
    #[error("live spot price drifted beyond collar since review ({0})")]
    QuoteDriftedBeyondCollar(String),
    #[error("Stage A hard risk check rejected intent at approval time ({code}): {reason}")]
    StageARejected { code: String, reason: String },
    #[error("broker error during approval execution: {0}")]
    Broker(#[from] BrokerError),
    #[error("approval queue I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("approval queue JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("approval scope mismatch (cross-agent / cross-env / broker-env): {0}")]
    ScopeMismatch(String),
    #[error("VELOCITY_LEDGER_IO_ERROR: {0}")]
    VelocityLedgerIo(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PendingApprovalStatus {
    Pending,
    Approved,
    Submitted,
    Rejected,
    Expired,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalRecord {
    pub intent_id: String,
    pub intent_sha256: String,
    pub agent_id: String,
    pub execution_env: ExecutionEnv,
    pub order: OrderIntent,
    pub observed_spot_price: FixedDecimal,
    pub notional_usd: FixedDecimal,
    pub matched_rule_ids: Vec<String>,
    pub explanation: String,
    pub created_at_utc: String,
    pub expires_at_utc: String,
    pub status: PendingApprovalStatus,
    #[serde(default)]
    pub broker_order_ref: Option<String>,
    #[serde(default)]
    pub resolved_at_utc: Option<String>,
    #[serde(default)]
    pub resolution_note: Option<String>,
    /// Sector captured at enqueue time (fallback for the approve-time policy re-check).
    #[serde(default)]
    pub sector: Option<String>,
    /// Industry captured at enqueue time (fallback for the approve-time policy re-check).
    #[serde(default)]
    pub industry: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ApprovalQueueFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    records: Vec<PendingApprovalRecord>,
}

fn default_schema_version() -> u32 {
    1
}

/// Computes canonical deterministic SHA-256 over the exact order intent fields to prevent
/// on-disk tampering or accidental approval of a different order.
pub fn compute_intent_sha256(
    agent_id: &str,
    execution_env: ExecutionEnv,
    order: &OrderIntent,
) -> String {
    let mut canonical = format!(
        "v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        agent_id.trim(),
        execution_env.as_str(),
        canonicalize_symbol(&order.symbol),
        order.asset_type.as_wire_str(),
        order.side.as_wire_str(),
        order.order_type.as_wire_str(),
        order.quantity,
        order
            .limit_price
            .map(|p| p.to_string())
            .unwrap_or_default(),
        order.stop_price.map(|p| p.to_string()).unwrap_or_default(),
        order.option_type.as_deref().unwrap_or(""),
        order.strike.map(|s| s.to_string()).unwrap_or_default(),
        order.expiration.as_deref().unwrap_or(""),
        order.extended_hours,
        order.time_in_force.as_deref().unwrap_or("day"),
    );
    if order.order_class.is_some()
        || order.take_profit_price.is_some()
        || order.stop_loss_price.is_some()
        || order.stop_loss_limit_price.is_some()
    {
        canonical.push_str(&format!(
            "|{}|{}|{}|{}",
            order
                .order_class
                .map(crate::risk::OrderClass::as_wire_str)
                .unwrap_or(""),
            order
                .take_profit_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
            order
                .stop_loss_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
            order
                .stop_loss_limit_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
        ));
    }
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    hex::encode(h.finalize())
}

/// Resolves the local approval queue path (scoped per `(agent_id, execution_env)` by default).
pub fn resolve_approval_queue_path(config: &AgentConfig) -> PathBuf {
    crate::state::resolve_approval_queue_path(config)
}

/// Optional symbol metadata captured at enqueue time so the approve-time policy re-check can
/// still match sector/industry rules when fresh metadata is unavailable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalMetadata {
    pub sector: Option<String>,
    pub industry: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalQueue {
    path: PathBuf,
}

const CLAIM_NOTE_PREFIX: &str = "Approval claimed by operator";

impl ApprovalQueue {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(config: &AgentConfig) -> Self {
        Self::new(resolve_approval_queue_path(config))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_file(&self) -> Result<ApprovalQueueFile, ApprovalError> {
        Ok(read_json_or_default(&self.path)?)
    }

    fn save_file(&self, data: &ApprovalQueueFile) -> Result<(), ApprovalError> {
        Ok(atomic_write_json_0600(&self.path, data)?)
    }

    /// Runs `f` under the queue's exclusive advisory lock with a FRESH load (load -> mutate ->
    /// atomic save), so concurrent daemon enqueues and CLI approve/reject/list calls can never
    /// lose updates or double-approve. `f` returns `(result, changed)`; the file is saved only
    /// when `changed` is true, and is saved even when `result` is an error.
    fn with_locked<T>(
        &self,
        f: impl FnOnce(&mut ApprovalQueueFile) -> (Result<T, ApprovalError>, bool),
    ) -> Result<T, ApprovalError> {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut data = self.load_file()?;
        let (result, changed) = f(&mut data);
        if changed {
            self.save_file(&data)?;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        order: OrderIntent,
        observed_spot_price: FixedDecimal,
        notional_usd: FixedDecimal,
        matched_rule_ids: Vec<String>,
        explanation: String,
        ttl_seconds: u64,
        now_utc: DateTime<Utc>,
    ) -> Result<PendingApprovalRecord, ApprovalError> {
        self.enqueue_with_metadata(
            agent_id,
            execution_env,
            order,
            observed_spot_price,
            notional_usd,
            matched_rule_ids,
            explanation,
            ttl_seconds,
            now_utc,
            ApprovalMetadata::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_with_metadata(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        order: OrderIntent,
        observed_spot_price: FixedDecimal,
        notional_usd: FixedDecimal,
        matched_rule_ids: Vec<String>,
        explanation: String,
        ttl_seconds: u64,
        now_utc: DateTime<Utc>,
        metadata: ApprovalMetadata,
    ) -> Result<PendingApprovalRecord, ApprovalError> {
        let intent_id = format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let intent_sha256 = compute_intent_sha256(agent_id, execution_env, &order);
        let expires_at = now_utc + ChronoDuration::seconds(ttl_seconds.max(1) as i64);
        let record = PendingApprovalRecord {
            intent_id,
            intent_sha256,
            agent_id: agent_id.to_string(),
            execution_env,
            order,
            observed_spot_price,
            notional_usd,
            matched_rule_ids,
            explanation: mask_sensitive_for_persistence(&explanation, &[]),
            created_at_utc: now_utc.to_rfc3339(),
            expires_at_utc: expires_at.to_rfc3339(),
            status: PendingApprovalStatus::Pending,
            broker_order_ref: None,
            resolved_at_utc: None,
            resolution_note: None,
            sector: metadata.sector,
            industry: metadata.industry,
        };
        let rec_clone = record.clone();
        self.with_locked(move |data| {
            data.records.push(rec_clone);
            (Ok(()), true)
        })?;
        Ok(record)
    }

    pub fn list(&self, now_utc: DateTime<Utc>) -> Result<Vec<PendingApprovalRecord>, ApprovalError> {
        self.with_locked(|data| {
            let mut changed = false;
            for rec in &mut data.records {
                if rec.status == PendingApprovalStatus::Pending && is_expired(rec, now_utc) {
                    rec.status = PendingApprovalStatus::Expired;
                    rec.resolved_at_utc = Some(now_utc.to_rfc3339());
                    rec.resolution_note = Some("TTL expired before human approval".into());
                    changed = true;
                }
            }
            (Ok(data.records.clone()), changed)
        })
    }

    /// Computes total and per-symbol notional of currently live `Pending` approval intents
    /// so rolling anti-smurfing budgets account for pending reviews too (`#333`).
    /// A corrupt/unreadable queue is a hard error (callers decide whether to fail closed).
    pub fn pending_notional_totals(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        now_utc: DateTime<Utc>,
    ) -> Result<(BTreeMap<String, FixedDecimal>, FixedDecimal), ApprovalError> {
        self.pending_notional_totals_excluding(agent_id, execution_env, now_utc, None)
    }

    /// Same as [`Self::pending_notional_totals`] but excludes one intent (the one being approved,
    /// so it is not double counted against its own velocity budget).
    pub fn pending_notional_totals_excluding(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        now_utc: DateTime<Utc>,
        exclude_intent_id: Option<&str>,
    ) -> Result<(BTreeMap<String, FixedDecimal>, FixedDecimal), ApprovalError> {
        let data = self.load_file()?;
        let mut by_sym: BTreeMap<String, FixedDecimal> = BTreeMap::new();
        let mut total = FixedDecimal::ZERO;
        for rec in &data.records {
            if rec.status != PendingApprovalStatus::Pending || is_expired(rec, now_utc) {
                continue;
            }
            if rec.agent_id != agent_id || rec.execution_env != execution_env {
                continue;
            }
            if exclude_intent_id.is_some_and(|ex| ex == rec.intent_id) {
                continue;
            }
            if rec.notional_usd.is_positive() {
                total = total.checked_add(rec.notional_usd).unwrap_or(total);
                let sym = canonicalize_symbol(&rec.order.symbol);
                let entry = by_sym.entry(sym).or_insert(FixedDecimal::ZERO);
                *entry = entry.checked_add(rec.notional_usd).unwrap_or(*entry);
            }
        }
        Ok((by_sym, total))
    }

    pub fn reject(
        &self,
        intent_id: &str,
        reason: Option<&str>,
        now_utc: DateTime<Utc>,
    ) -> Result<PendingApprovalRecord, ApprovalError> {
        self.with_locked(|data| {
            let Some(rec) = data.records.iter_mut().find(|r| r.intent_id == intent_id) else {
                return (Err(ApprovalError::NotFound(intent_id.to_string())), false);
            };
            if rec.status != PendingApprovalStatus::Pending {
                return (
                    Err(ApprovalError::NotPending {
                        id: intent_id.to_string(),
                        status: rec.status,
                    }),
                    false,
                );
            }
            rec.status = PendingApprovalStatus::Rejected;
            rec.resolved_at_utc = Some(now_utc.to_rfc3339());
            rec.resolution_note = Some(mask_sensitive_for_persistence(
                reason
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Rejected by human operator"),
                &[],
            ));
            (Ok(rec.clone()), true)
        })
    }

    /// Lock-protected compare-and-swap `Pending -> Approved` claim. Only ONE concurrent approver
    /// can win; a reject or competing approve in between yields `NotPending`.
    fn claim_pending(
        &self,
        intent_id: &str,
        expected_sha256: &str,
        now_utc: DateTime<Utc>,
        note: String,
    ) -> Result<(), ApprovalError> {
        self.with_locked(|data| {
            let Some(rec) = data.records.iter_mut().find(|r| r.intent_id == intent_id) else {
                return (Err(ApprovalError::NotFound(intent_id.to_string())), false);
            };
            if rec.status != PendingApprovalStatus::Pending {
                return (
                    Err(ApprovalError::NotPending {
                        id: intent_id.to_string(),
                        status: rec.status,
                    }),
                    false,
                );
            }
            let same = bool::from(
                rec.intent_sha256
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes()
                    .ct_eq(expected_sha256.as_bytes()),
            );
            if !same {
                return (
                    Err(ApprovalError::Sha256Mismatch(
                        "approval record changed on disk during approval (possible tampering)".into(),
                    )),
                    false,
                );
            }
            rec.status = PendingApprovalStatus::Approved;
            rec.resolved_at_utc = Some(now_utc.to_rfc3339());
            rec.resolution_note = Some(note);
            (Ok(()), true)
        })
    }

    /// Reverts our own `Approved` claim back to `Pending` when a fail-closed check trips AFTER the
    /// claim but BEFORE any broker submission (the operator may retry once the fault clears).
    fn revert_claim(&self, intent_id: &str, why: &str) -> Result<(), ApprovalError> {
        self.with_locked(|data| {
            if let Some(rec) = data.records.iter_mut().find(|r| {
                r.intent_id == intent_id
                    && r.status == PendingApprovalStatus::Approved
                    && r.resolution_note
                        .as_deref()
                        .is_some_and(|n| n.starts_with(CLAIM_NOTE_PREFIX))
            }) {
                rec.status = PendingApprovalStatus::Pending;
                rec.resolved_at_utc = None;
                rec.resolution_note = Some(format!("approval attempt aborted before submission: {why}"));
                return (Ok(()), true);
            }
            (Ok(()), false)
        })
    }

    fn finalize(
        &self,
        intent_id: &str,
        status: PendingApprovalStatus,
        broker_order_ref: Option<String>,
        note: String,
    ) -> Result<Option<PendingApprovalRecord>, ApprovalError> {
        self.with_locked(|data| {
            let Some(rec) = data.records.iter_mut().find(|r| r.intent_id == intent_id) else {
                return (Ok(None), false);
            };
            rec.status = status;
            if broker_order_ref.is_some() {
                rec.broker_order_ref = broker_order_ref;
            }
            rec.resolved_at_utc = Some(Utc::now().to_rfc3339());
            rec.resolution_note = Some(note);
            (Ok(Some(rec.clone())), true)
        })
    }

    /// Verifies scope (agent/env/broker), `intent_sha256`, TTL, `--confirm-live`, fresh live spot &
    /// slippage collar, re-evaluates the ACTIVE permission policy with real order context, re-runs
    /// Stage A with live quotes, claims the intent via lock-protected CAS, persists the velocity
    /// ledger entry BEFORE submission, re-checks the kill switch, and submits.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_and_execute(
        &self,
        intent_id: &str,
        expected_sha256: &str,
        confirm_live: bool,
        config: &AgentConfig,
        client: &QuantVibeClient,
        broker: &dyn Broker,
        risk_policy: &RiskPolicy,
        now_utc: DateTime<Utc>,
    ) -> Result<(PendingApprovalRecord, OrderSubmission), ApprovalError> {
        let data = self.load_file()?;
        let Some(rec) = data.records.iter().find(|r| r.intent_id == intent_id).cloned() else {
            return Err(ApprovalError::NotFound(intent_id.to_string()));
        };
        drop(data);
        if rec.status != PendingApprovalStatus::Pending {
            return Err(ApprovalError::NotPending {
                id: intent_id.to_string(),
                status: rec.status,
            });
        }

        // 0. P0: hard cross-agent / cross-env / broker-env isolation (never approve a PAPER
        //    record onto a LIVE broker, or another agent's record with this agent's config).
        if rec.agent_id.trim() != config.agent_id.trim() {
            return Err(ApprovalError::ScopeMismatch(format!(
                "record agent_id `{}` does not match configured agent_id `{}`",
                rec.agent_id, config.agent_id
            )));
        }
        if rec.execution_env != config.execution_env {
            return Err(ApprovalError::ScopeMismatch(format!(
                "record execution_env {} does not match configured execution_env {}",
                rec.execution_env.as_str(),
                config.execution_env.as_str()
            )));
        }
        let record_is_live = rec.execution_env == ExecutionEnv::Live;
        if broker.is_live() != record_is_live {
            return Err(ApprovalError::ScopeMismatch(format!(
                "broker is_live={} does not match record execution_env {}",
                broker.is_live(),
                rec.execution_env.as_str()
            )));
        }

        // 1. Constant-time tamper & operator-confirmation SHA-256 verification
        let recomputed_sha = compute_intent_sha256(&rec.agent_id, rec.execution_env, &rec.order);
        let supplied = expected_sha256.trim().to_ascii_lowercase();
        let stored_matches = bool::from(
            recomputed_sha
                .as_bytes()
                .ct_eq(rec.intent_sha256.trim().to_ascii_lowercase().as_bytes()),
        );
        if !stored_matches {
            return Err(ApprovalError::Sha256Mismatch(
                "on-disk approval record failed integrity hash verification (possible tampering)"
                    .into(),
            ));
        }
        let caller_matches = bool::from(recomputed_sha.as_bytes().ct_eq(supplied.as_bytes()));
        if !caller_matches {
            return Err(ApprovalError::Sha256Mismatch(
                "supplied --sha256 does not match pending intent hash".into(),
            ));
        }

        // 2. TTL expiration check (lock-protected status update)
        if is_expired(&rec, now_utc) {
            self.with_locked(|data| {
                let mut changed = false;
                if let Some(r) = data.records.iter_mut().find(|r| {
                    r.intent_id == intent_id && r.status == PendingApprovalStatus::Pending
                }) {
                    r.status = PendingApprovalStatus::Expired;
                    r.resolved_at_utc = Some(now_utc.to_rfc3339());
                    r.resolution_note = Some("TTL expired at approval attempt".into());
                    changed = true;
                }
                (Ok(()), changed)
            })?;
            return Err(ApprovalError::Expired(intent_id.to_string()));
        }

        // 3. Live confirmation guard
        if record_is_live && (!confirm_live || !broker.is_live()) {
            return Err(ApprovalError::LiveConfirmationRequired);
        }

        // 4. Re-fetch live quote / ground-truth spot price and verify drift collar (fail closed
        //    when the record carries no positive observed spot to compare against).
        let sym = canonicalize_symbol(&rec.order.symbol);
        let broker_quotes = broker
            .get_latest_quotes(std::slice::from_ref(&sym))
            .await
            .unwrap_or_default();
        let broker_live_spot = broker_quotes
            .get(&sym)
            .and_then(crate::engine::live_quote_mid_or_last);
        let live_spot = match broker_live_spot {
            Some(px) => px,
            None if client.has_api_key() => fetch_live_spot_price(client, &sym)
                .await
                .ok_or_else(|| ApprovalError::MissingLiveSpot(sym.clone()))?,
            None => return Err(ApprovalError::MissingLiveSpot(sym.clone())),
        };
        let quotes = if client.has_api_key() {
            match crate::engine::fetch_quotes_chunked(client, std::slice::from_ref(&sym)).await {
                Ok(q) => q,
                Err(err) => {
                    tracing::warn!(symbol = %sym, error = %err, "live quote fetch failed at approval time");
                    BTreeMap::new()
                }
            }
        } else {
            BTreeMap::new()
        };
        let mut live_quotes = crate::engine::parse_live_quotes(&quotes);
        live_quotes.extend(broker_quotes);
        if !rec.observed_spot_price.is_positive() {
            return Err(ApprovalError::QuoteDriftedBeyondCollar(format!(
                "approval record has no positive observed spot ({}); cannot verify TOCTOU drift",
                rec.observed_spot_price
            )));
        }
        let drift_ratio = live_spot
            .checked_sub(rec.observed_spot_price)
            .and_then(FixedDecimal::abs)
            .and_then(|d| FixedDecimal::pct_ratio(d, rec.observed_spot_price))
            .map_err(|e| ApprovalError::QuoteDriftedBeyondCollar(e.to_string()))?;
        let max_drift = config
            .permission_policy
            .as_ref()
            .filter(|p| p.governance.max_approval_slippage_bps > 0)
            .and_then(|p| {
                FixedDecimal::from_f64_checked(
                    p.governance.max_approval_slippage_bps as f64 / 10_000.0,
                )
                .ok()
            })
            .map(|bps_ratio| bps_ratio.min(risk_policy.max_limit_collar_pct))
            .unwrap_or(risk_policy.max_limit_collar_pct);
        if drift_ratio > max_drift {
            return Err(ApprovalError::QuoteDriftedBeyondCollar(format!(
                "live spot {live_spot} drifted {drift_ratio} from observed {} (max TOCTOU slippage {max_drift})",
                rec.observed_spot_price
            )));
        }

        // 5. Re-fetch broker account snapshot, open orders, clock, asset spec & daily stats
        let snapshot = broker.get_account_snapshot().await?;
        let open_orders = broker.list_open_orders().await?;
        let clock = broker.get_market_clock().await?;
        let mut asset_specs: BTreeMap<String, AssetSpec> = BTreeMap::new();
        if let Ok(spec) = broker.get_asset_spec(&sym).await {
            asset_specs.insert(sym.clone(), spec);
        } else if record_is_live {
            return Err(ApprovalError::StageARejected {
                code: "ASSET_SPEC_UNAVAILABLE".into(),
                reason: format!("failed to fetch /v2/assets/{sym} at live approval time"),
            });
        }
        let today_et_start = today_et_session_start_utc(now_utc);
        let daily_stats = broker.get_daily_order_stats(&today_et_start).await.ok();

        let mut desk_cards: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        let mut ground_truth: BTreeMap<String, crate::wire::GroundTruthPackProto> = BTreeMap::new();
        if let Ok(card) = client.get_desk_card(&sym).await {
            desk_cards.insert(sym.clone(), card);
        }
        if let Ok(pack) = client.get_ground_truth(&sym).await {
            ground_truth.insert(sym.clone(), pack);
        }

        // Real pro-forma risk effect: net ALL working orders (approve never cancels resting orders).
        let book = ProFormaBook::new(&snapshot.positions, &open_orders, None);
        let (side_kind, risk_effect) = book.classify(&rec.order);
        let exposure_notional = compute_order_exposure_notional(&rec.order, live_spot);

        // Velocity ledger + pending approvals: fail closed whenever velocity is enforced.
        let enforced = velocity_ledger_enforced(
            config.permission_policy.as_ref(),
            config.execution_env,
            broker.is_live(),
        );
        let ledger = VelocityLedger::from_config(config);
        let ledger_entries = match ledger.load_entries() {
            Ok(entries) => entries,
            Err(err) if enforced => {
                return Err(ApprovalError::VelocityLedgerIo(format!(
                    "failed to load velocity ledger {}: {err}",
                    ledger.path().display()
                )));
            }
            Err(err) => {
                tracing::warn!(error = %err, "velocity ledger unreadable at approval (not enforced); treating as empty");
                Vec::new()
            }
        };
        let (pending_sym, pending_tot) = match self.pending_notional_totals_excluding(
            &config.agent_id,
            config.execution_env,
            now_utc,
            Some(intent_id),
        ) {
            Ok(v) => v,
            Err(err) if enforced => {
                return Err(ApprovalError::VelocityLedgerIo(format!(
                    "failed to load pending approval totals: {err}"
                )));
            }
            Err(err) => {
                tracing::warn!(error = %err, "approval queue totals unreadable (not enforced)");
                (BTreeMap::new(), FixedDecimal::ZERO)
            }
        };

        // 5b. Re-evaluate the ACTIVE policy with the real side, risk effect, sector/industry,
        //     equity, rolling velocity, exposures and streaks; DENY at approve time blocks.
        if let Some(ref active_policy) = config.permission_policy {
            let (fresh_sector, fresh_industry) =
                extract_symbol_sector_industry(&sym, &desk_cards, &ground_truth, &quotes);
            let sector = fresh_sector.or_else(|| rec.sector.clone());
            let industry = fresh_industry.or_else(|| rec.industry.clone());
            let sector_by_sym =
                build_sector_by_symbol(&snapshot.positions, &desk_cards, &ground_truth, &quotes);
            let (market_regime, vix_level) = extract_market_regime_and_vix(&quotes, &desk_cards);
            let runtime_state = RuntimeStateStore::from_config(config).load();
            let (losses, grounding_failures) = match runtime_state {
                Ok(st) => (st.consecutive_losses, st.consecutive_grounding_failures),
                Err(err) => {
                    tracing::warn!(error = %err, "runtime state unreadable at approval; assuming worst-case streaks");
                    (u32::MAX, u32::MAX)
                }
            };
            let live_4lock = broker.is_live()
                && confirm_live
                && (config.confirm_live_trading
                    || crate::engine::env_flag_is_truthy("QUANTVIBE_CONFIRM_LIVE_TRADING"));
            let ctx = PermissionInputContext {
                agent_id: &config.agent_id,
                execution_env: config.execution_env,
                snapshot: &snapshot,
                sector_by_sym: &sector_by_sym,
                desk_cards: &desk_cards,
                ground_truth: &ground_truth,
                quotes: &quotes,
                open_orders: &open_orders,
                pending_symbol_notional: &pending_sym,
                pending_total_notional: pending_tot,
                market_session: infer_us_market_session_with_mode(
                    now_utc,
                    Some(&clock),
                    resolve_effective_schedule_mode(config.effective_schedule_mode(), Some(&clock)),
                ),
                market_regime,
                vix_level,
                dexter_passed: true,
                dexter_checked_count: 1,
                consecutive_losses: losses,
                consecutive_grounding_failures: grounding_failures,
                turbo_revoked: crate::engine::is_turbo_revoked(config),
                live_4lock_confirmed: live_4lock,
                template_sha256: None,
                now_utc,
            };
            let (check_input, _) = build_order_permission_input(
                &ctx,
                &ledger_entries,
                &rec.order,
                exposure_notional,
                side_kind,
                risk_effect,
                sector,
                industry,
                None,
            );
            let active_verdict = evaluate_permission(Some(active_policy), &check_input);
            if active_verdict.outcome == PermissionOutcome::Deny {
                return Err(ApprovalError::StageARejected {
                    code: "POLICY_TIGHTENED_TO_DENY".into(),
                    reason: active_verdict.explanation,
                });
            }
        }

        // 6. Re-run Stage A with the REAL broker live flag and populated live quotes.
        let mut spot_prices = BTreeMap::new();
        spot_prices.insert(sym.clone(), live_spot);
        let managed_set: Option<BTreeSet<String>> = if config.manage_only_configured_symbols
            && !config.symbols.is_empty()
        {
            Some(config.symbols.iter().map(|s| canonicalize_symbol(s)).collect())
        } else {
            None
        };
        let agent_prefix = crate::engine::agent_order_id_prefix(&rec.agent_id);
        let kill_switch_active = crate::engine::is_kill_switch_active(config);
        let broker_caps = broker.fetch_active_capabilities().await;
        let state_store_ws = RuntimeStateStore::from_config(config);
        let (ws_state, _) = state_store_ws.load_or_quarantine();
        let ws_fills = broker.list_fills_for_wash_sale().await.unwrap_or_default();
        let mut wash_sale_cooldowns = crate::wash_sale::reconstruct_wash_sale_cooldowns(
            &ws_fills,
            &ws_state.wash_sale_losses,
            now_utc,
        );
        if let Some(gw_cooldowns) = broker.fetch_gateway_wash_sale_cooldowns().await {
            for c in gw_cooldowns {
                if !wash_sale_cooldowns
                    .iter()
                    .any(|ex| ex.symbol == c.symbol && ex.underlying == c.underlying)
                {
                    wash_sale_cooldowns.push(c);
                }
            }
        }
        let risk_ctx = RiskEvalContext {
            now_utc,
            open_orders: &open_orders,
            agent_order_prefix: Some(&agent_prefix),
            market_clock: Some(&clock),
            asset_specs: &asset_specs,
            live_quotes: &live_quotes,
            daily_stats: daily_stats.as_ref(),
            kill_switch_active,
            kill_switch_allow_risk_reducing: config.kill_switch_allow_risk_reducing,
            is_live: broker.is_live(),
            managed_symbols_allowlist: managed_set.as_ref(),
            schedule_mode: resolve_effective_schedule_mode(
                config.effective_schedule_mode(),
                Some(&clock),
            ),
            broker_supports_bracket_orders: broker_caps.supports_bracket_orders,
            wash_sale_cooldowns: &wash_sale_cooldowns,
        };

        let eval = evaluate_order_batch_with_context(
            risk_policy,
            &snapshot,
            &spot_prices,
            vec![rec.order.clone()],
            &risk_ctx,
        );
        if let Some(rej) = eval.rejected.into_iter().next() {
            return Err(ApprovalError::StageARejected {
                code: rej.code,
                reason: rej.reason,
            });
        }
        let approved_order = eval
            .approved
            .into_iter()
            .next()
            .ok_or_else(|| ApprovalError::StageARejected {
                code: "RISK_EMPTY".into(),
                reason: "order did not pass Stage A re-verification".into(),
            })?;

        // 6b. Additive broker-layer validation (never weakens common Stage A / Stage B rules).
        if let Err(reason) = broker.validate_order_for_broker(&approved_order, &snapshot) {
            return Err(ApprovalError::StageARejected {
                code: "BROKER_VALIDATION_FAILED".into(),
                reason,
            });
        }

        // 7. Lock-protected CAS claim (Pending -> Approved) BEFORE any broker POST.
        self.claim_pending(
            intent_id,
            &recomputed_sha,
            now_utc,
            format!("{CLAIM_NOTE_PREFIX} at live spot {live_spot}; submitting to broker"),
        )?;

        // 8. Persist the velocity-ledger intent BEFORE submitting (fail closed when enforced).
        let ledger_entry = VelocityEntry {
            timestamp_utc: Utc::now().to_rfc3339(),
            agent_id: rec.agent_id.clone(),
            execution_env: rec.execution_env,
            symbol: sym.clone(),
            notional_usd: exposure_notional,
            risk_effect,
            client_order_id: approved_order.client_order_id.clone(),
        };
        if let Err(err) = ledger.record_entry(ledger_entry, Utc::now()) {
            let msg = format!("failed to persist velocity ledger {}: {err}", ledger.path().display());
            if ledger_required_for_effect(
                config.permission_policy.as_ref(),
                config.execution_env,
                broker.is_live(),
                risk_effect,
            ) {
                self.revert_claim(intent_id, &msg)?;
                return Err(ApprovalError::VelocityLedgerIo(msg));
            }
            tracing::warn!(error = %msg, "velocity ledger write failed (not enforced for this order)");
        }

        // 9. Dynamic kill-switch re-check immediately before the broker POST.
        if crate::engine::is_kill_switch_active(config)
            && !(config.kill_switch_allow_risk_reducing
                && risk_effect == PermissionRiskEffect::RiskReducing)
        {
            let why = "kill switch engaged immediately before broker submission";
            if let Err(err) = ledger.remove_entry(&approved_order.client_order_id) {
                tracing::warn!(error = %err, "failed to remove unsent approval ledger entry (conservative over-count)");
            }
            self.revert_claim(intent_id, why)?;
            return Err(ApprovalError::StageARejected {
                code: "KILL_SWITCH_ACTIVE".into(),
                reason: why.into(),
            });
        }

        // 10. Submit to broker and record final state
        match broker.submit_order(&approved_order, Some(live_spot)).await {
            Ok(mut sub) => {
                let close_avg_cost = if risk_effect == PermissionRiskEffect::RiskReducing {
                    snapshot
                        .positions
                        .iter()
                        .find(|p| symbols_equal(&p.symbol, &approved_order.symbol))
                        .map(|p| p.avg_cost)
                        .filter(|c| c.is_positive())
                } else {
                    None
                };
                let rationale = if !approved_order.rationale.trim().is_empty() {
                    approved_order.rationale.trim().to_string()
                } else {
                    rec.explanation.trim().to_string()
                };
                let broker_ref = match &mut sub {
                    OrderSubmission::Filled(f) => {
                        if f.rationale.trim().is_empty() && !rationale.is_empty() {
                            f.rationale = rationale.clone();
                        }
                        f.broker_order_ref.clone()
                    }
                    OrderSubmission::Pending {
                        broker_order_ref, ..
                    } => broker_order_ref.clone(),
                };
                // Persist rationale & close_avg_cost atomically under a single exclusive lock for
                // BOTH Pending and Filled manual approvals so the next engine cycle's broker fill
                // sync hydrates TelemetryFillProto.rationale, UiFillRecord.rationale, and closing
                // P&L without a TOCTOU race against a concurrent cycle.
                if !broker_ref.trim().is_empty() {
                    let state_store = RuntimeStateStore::from_config(config);
                    let now_iso = Utc::now().to_rfc3339();
                    let pending_rec = PendingOrderRecord {
                        client_order_id: approved_order.client_order_id.clone(),
                        symbol: approved_order.symbol.clone(),
                        side: approved_order.side,
                        intent_commit_id: String::new(),
                        intent_reveal_nonce: String::new(),
                        close_avg_cost,
                        created_at_utc: now_iso.clone(),
                        streak_applied: false,
                        rationale,
                        run_id: rec.intent_id.clone(),
                        completed: false,
                    };
                    let is_opening_buy = approved_order.side == OrderSide::Buy
                        && risk_effect != PermissionRiskEffect::RiskReducing;
                    let has_explicit_exit_plan = approved_order.take_profit_price.is_some()
                        || approved_order.stop_loss_price.is_some();
                    let bracket_native = approved_order.order_class == Some(OrderClass::Bracket);
                    let instant_fill_opt = match &sub {
                        OrderSubmission::Filled(f) => Some((
                            f.client_fill_id.clone(),
                            f.quantity,
                            f.fill_price,
                            f.executed_at_utc.clone(),
                        )),
                        OrderSubmission::Pending { .. } => None,
                    };
                    let exit_plan_opt = if is_opening_buy && has_explicit_exit_plan {
                        Some(PendingExitPlan {
                            entry_order_id: broker_ref.clone(),
                            client_order_id: approved_order.client_order_id.clone(),
                            symbol: canonicalize_symbol(&approved_order.symbol),
                            asset_type: approved_order.asset_type,
                            side: approved_order.side,
                            qty: instant_fill_opt
                                .as_ref()
                                .map(|(_, q, _, _)| *q)
                                .unwrap_or(approved_order.quantity),
                            entry_price: instant_fill_opt
                                .as_ref()
                                .map(|(_, _, px, _)| *px)
                                .or(approved_order.limit_price)
                                .or(Some(live_spot)),
                            take_profit_price: approved_order.take_profit_price,
                            stop_loss_price: approved_order.stop_loss_price,
                            stop_loss_limit_price: approved_order.stop_loss_limit_price,
                            bracket_attached_natively: bracket_native,
                            exit_order_ids: Vec::new(),
                            status: if bracket_native && instant_fill_opt.is_some() {
                                PendingExitPlanStatus::ProtectedByNativeBracket
                            } else {
                                PendingExitPlanStatus::AwaitingEntryFill
                            },
                            created_at_utc: now_iso.clone(),
                            updated_at_utc: now_iso,
                        })
                    } else {
                        None
                    };
                    if let Err(err) = state_store.update(|rt_state| {
                        rt_state.record_pending_order(&broker_ref, pending_rec);
                        if let Some(plan) = exit_plan_opt {
                            rt_state.record_pending_exit_plan(plan);
                        }
                    }) {
                        tracing::warn!(
                            intent_id = %intent_id,
                            broker_order_ref = %broker_ref,
                            error = %err,
                            "failed to record approved order rationale / exit plan in runtime state"
                        );
                    }
                    if let Some((fill_id, fill_qty, fill_px, fill_at)) = instant_fill_opt {
                        if is_opening_buy
                            && has_explicit_exit_plan
                            && !bracket_native
                            && risk_policy.auto_place_exit_orders
                        {
                            let instant_ev = OrderFillCallbackEvent {
                                fill_id,
                                order_id: broker_ref.clone(),
                                client_order_id: approved_order.client_order_id.clone(),
                                parent_order_id: None,
                                plugin_id: broker.name().to_string(),
                                symbol: canonicalize_symbol(&approved_order.symbol),
                                asset_type: match approved_order.asset_type {
                                    AssetType::Option => "option".to_string(),
                                    _ => "equity".to_string(),
                                },
                                side: "buy".to_string(),
                                filled_qty: fill_qty.to_string(),
                                filled_avg_price: fill_px.to_string(),
                                order_status: "filled".to_string(),
                                order_class: approved_order
                                    .order_class
                                    .unwrap_or_default()
                                    .as_wire_str()
                                    .to_string(),
                                has_active_child_legs: false,
                                armed_exit_order_ids: Vec::new(),
                                occurred_at_utc: fill_at,
                            };
                            let _ = ExitOrderManager::on_entry_fill(
                                broker,
                                &state_store,
                                risk_policy,
                                &instant_ev,
                            )
                            .await;
                        }
                    }
                }
                let note = format!("Submitted to broker at live spot {live_spot}");
                let final_rec = match self.finalize(
                    intent_id,
                    PendingApprovalStatus::Submitted,
                    Some(broker_ref.clone()),
                    note.clone(),
                ) {
                    Ok(Some(r)) => r,
                    Ok(None) | Err(_) => {
                        tracing::warn!(
                            intent_id = %intent_id,
                            broker_order_ref = %broker_ref,
                            "order submitted but final approval status could not be persisted (record stays Approved, never resubmittable)"
                        );
                        let mut r = rec.clone();
                        r.status = PendingApprovalStatus::Submitted;
                        r.broker_order_ref = Some(broker_ref);
                        r.resolution_note = Some(note);
                        r
                    }
                };
                Ok((final_rec, sub))
            }
            Err(err) => {
                if is_definitive_broker_rejection(&err) {
                    if let Err(e) = ledger.remove_entry(&approved_order.client_order_id) {
                        tracing::warn!(error = %e, "failed to remove rejected approval ledger entry (conservative over-count)");
                    }
                }
                if let Err(e) = self.finalize(
                    intent_id,
                    PendingApprovalStatus::Failed,
                    None,
                    mask_sensitive_for_persistence(&format!("Broker submission failed: {err}"), &[]),
                ) {
                    tracing::warn!(error = %e, "failed to persist Failed approval status");
                }
                Err(ApprovalError::Broker(err))
            }
        }
    }
}

/// True only when the broker definitively refused the order (HTTP 4xx / explicit rejection),
/// so a pre-persisted velocity entry can be safely removed. Ambiguous transport failures keep
/// the entry (the order may have been accepted), which conservatively over-counts.
pub fn is_definitive_broker_rejection(err: &BrokerError) -> bool {
    match err {
        BrokerError::HttpStatus { status, .. } => (400..500).contains(status),
        BrokerError::OrderRejected(_)
        | BrokerError::LiveSafetyGateBlocked(_)
        | BrokerError::MissingCredentials(_)
        | BrokerError::PaperSimDisallowed(_)
        | BrokerError::AccountUnhealthy(_)
        | BrokerError::Decimal(_) => true,
        BrokerError::Transport(_) | BrokerError::Io(_) | BrokerError::Json(_) => false,
    }
}

fn is_expired(rec: &PendingApprovalRecord, now_utc: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(rec.expires_at_utc.trim())
        .ok()
        .is_none_or(|exp| exp.with_timezone(&Utc) <= now_utc)
}

async fn fetch_live_spot_price(client: &QuantVibeClient, symbol: &str) -> Option<FixedDecimal> {
    if let Ok(pack) = client.get_ground_truth(symbol).await {
        if let Some(px) = pack.spot_fixed() {
            return Some(px);
        }
    }
    if let Ok(quotes_val) = client.get_quotes(&[symbol.to_string()]).await {
        let target = quotes_val.get("quotes").unwrap_or(&quotes_val);
        if let Some(arr) = target.as_array() {
            for item in arr {
                if item
                    .get("symbol")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(symbol))
                {
                    if let Some(px) = extract_quote_price(item) {
                        return Some(px);
                    }
                }
            }
        } else if let Some(obj) = target.as_object() {
            if let Some(v) = obj.get(symbol) {
                if let Some(px) = extract_quote_price(v) {
                    return Some(px);
                }
            }
        }
    }
    None
}

pub fn today_et_session_start_utc(now_utc: DateTime<Utc>) -> String {
    let et_date = now_utc.with_timezone(&New_York).date_naive();
    let midnight_et = et_date
        .and_hms_opt(0, 0, 0)
        .and_then(|dt| dt.and_local_timezone(New_York).earliest())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now_utc);
    midnight_et.to_rfc3339()
}

/// Sends a redacted, zero-secret webhook notification for a pending human-review intent.
pub async fn notify_pending_approval_webhook(
    webhook_url: &str,
    record: &PendingApprovalRecord,
) -> Result<(), String> {
    let trimmed = webhook_url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid webhook URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook URL must not contain userinfo credentials".into());
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && !(scheme == "http" && is_loopback_host(&parsed)) {
        return Err("non-loopback webhook URL must use https://".into());
    }

    let payload = json!({
        "event": "quant_agent_human_review_required",
        "intent_id": record.intent_id,
        "intent_sha256": record.intent_sha256,
        "agent_id": record.agent_id,
        "execution_env": record.execution_env.as_str(),
        "symbol": record.order.symbol,
        "side": record.order.side.as_wire_str(),
        "order_type": record.order.order_type.as_wire_str(),
        "quantity": record.order.quantity.to_string(),
        "limit_price": record.order.limit_price.map(|p| p.to_string()),
        "observed_spot_price": record.observed_spot_price.to_string(),
        "notional_usd": record.notional_usd.to_string(),
        "matched_rule_ids": record.matched_rule_ids,
        "explanation": redact_secrets(&record.explanation, &[]),
        "expires_at_utc": record.expires_at_utc,
    });
    let dlp = scan_json(&payload, DlpScanMode::TelemetryPayload)
        .map_err(|e| format!("webhook JSON error: {e}"))?;
    if !dlp.passed {
        return Err(format!(
            "local DLP blocked webhook payload ({} violation(s))",
            dlp.violations.len()
        ));
    }

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let resp = http
        .post(trimmed)
        .json(&payload)
        .send()
        .await
        .map_err(|e| redact_secrets(&e.without_url().to_string(), &[trimmed]))?;
    if !resp.status().is_success() {
        return Err(format!("webhook HTTP {}", resp.status().as_u16()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::{AssetType, OrderSide, OrderType};

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn sample_order() -> OrderIntent {
        OrderIntent {
            client_order_id: "qv-12345678-0123456789abcdef0123".into(),
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd("50"),
            limit_price: Some(fd("125")),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: Some("gtc".into()),
            order_class: Some(crate::risk::OrderClass::Bracket),
            take_profit_price: Some(fd("150")),
            stop_loss_price: Some(fd("112")),
            stop_loss_limit_price: None,
            rationale: "large live order".into(),
        }
    }

    #[test]
    fn approval_queue_persists_atomically_with_0600_perms_and_handles_reject_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        let queue = ApprovalQueue::new(&path);
        let now = Utc::now();

        let rec = queue
            .enqueue(
                "live-bot",
                ExecutionEnv::Live,
                sample_order(),
                fd("125"),
                fd("6250"),
                vec!["review-over-5k".into()],
                "exceeds $5,000 live threshold".into(),
                900,
                now,
            )
            .unwrap();
        assert_eq!(rec.status, PendingApprovalStatus::Pending);
        assert_eq!(rec.intent_sha256.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "approval queue file must have 0600 permissions");
        }

        // Listing after TTL marks record Expired
        let later = now + ChronoDuration::seconds(901);
        let listed = queue.list(later).unwrap();
        assert_eq!(listed[0].status, PendingApprovalStatus::Expired);

        // Enqueue a fresh one and reject it
        let rec2 = queue
            .enqueue(
                "live-bot",
                ExecutionEnv::Live,
                sample_order(),
                fd("125"),
                fd("6250"),
                vec!["review-over-5k".into()],
                "test".into(),
                900,
                now,
            )
            .unwrap();
        let rejected = queue.reject(&rec2.intent_id, Some("too risky"), now).unwrap();
        assert_eq!(rejected.status, PendingApprovalStatus::Rejected);
    }

    #[test]
    fn p1_5_approval_queue_concurrent_enqueues_never_lose_updates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        let now = Utc::now();
        std::thread::scope(|s| {
            for i in 0..8usize {
                let q = ApprovalQueue::new(&path);
                s.spawn(move || {
                    q.enqueue(
                        "live-bot",
                        ExecutionEnv::Live,
                        sample_order(),
                        fd("125"),
                        fd("6250"),
                        vec![format!("rule-{i}")],
                        "concurrent enqueue".into(),
                        900,
                        now,
                    )
                    .unwrap();
                });
            }
        });
        let listed = ApprovalQueue::new(&path).list(now).unwrap();
        assert_eq!(listed.len(), 8, "exclusive advisory lock must prevent lost enqueues");
    }
}
