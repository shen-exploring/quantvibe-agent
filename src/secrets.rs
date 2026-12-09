//! Strictly write-only local `0600` secret store for `quant-agent`.
//!
//! 3-TIER SECRET DOMAIN ISOLATION:
//! - `quant-agent` holds ONLY:
//!   1. `QUANTVIBE_API_KEY` (per-user QuantVibe read-only intel & telemetry key)
//!   2. `TRADE_GATEWAY_TOKEN` (Bearer token to authenticate to `quantvibe-trade-gateway`)
//!   3. `AGENT_AI_API_KEY` (optional BYOK OpenAI-compatible LLM key — only needed for
//!      `openai_compatible` in 2-container mode or forwarded strictly to an isolated
//!      `agent-codex` sandbox; NOT needed for `$0` `deterministic` or OAuth-authenticated
//!      `agent-acp` sidecars; NEVER sent to QuantVibe Cloud or `quantvibe-trade-gateway`!)
//!   4. `QUANTVIBE_SWARM_TOKEN` (optional token to authenticate to `agent-swarm` / sidecars)
//! - Broker API keys (`ALPACA_*`, `APCA_*`, Robinhood, IBKR) belong EXCLUSIVELY
//!   in `quantvibe-trade-gateway` and are REJECTED here.
//!
//! HARD ZERO-REVEAL INVARIANT:
//! - Secrets may ONLY be written (`save_secret`) or cleared (`delete_secret`).
//! - NO public API, HTTP response, HTML render, config dump, or `Debug` format
//!   may EVER expose a saved secret value — NOT EVEN masked tails (`***xxxx`).
//! - External callers receive ONLY [`SecretStatus`] (`configured: bool`,
//!   `source`, `updated_at_utc`).

use crate::state::{
    acquire_exclusive_lock, atomic_write_json_0600, default_state_dir, read_json_or_default,
    STATE_LOCK_TIMEOUT,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecretStoreError {
    #[error("broker API keys (`{0}`) belong exclusively in quantvibe-trade-gateway and are never stored in quant-agent")]
    BrokerSecretDisallowed(String),
    #[error("unsupported secret key `{0}` (allowed in quant-agent: QUANTVIBE_API_KEY, TRADE_GATEWAY_TOKEN, AGENT_AI_API_KEY, QUANTVIBE_SWARM_TOKEN)")]
    UnknownKey(String),
    #[error("secret value cannot be empty or contain newline/control characters")]
    InvalidValue,
    #[error("secret store I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Strictly scoped allowlist of secret keys permitted inside `quant-agent`.
/// Broker credentials live ONLY in `quantvibe-trade-gateway`; `AGENT_AI_API_KEY`
/// is optional and only needed for BYOK `openai_compatible` or isolated `agent-codex` sandboxes
/// (not required for `$0` deterministic or OAuth-authenticated `agent-acp` sidecars).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecretKeyName {
    QuantvibeApiKey,
    TradeGatewayToken,
    AgentAiApiKey,
    QuantvibeSwarmToken,
}

impl SecretKeyName {
    pub const ALL: &'static [SecretKeyName] = &[
        Self::QuantvibeApiKey,
        Self::TradeGatewayToken,
        Self::AgentAiApiKey,
        Self::QuantvibeSwarmToken,
    ];

    pub fn env_name(self) -> &'static str {
        match self {
            Self::QuantvibeApiKey => "QUANTVIBE_API_KEY",
            Self::TradeGatewayToken => "TRADE_GATEWAY_TOKEN",
            Self::AgentAiApiKey => "AGENT_AI_API_KEY",
            Self::QuantvibeSwarmToken => "QUANTVIBE_SWARM_TOKEN",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::QuantvibeApiKey => "Optional: QuantVibe Platform Intel & Arena (API Key — not required for standalone local trading)",
            Self::TradeGatewayToken => "Trade API Gateway Token (authenticates to quantvibe-trade-gateway)",
            Self::AgentAiApiKey => "Agent AI / LLM API Key (optional — only needed for openai_compatible or agent-codex; NOT required for $0 deterministic or OAuth-authenticated agent-acp sidecars)",
            Self::QuantvibeSwarmToken => "Agent Swarm Auth Token (optional auth for agent-swarm orchestrator)",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, SecretStoreError> {
        let up = raw.trim().to_ascii_uppercase();
        match up.as_str() {
            "QUANTVIBE_API_KEY" => Ok(Self::QuantvibeApiKey),
            "TRADE_GATEWAY_TOKEN"
            | "TRADE_GATEWAY_AUTH_TOKEN"
            | "QUANT_GATEWAY_AUTH_TOKEN"
            | "QUANTVIBE_TRADE_GATEWAY_TOKEN" => Ok(Self::TradeGatewayToken),
            "AGENT_AI_API_KEY" | "OPENAI_API_KEY" => Ok(Self::AgentAiApiKey),
            "QUANTVIBE_SWARM_TOKEN" | "AGENT_SWARM_TOKEN" => Ok(Self::QuantvibeSwarmToken),
            k if k.starts_with("ALPACA_")
                || k.starts_with("APCA_")
                || k.contains("BROKER")
                || k.contains("ROBINHOOD")
                || k.contains("IBKR") =>
            {
                Err(SecretStoreError::BrokerSecretDisallowed(up))
            }
            _ => Err(SecretStoreError::UnknownKey(up)),
        }
    }
}

/// Strictly non-secret metadata exposed by `GET /api/secrets` and `GET /api/state`.
/// Contains ONLY boolean presence, source, and timestamp — NEVER any characters
/// of the secret value (not even masked tails).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretStatus {
    pub key: String,
    pub label: String,
    pub configured: bool,
    /// `"secret_store"` | `"env"` | `"none"`
    pub source: String,
    pub updated_at_utc: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSecretEntry {
    value: String,
    updated_at_utc: String,
}

impl fmt::Debug for StoredSecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSecretEntry")
            .field("value", &"[REDACTED]")
            .field("updated_at_utc", &self.updated_at_utc)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct SecretVaultFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, StoredSecretEntry>,
}

fn default_schema_version() -> u32 {
    1
}

impl fmt::Debug for SecretVaultFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVaultFile")
            .field("schema_version", &self.schema_version)
            .field("configured_keys", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Resolves the canonical `0600` local secret vault path.
pub fn resolve_secret_store_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("QUANTVIBE_SECRET_STORE_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    match default_state_dir() {
        Some(dir) => dir.join("secrets.json"),
        None => PathBuf::from("./.quant-agent-secrets.json"),
    }
}

/// Lock-protected `0600` local write-only secret store.
#[derive(Clone)]
pub struct SecretStore {
    path: PathBuf,
}

impl fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretStore")
            .field("path", &self.path)
            .finish()
    }
}

impl SecretStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_store() -> Self {
        Self::new(resolve_secret_store_path())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_file(&self) -> Result<SecretVaultFile, SecretStoreError> {
        Ok(read_json_or_default(&self.path)?)
    }

    /// Saves or rotates a secret atomically at `0600` and returns strictly
    /// non-secret [`SecretStatus`]. Never echoes or logs the value.
    pub fn save_secret(
        &self,
        key: SecretKeyName,
        raw_value: &str,
    ) -> Result<SecretStatus, SecretStoreError> {
        let trimmed = raw_value.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            return Err(SecretStoreError::InvalidValue);
        }
        let now = Utc::now().to_rfc3339();
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut vault = self.load_file()?;
        vault.entries.insert(
            key.env_name().to_string(),
            StoredSecretEntry {
                value: trimmed.to_string(),
                updated_at_utc: now.clone(),
            },
        );
        atomic_write_json_0600(&self.path, &vault)?;
        Ok(SecretStatus {
            key: key.env_name().to_string(),
            label: key.label().to_string(),
            configured: true,
            source: "secret_store".to_string(),
            updated_at_utc: Some(now),
        })
    }

    /// Deletes a secret from the local `0600` store and returns strictly
    /// non-secret [`SecretStatus`] (indicating `"env"` if still present in env).
    pub fn delete_secret(&self, key: SecretKeyName) -> Result<SecretStatus, SecretStoreError> {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut vault = self.load_file()?;
        let removed = vault.entries.remove(key.env_name()).is_some();
        if removed {
            atomic_write_json_0600(&self.path, &vault)?;
        }
        Ok(self.status_for_from_vault(key, &vault))
    }

    /// Returns strictly non-secret status for every allowlisted secret key.
    pub fn status_all(&self) -> Vec<SecretStatus> {
        let vault = self.load_file().unwrap_or_default();
        SecretKeyName::ALL
            .iter()
            .map(|&k| self.status_for_from_vault(k, &vault))
            .collect()
    }

    pub fn status_for(&self, key: SecretKeyName) -> SecretStatus {
        let vault = self.load_file().unwrap_or_default();
        self.status_for_from_vault(key, &vault)
    }

    fn status_for_from_vault(&self, key: SecretKeyName, vault: &SecretVaultFile) -> SecretStatus {
        if let Some(entry) = vault.entries.get(key.env_name()) {
            if !entry.value.trim().is_empty() {
                return SecretStatus {
                    key: key.env_name().to_string(),
                    label: key.label().to_string(),
                    configured: true,
                    source: "secret_store".to_string(),
                    updated_at_utc: Some(entry.updated_at_utc.clone()),
                };
            }
        }
        let env_present = lookup_env_secret(key).is_some();
        SecretStatus {
            key: key.env_name().to_string(),
            label: key.label().to_string(),
            configured: env_present,
            source: if env_present {
                "env".to_string()
            } else {
                "none".to_string()
            },
            updated_at_utc: None,
        }
    }

    /// Internal runtime resolution ONLY: local `0600` vault takes precedence over
    /// environment variables so key saves/rotations via Web UI take effect immediately.
    pub(crate) fn resolve_runtime_secret(&self, key: SecretKeyName) -> Option<String> {
        if let Ok(vault) = self.load_file() {
            if let Some(entry) = vault.entries.get(key.env_name()) {
                let trimmed = entry.value.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        lookup_env_secret(key)
    }

    /// Internal helper ONLY for passing stored secret values to `dlp::redact_secrets`
    /// so no error string or log message can ever echo a saved secret.
    pub(crate) fn stored_values_for_redaction(&self) -> Vec<String> {
        let Ok(vault) = self.load_file() else {
            return Vec::new();
        };
        vault
            .entries
            .values()
            .map(|e| e.value.trim().to_string())
            .filter(|v| v.len() >= 4)
            .collect()
    }
}

fn lookup_env_secret_with<F>(key: SecretKeyName, get_env: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let primary = key.env_name();
    let candidates: &[&str] = match key {
        SecretKeyName::TradeGatewayToken => &[
            "TRADE_GATEWAY_TOKEN",
            "TRADE_GATEWAY_AUTH_TOKEN",
            "QUANT_GATEWAY_AUTH_TOKEN",
            "QUANTVIBE_TRADE_GATEWAY_TOKEN",
        ],
        SecretKeyName::AgentAiApiKey => &["AGENT_AI_API_KEY", "OPENAI_API_KEY"],
        SecretKeyName::QuantvibeSwarmToken => &["QUANTVIBE_SWARM_TOKEN", "AGENT_SWARM_TOKEN"],
        _ => std::slice::from_ref(&primary),
    };
    for &env_key in candidates {
        if let Some(v) = get_env(env_key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn lookup_env_secret(key: SecretKeyName) -> Option<String> {
    lookup_env_secret_with(key, |env_key| std::env::var(env_key).ok())
}

/// Convenience resolver using the default `0600` secret store + env fallback.
pub(crate) fn resolve_secret_or_env(key: SecretKeyName) -> Option<String> {
    SecretStore::default_store().resolve_runtime_secret(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn write_only_secret_store_persists_0600_and_never_reveals_values_or_tails() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::new(dir.path().join("vault").join("secrets.json"));
        let canary = "qv_live_CanaryWriteOnlySecretValue9988776655";

        let st = store
            .save_secret(SecretKeyName::QuantvibeApiKey, canary)
            .unwrap();
        assert!(st.configured);
        assert_eq!(st.source, "secret_store");
        assert!(st.updated_at_utc.is_some());

        let status_json = serde_json::to_string(&store.status_all()).unwrap();
        assert!(!status_json.contains(canary));
        assert!(!status_json.contains("6655"));
        assert!(!status_json.contains("qv_live_"));

        assert_eq!(
            store
                .resolve_runtime_secret(SecretKeyName::QuantvibeApiKey)
                .as_deref(),
            Some(canary)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Strict broker-key isolation: broker keys are REJECTED in quant-agent!
        assert!(matches!(
            SecretKeyName::parse("ALPACA_API_KEY"),
            Err(SecretStoreError::BrokerSecretDisallowed(_))
        ));
        assert!(matches!(
            SecretKeyName::parse("ALPACA_SECRET_KEY"),
            Err(SecretStoreError::BrokerSecretDisallowed(_))
        ));
        // Agent AI API key (and OPENAI_API_KEY alias) maps cleanly to write-only AgentAiApiKey
        assert_eq!(
            SecretKeyName::parse("AGENT_AI_API_KEY").unwrap(),
            SecretKeyName::AgentAiApiKey
        );
        assert_eq!(
            SecretKeyName::parse("OPENAI_API_KEY").unwrap(),
            SecretKeyName::AgentAiApiKey
        );

        // Control chars / empty values are rejected
        assert!(store
            .save_secret(SecretKeyName::TradeGatewayToken, "   ")
            .is_err());
        assert!(store
            .save_secret(SecretKeyName::TradeGatewayToken, "bad\nnewline")
            .is_err());

        // Delete removes from store
        let after = store.delete_secret(SecretKeyName::QuantvibeApiKey).unwrap();
        assert_ne!(after.source, "secret_store");
    }

    #[test]
    fn trade_gateway_token_accepts_auth_token_aliases() {
        assert_eq!(
            SecretKeyName::parse("TRADE_GATEWAY_AUTH_TOKEN").unwrap(),
            SecretKeyName::TradeGatewayToken
        );
        assert_eq!(
            SecretKeyName::parse("QUANT_GATEWAY_AUTH_TOKEN").unwrap(),
            SecretKeyName::TradeGatewayToken
        );

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "QUANT_GATEWAY_AUTH_TOKEN",
            "quant_gateway_alias_token_123456".to_string(),
        );
        assert_eq!(
            lookup_env_secret_with(SecretKeyName::TradeGatewayToken, |k| env_map.get(k).cloned())
                .as_deref(),
            Some("quant_gateway_alias_token_123456")
        );

        env_map.insert(
            "TRADE_GATEWAY_AUTH_TOKEN",
            "trade_gateway_auth_alias_123456".to_string(),
        );
        assert_eq!(
            lookup_env_secret_with(SecretKeyName::TradeGatewayToken, |k| env_map.get(k).cloned())
                .as_deref(),
            Some("trade_gateway_auth_alias_123456")
        );

        env_map.insert(
            "TRADE_GATEWAY_TOKEN",
            "primary_trade_gateway_tok_123456".to_string(),
        );
        assert_eq!(
            lookup_env_secret_with(SecretKeyName::TradeGatewayToken, |k| env_map.get(k).cloned())
                .as_deref(),
            Some("primary_trade_gateway_tok_123456")
        );
    }
}
