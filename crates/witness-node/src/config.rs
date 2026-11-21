use anyhow::{Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use witness_core::SignatureScheme;
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessNodeConfig {
    /// Unique identifier for this witness
    pub id: String,

    /// Signature scheme (retained for configuration compatibility; ed25519 only)
    #[serde(default)]
    pub signature_scheme: SignatureScheme,

    /// Private key (hex encoded Ed25519 seed, 32 bytes)
    #[serde(skip_serializing)]
    pub private_key: String,

    /// HTTP port to listen on
    #[serde(default = "default_port")]
    pub port: u16,

    /// Interface to bind to (secure default: localhost)
    #[serde(default = "default_host")]
    pub host: String,

    /// Network ID this witness belongs to
    pub network_id: String,

    /// Key epoch this witness signs under
    pub key_epoch: u64,

    /// Durable checkpoint state, relative to the node config file if not absolute
    pub checkpoint_state_path: PathBuf,

    /// Bearer token required for signing and checkpoint state requests
    #[serde(skip_serializing)]
    pub signing_auth_token: String,

    /// Previous signing auth token (accepted during rotation)
    #[serde(default, skip_serializing)]
    pub previous_signing_auth_token: Option<String>,

    /// Maximum clock skew allowed (seconds)
    #[serde(default = "default_max_clock_skew")]
    pub max_clock_skew: u64,

    /// Refuse to sign unless the Linux kernel reports a synchronized clock
    #[serde(default)]
    pub require_clock_sync: bool,

    /// Time to refuse signing after detecting a wall-clock step (seconds)
    #[serde(default = "default_clock_recovery_secs")]
    pub clock_recovery_secs: u64,
}

impl Drop for WitnessNodeConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.signing_auth_token.zeroize();
        if let Some(ref mut token) = self.previous_signing_auth_token {
            token.zeroize();
        }
    }
}

fn default_port() -> u16 {
    3000
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_max_clock_skew() -> u64 {
    300 // 5 minutes
}

fn default_clock_recovery_secs() -> u64 {
    60
}

impl WitnessNodeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {:?}", path))?;

        let mut config: WitnessNodeConfig =
            serde_json::from_str(&content).with_context(|| "Failed to parse config JSON")?;

        // Validate private key. SignatureScheme is parsed by witness-core and
        // currently accepts only Ed25519.
        config
            .ed25519_signing_key()
            .with_context(|| "Invalid Ed25519 private key in configuration")?;

        if config.signing_auth_token.trim().is_empty() {
            anyhow::bail!("signing_auth_token must be set and non-empty");
        }

        if config.host.trim().is_empty() {
            anyhow::bail!("host must be set and non-empty");
        }

        if config.require_clock_sync && !cfg!(target_os = "linux") {
            anyhow::bail!("require_clock_sync is only supported on Linux");
        }
        if config.checkpoint_state_path.file_name().is_none() {
            anyhow::bail!("checkpoint_state_path must name a file");
        }
        if config.checkpoint_state_path.is_relative() {
            config.checkpoint_state_path = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&config.checkpoint_state_path);
        }

        Ok(config)
    }

    // Ed25519 methods
    pub fn ed25519_signing_key(&self) -> Result<SigningKey> {
        let key_bytes =
            hex::decode(&self.private_key).with_context(|| "Failed to decode private key")?;

        let key_array: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Private key must be 32 bytes"))?;

        Ok(SigningKey::from_bytes(&key_array))
    }

    pub fn ed25519_verifying_key(&self) -> Result<VerifyingKey> {
        let signing_key = self.ed25519_signing_key()?;
        Ok(signing_key.verifying_key())
    }

    // Generic methods
    pub fn public_key(&self) -> String {
        self.ed25519_verifying_key()
            .map(|k| witness_core::encode_public_key(&k))
            .unwrap_or_else(|_| "invalid".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{write_private, TestDir};

    fn node_json(signature_scheme: Option<&str>) -> serde_json::Value {
        let mut value = serde_json::json!({
            "id": "witness-1",
            "private_key": hex::encode([7u8; 32]),
            "network_id": "test-net",
            "key_epoch": 1,
            "checkpoint_state_path": "checkpoint.json",
            "signing_auth_token": "test-token"
        });
        if let Some(signature_scheme) = signature_scheme {
            value["signature_scheme"] = serde_json::Value::String(signature_scheme.into());
        }

        value
    }

    fn load_config(value: serde_json::Value, dir: &TestDir) -> Result<WitnessNodeConfig> {
        let path = dir.path().join("node.json");
        write_private(&path, value.to_string().as_bytes());
        WitnessNodeConfig::load(&path)
    }

    #[test]
    fn defaults_and_checkpoint_path_resolved_against_config_directory() {
        let dir = TestDir::new();
        let config = load_config(node_json(None), &dir).unwrap();

        assert_eq!(config.signature_scheme, SignatureScheme::Ed25519);
        assert_ne!(config.public_key(), "invalid");
        assert_eq!(config.key_epoch, 1);
        assert_eq!(
            config.checkpoint_state_path,
            dir.path().join("checkpoint.json")
        );
        assert_eq!(config.max_clock_skew, 300);
        assert_eq!(config.clock_recovery_secs, 60);
        assert!(!config.require_clock_sync);
    }

    #[test]
    fn explicit_ed25519_configuration_loads() {
        let config = load_config(node_json(Some("ed25519")), &TestDir::new()).unwrap();

        assert_eq!(config.signature_scheme, SignatureScheme::Ed25519);
        assert_ne!(config.public_key(), "invalid");
    }

    #[test]
    fn explicit_bls_configuration_is_rejected() {
        let result = load_config(node_json(Some("bls")), &TestDir::new());
        assert!(result.is_err(), "legacy BLS configuration must be rejected");
    }

    #[test]
    fn protocol_v2_config_fields_are_required() {
        for key in ["key_epoch", "checkpoint_state_path"] {
            let mut json = node_json(None);
            json.as_object_mut().unwrap().remove(key);
            assert!(load_config(json, &TestDir::new()).is_err());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn kernel_sync_requirement_is_rejected_off_linux() {
        let mut json = node_json(None);
        json["require_clock_sync"] = true.into();
        let error = load_config(json, &TestDir::new()).unwrap_err();
        assert!(error.to_string().contains("only supported on Linux"));
    }
}
