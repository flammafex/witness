use anyhow::{Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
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

    /// Bearer token required for /v1/sign requests
    #[serde(skip_serializing)]
    pub signing_auth_token: String,

    /// Previous signing auth token (accepted during rotation)
    #[serde(default, skip_serializing)]
    pub previous_signing_auth_token: Option<String>,

    /// Maximum clock skew allowed (seconds)
    #[serde(default = "default_max_clock_skew")]
    pub max_clock_skew: u64,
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

impl WitnessNodeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {:?}", path))?;

        let config: WitnessNodeConfig =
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

    static CONFIG_TEST_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn write_config(signature_scheme: Option<&str>) -> std::path::PathBuf {
        let mut value = serde_json::json!({
            "id": "witness-1",
            "private_key": hex::encode([7u8; 32]),
            "network_id": "test-net",
            "signing_auth_token": "test-token"
        });
        if let Some(signature_scheme) = signature_scheme {
            value["signature_scheme"] = serde_json::Value::String(signature_scheme.into());
        }

        // Parallel tests in this process share a pid and the system clock can
        // tick coarsely, so a counter guarantees a unique temp path.
        let counter = CONFIG_TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "witness-node-config-{}-{}-{}.json",
            std::process::id(),
            counter,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, value.to_string()).unwrap();
        path
    }

    #[test]
    fn missing_signature_scheme_defaults_to_ed25519() {
        let path = write_config(None);
        let config = WitnessNodeConfig::load(&path).unwrap();
        std::fs::remove_file(path).unwrap();

        assert_eq!(config.signature_scheme, SignatureScheme::Ed25519);
        assert_ne!(config.public_key(), "invalid");
    }

    #[test]
    fn explicit_ed25519_configuration_loads() {
        let path = write_config(Some("ed25519"));
        let config = WitnessNodeConfig::load(&path).unwrap();
        std::fs::remove_file(path).unwrap();

        assert_eq!(config.signature_scheme, SignatureScheme::Ed25519);
        assert_ne!(config.public_key(), "invalid");
    }

    #[test]
    fn explicit_bls_configuration_is_rejected() {
        let path = write_config(Some("bls"));
        let result = WitnessNodeConfig::load(&path);
        std::fs::remove_file(path).unwrap();

        assert!(result.is_err(), "legacy BLS configuration must be rejected");
    }
}
