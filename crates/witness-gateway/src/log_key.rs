//! The gateway's log signing key (C2SP checkpoint log signature).

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use std::path::Path;
use zeroize::Zeroizing;

/// Load the log key from a file containing a hex-encoded 32-byte Ed25519
/// seed (surrounding whitespace allowed), and check it matches the log public
/// key in the network configuration. The seed is never logged.
pub fn load_log_key(path: &Path, expected_public_key: &str) -> Result<SigningKey> {
    let contents = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read log key file {}", path.display()))?,
    );
    let seed = Zeroizing::new(
        hex::decode(contents.trim()).context("Log key file must contain a hex-encoded seed")?,
    );
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Log key seed must be 32 bytes"))?,
    );
    let key = SigningKey::from_bytes(&seed);
    let expected = witness_core::decode_public_key(expected_public_key)
        .context("Invalid log public key in network configuration")?;
    anyhow::ensure!(
        key.verifying_key() == expected,
        "Log key file does not match log.public_key in the network configuration"
    );
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp(name: &str, contents: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("witness-log-key-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn loads_matching_key_and_rejects_mismatch_or_malformed_seed() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let public = hex::encode(key.verifying_key().as_bytes());
        let path = write_temp("ok", &format!("  {}\n", hex::encode([5; 32])));
        assert_eq!(load_log_key(&path, &public).unwrap().to_bytes(), [5; 32]);

        let other = hex::encode(SigningKey::from_bytes(&[6; 32]).verifying_key().as_bytes());
        let error = load_log_key(&path, &other).unwrap_err();
        assert!(error.to_string().contains("does not match"));
        std::fs::remove_file(&path).unwrap();

        for (name, contents) in [("short", "abcd"), ("nothex", "zz")] {
            let path = write_temp(name, contents);
            assert!(load_log_key(&path, &public).is_err());
            std::fs::remove_file(&path).unwrap();
        }
        assert!(load_log_key(Path::new("/nonexistent/log.key"), &public).is_err());
    }
}
