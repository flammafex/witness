use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use clap::Subcommand;
use witness_client::{EvidencePackage, WitnessClient};

#[derive(Subcommand)]
pub enum EvidenceCommands {
    /// Download an evidence package and its individual files (without verifying them)
    Export {
        /// Document SHA-256 hash (hex encoded)
        #[arg(long)]
        hash: String,
        /// New or empty destination directory
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
}

pub async fn run(gateway: &str, command: EvidenceCommands) -> Result<()> {
    match command {
        EvidenceCommands::Export { hash, out } => {
            let digest = super::decode_hash(&hash)?;
            let package = WitnessClient::new(gateway)?.evidence(digest).await?;
            export(&out, &package)?;
            println!("Exported evidence to {}", out.display());
        }
    }
    Ok(())
}

fn export(dir: &Path, package: &EvidencePackage) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create export directory {}", dir.display()))?;
    ensure!(
        dir.read_dir()
            .with_context(|| format!("cannot read export directory {}", dir.display()))?
            .next()
            .is_none(),
        "export directory must be empty: {}",
        dir.display()
    );
    write_new(dir, "document.ers", &package.document.evidence_record)?;
    write_new(dir, "receipt.json", &package.receipt.content)?;
    write_new(dir, "receipt.ers", &package.receipt.evidence_record)?;
    if let Some(proof) = &package.proof_bundle {
        write_new(dir, "proof.json", &serde_json::to_vec_pretty(proof)?)?;
    }
    write_new(
        dir,
        "key-history.json",
        &serde_json::to_vec_pretty(&package.key_history)?,
    )?;
    write_new(dir, "package.json", &serde_json::to_vec_pretty(package)?)
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let path = dir.join(name);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut file| file.write_all(bytes))
        .with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_writes_exact_receipt_bytes_and_omits_missing_proof() {
        let key = witness_core::encode_public_key(&witness_core::generate_keypair().1);
        let package: EvidencePackage = serde_json::from_value(serde_json::json!({
            "format": "witness-evidence/v1",
            "document": {"sha256": hex::encode([1; 32]), "evidence_record": "AQI="},
            "receipt": {"content": "eyAgfQo=", "sha256": hex::encode([2; 32]), "evidence_record": "AwQ="},
            "key_history": {
                "genesis": {
                    "id": "n", "key_epoch": 1,
                    "log": {"origin": "example.org/log", "public_key": key},
                    "witnesses": [{"id": "example.org/w1", "pubkey": key}],
                    "threshold": 1, "signature_scheme": "ed25519",
                    "time_policy": {"max_skew_secs": 300}
                },
                "transitions": []
            }
        }))
        .unwrap();
        let dir = std::env::temp_dir().join(format!(
            "witness-evidence-export-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fs::create_dir(&dir).unwrap();
        let _cleanup = Cleanup(dir.clone());
        export(&dir, &package).unwrap();
        assert_eq!(fs::read(dir.join("receipt.json")).unwrap(), b"{  }\n");
        assert_eq!(fs::read(dir.join("document.ers")).unwrap(), [1, 2]);
        assert_eq!(fs::read(dir.join("receipt.ers")).unwrap(), [3, 4]);
        assert!(!dir.join("proof.json").exists());
        assert!(dir.join("key-history.json").exists());
        assert!(dir.join("package.json").exists());
        assert!(export(&dir, &package).is_err());
    }
}
