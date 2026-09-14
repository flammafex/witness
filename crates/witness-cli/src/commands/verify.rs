use anyhow::{Context, Result};
use std::fs;
use witness_core::types::{AttestationJobResponse, AttestationJobStatus};
use witness_core::{NetworkVerificationConfig, SignedAttestation};

use witness_client::WitnessClient;

pub async fn run(gateway_url: &str, file_path: &str, output_format: &str) -> Result<()> {
    validate_output_format(output_format)?;

    // Load attestation from file
    let content = fs::read_to_string(file_path)
        .with_context(|| format!("Failed to read attestation file: {}", file_path))?;

    let attestation = load_signed_attestation(&content)?;

    if output_format == "text" {
        println!("Verifying attestation...");
        println!("Hash: {}", hex::encode(attestation.attestation.hash));
        println!();
    }

    // Fetch network config (contains public keys) for local verification
    let client = WitnessClient::new(gateway_url)?;
    let config: NetworkVerificationConfig = client.network().await?;

    // Verify locally using witness-core cryptographic verification
    let result = witness_core::verify_signed_attestation(&attestation, &config);

    // Output results
    match output_format {
        "json" => match result {
            Ok(count) => {
                let response = serde_json::json!({
                    "valid": true,
                    "verified_signatures": count,
                    "required_signatures": config.threshold,
                    "message": format!(
                        "Valid: {} of {} signatures verified, {} required",
                        count,
                        config.witnesses.len(),
                        config.threshold
                    ),
                });
                println!("{}", serde_json::to_string_pretty(&response)?);
            }
            Err(error) => return verification_failure(output_format, &error.to_string()),
        },
        "text" => match result {
            Ok(count) => {
                println!("VALID");
                println!();
                println!(
                    "{} of {} signatures verified, {} required",
                    count,
                    config.witnesses.len(),
                    config.threshold
                );
            }
            Err(error) => return verification_failure(output_format, &error.to_string()),
        },
        _ => unreachable!("output format was validated above"),
    }

    Ok(())
}

fn load_signed_attestation(content: &str) -> Result<SignedAttestation> {
    let value: serde_json::Value =
        serde_json::from_str(content).context("Failed to parse verification JSON")?;

    // Job snapshots have fields that a direct SignedAttestation does not.  Look
    // for those fields first so a pending/failed snapshot cannot be accepted as
    // a direct attestation merely because serde ignores unknown fields.
    let is_job_snapshot = value.get("status").is_some()
        || value.get("signed_attestation").is_some()
        || value.get("attempts").is_some();

    if is_job_snapshot {
        let job: AttestationJobResponse =
            serde_json::from_value(value).context("Malformed attestation job snapshot")?;

        let signed = match job.status {
            AttestationJobStatus::Confirmed => job.signed_attestation.ok_or_else(|| {
                anyhow::anyhow!("Confirmed attestation job snapshot is missing signed_attestation")
            })?,
            AttestationJobStatus::Pending => {
                anyhow::bail!("Cannot verify pending attestation job snapshot")
            }
            AttestationJobStatus::Retryable => {
                anyhow::bail!("Cannot verify retryable attestation job snapshot")
            }
            AttestationJobStatus::Failed => {
                anyhow::bail!("Cannot verify failed attestation job snapshot")
            }
        };

        if job.attestation != signed.attestation {
            anyhow::bail!("Malformed confirmed attestation job snapshot: attestation mismatch");
        }

        Ok(signed)
    } else {
        serde_json::from_value(value)
            .context("Expected a SignedAttestation or an attestation job snapshot")
    }
}

fn validate_output_format(output_format: &str) -> Result<()> {
    match output_format {
        "json" | "text" => Ok(()),
        _ => anyhow::bail!("Invalid output format: {}", output_format),
    }
}

fn verification_failure(output_format: &str, message: &str) -> Result<()> {
    match output_format {
        "json" => {
            let response = serde_json::json!({
                "valid": false,
                "error": message,
            });
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        "text" => {
            println!("INVALID");
            println!();
            println!("{}", message);
        }
        _ => anyhow::bail!("Invalid output format: {}", output_format),
    }

    anyhow::bail!("Attestation verification failed: {}", message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use witness_core::types::AttestationJobStatus;
    use witness_core::Attestation;

    fn signed_attestation() -> SignedAttestation {
        SignedAttestation::new(Attestation {
            hash: [7; 32],
            timestamp: 123,
            network_id: "home".to_string(),
            sequence: 1,
        })
    }

    #[test]
    fn receipt_roundtrip_accepts_direct_and_confirmed_snapshot() {
        let signed = signed_attestation();
        let direct = serde_json::to_string(&signed).unwrap();
        assert_eq!(
            load_signed_attestation(&direct).unwrap().attestation,
            signed.attestation
        );

        let job = AttestationJobResponse {
            attestation: signed.attestation.clone(),
            status: AttestationJobStatus::Confirmed,
            signed_attestation: Some(signed.clone()),
            attempts: 1,
            next_attempt_at: None,
            last_error: None,
        };
        let snapshot = serde_json::to_string(&job).unwrap();
        let parsed = load_signed_attestation(&snapshot).unwrap();
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::to_value(signed).unwrap()
        );
    }

    #[test]
    fn nonconfirmed_and_malformed_snapshots_are_rejected() {
        let signed = signed_attestation();
        for status in [
            AttestationJobStatus::Pending,
            AttestationJobStatus::Retryable,
            AttestationJobStatus::Failed,
        ] {
            let job = AttestationJobResponse {
                attestation: signed.attestation.clone(),
                status,
                signed_attestation: None,
                attempts: 1,
                next_attempt_at: None,
                last_error: None,
            };
            let error = load_signed_attestation(&serde_json::to_string(&job).unwrap())
                .unwrap_err()
                .to_string();
            assert!(error.contains(&format!("{:?}", status).to_lowercase()));
        }

        assert!(load_signed_attestation(r#"{"status":"confirmed"}"#).is_err());
        assert!(load_signed_attestation("not json").is_err());
    }

    #[test]
    fn both_output_modes_return_errors_after_rendering_failure() {
        assert!(verification_failure("text", "bad signature").is_err());
        assert!(verification_failure("json", "bad signature").is_err());
    }
}
