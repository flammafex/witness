use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use witness_core::types::{AttestationJobResponse, AttestationJobStatus};
use witness_core::SignedAttestation;

use super::{decode_hash, print_time_bound, HistorySource, VerificationTrust};
use witness_client::{verify_with_history, Error};
use witness_core::WitnessError;

pub async fn run(
    gateway_url: &str,
    file_path: &str,
    trust: &VerificationTrust,
    history_source: &HistorySource,
    hash_hex: Option<&str>,
    data_path: Option<&str>,
    output_format: &str,
) -> Result<()> {
    validate_output_format(output_format)?;

    let content = fs::read_to_string(file_path)
        .with_context(|| format!("Failed to read attestation file: {}", file_path));
    let attestation = match content.and_then(|content| load_signed_attestation(&content)) {
        Ok(attestation) => attestation,
        Err(error) => {
            return verification_failure(
                output_format,
                trust.label(),
                None,
                None,
                &format!("{error:#}"),
            )
        }
    };
    let receipt_hash = hex::encode(attestation.attestation.hash);
    let epoch = attestation.attestation.key_epoch;

    if output_format == "text" {
        println!("Hash: {receipt_hash}");
    }

    let mut history_status = None;
    let result: Result<_> = async {
        let expected_hash = if let Some(hash) = hash_hex {
            Some(decode_hash(hash)?)
        } else if let Some(path) = data_path {
            let content =
                fs::read(path).with_context(|| format!("Failed to read data file: {path}"))?;
            Some(Sha256::digest(content).into())
        } else {
            None
        };
        if let Some(expected) = expected_hash {
            if expected != attestation.attestation.hash {
                return Err(Error::HashMismatch {
                    expected: hex::encode(expected),
                    actual: receipt_hash.clone(),
                }
                .into());
            }
        }
        let pin = trust.load(gateway_url, output_format).await?;
        let history = history_source
            .resolve(gateway_url, &pin, &[epoch], output_format)
            .await?;
        history_status = Some(history.status());
        let verification = verify_with_history(&attestation, &history.history).map_err(|error| {
            if matches!(error, Error::Verification(WitnessError::EpochCompromised { .. })) {
                anyhow::Error::new(error).context(
                    "A compromised receipt requires log anchoring at the final checkpoint; use verify-proof with an independently re-pinned config",
                )
            } else {
                error.into()
            }
        })?;
        Ok(verification)
    }
    .await;
    let verification = match result {
        Ok(result) => result,
        Err(error) => {
            return verification_failure(
                output_format,
                trust.label(),
                Some(&receipt_hash),
                history_status,
                &format!("{error:#}"),
            )
        }
    };

    let witness_core::ReceiptVerification {
        verified_signatures,
        required_signatures,
        signed_at_earliest,
        signed_at_latest,
    } = verification;
    let signatures =
        format!("{verified_signatures} signatures verified, {required_signatures} required");
    if output_format == "json" {
        let response = serde_json::json!({
            "valid": true,
            "trust": trust.label(),
            "key_history": history_status,
            "hash": receipt_hash,
            "verified_signatures": verified_signatures,
            "required_signatures": required_signatures,
            "signed_at_earliest": signed_at_earliest,
            "signed_at_latest": signed_at_latest,
            "existed_no_later_than": signed_at_latest,
            "anchored_by_key_transition": false,
            "key_epoch": epoch,
            "message": format!("Valid: {signatures}"),
        });
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("VALID");
        println!("{signatures}");
        println!("Key epoch: {epoch}");
        print_time_bound(signed_at_latest, false);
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

fn verification_failure(
    output_format: &str,
    trust: &str,
    hash: Option<&str>,
    history_status: Option<&str>,
    message: &str,
) -> Result<()> {
    match output_format {
        "json" => {
            let mut response = serde_json::json!({
                "valid": false,
                "trust": trust,
                "hash": hash,
                "error": message,
            });
            if let Some(status) = history_status {
                response["key_history"] = status.into();
            }
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        "text" => {
            println!("INVALID: {message}");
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
            key_epoch: 1,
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
        assert!(verification_failure("text", "pinned", None, None, "bad signature").is_err());
        assert!(verification_failure("json", "gateway", None, None, "bad signature").is_err());
    }
}
