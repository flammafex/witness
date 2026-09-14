use anyhow::{Context, Result};
use std::fs;
use witness_core::{NetworkVerificationConfig, ProofBundle, ProofVerificationConfig};

use witness_client::WitnessClient;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    gateway_url: &str,
    bundle_path: Option<String>,
    hash: Option<String>,
    network_config_path: Option<String>,
    peer_config_paths: Vec<String>,
    online: bool,
    output_format: &str,
) -> Result<()> {
    validate_output_format(output_format)?;

    // Decode before fetching anything and retain the requested bytes for the
    // bundle-identity check below.  The requested hash is part of the command's
    // integrity input, not merely a URL path parameter.
    let requested_hash = hash.as_deref().map(decode_hash).transpose()?;

    // 1. Load the proof bundle: from file or by fetching from the gateway.
    let bundle: ProofBundle = if let Some(path) = bundle_path {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read bundle file: {}", path))?;
        serde_json::from_str(&content).context("Failed to parse bundle JSON")?
    } else if let Some(hash) = requested_hash {
        let client = WitnessClient::new(gateway_url)?;
        client.get_bundle(hash).await?
    } else {
        anyhow::bail!("Must provide either --bundle <path> or --hash <hex>");
    };

    // Do this immediately after the bundle fetch, before loading or fetching
    // any home or peer verification configuration.  A gateway must not be able
    // to substitute a valid proof for a different requested hash.
    if let Err(error) = ensure_requested_hash(&bundle, requested_hash) {
        return verification_failure(output_format, &error.to_string());
    }

    // 2. Resolve the home network's config: from file (offline) or fetched (online).
    let network: NetworkVerificationConfig = if let Some(path) = network_config_path {
        load_network_config(&path)?
    } else if online {
        let client = WitnessClient::new(gateway_url)?;
        client.network().await?
    } else {
        anyhow::bail!(
            "Provide --network-config <path> for offline verification, or pass --online to \
             fetch the home network's config from the gateway"
        );
    };

    // 3. Resolve peer configs (each --peer-config path) plus, in online mode,
    //    fetch any peer referenced by the bundle's cross-anchors that we don't
    //    already have a local config for.
    let mut peers: Vec<NetworkVerificationConfig> = peer_config_paths
        .iter()
        .map(|p| load_network_config(p))
        .collect::<Result<Vec<_>>>()?;

    if online {
        let client = WitnessClient::new(gateway_url)?;
        for cross_anchor in &bundle.cross_anchors {
            if peers
                .iter()
                .any(|p| p.id == cross_anchor.witnessing_network)
            {
                continue;
            }
            // Look up peer's gateway URL in the home network config
            let peer_info = network
                .federation
                .peer_networks
                .iter()
                .find(|p| p.id == cross_anchor.witnessing_network);
            match peer_info {
                Some(peer) => match client.network_from(&peer.gateway).await {
                    Ok(cfg) => peers.push(cfg),
                    Err(e) => {
                        if output_format == "text" {
                            eprintln!(
                                "Warning: failed to fetch peer config for {}: {}",
                                cross_anchor.witnessing_network, e
                            );
                        }
                    }
                },
                None => {
                    if output_format == "text" {
                        eprintln!(
                            "Warning: cross-anchor from unknown peer network: {}",
                            cross_anchor.witnessing_network
                        );
                    }
                }
            }
        }
    }

    let config = ProofVerificationConfig { network, peers };

    let result = witness_core::verify_proof_bundle(&bundle, &config);

    match output_format {
        "json" => match result {
            Ok(verification) => {
                let response = serde_json::json!({
                    "valid": true,
                    "verified_signatures": verification.verified_signatures,
                    "required_signatures": verification.required_signatures,
                    "batch_inclusion_verified": verification.batch_inclusion_verified,
                    "cross_anchors_verified": verification.cross_anchors_verified,
                    "external_anchors_present": verification.external_anchors_present,
                    "level": verification.level.to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&response)?);
            }
            Err(e) => {
                return verification_failure(output_format, &e.to_string());
            }
        },
        "text" => match result {
            Ok(verification) => {
                println!("VALID");
                println!();
                println!(
                    "Hash:         {}",
                    hex::encode(bundle.signed_attestation.attestation.hash)
                );
                println!(
                    "Network:      {}",
                    bundle.signed_attestation.attestation.network_id
                );
                println!(
                    "Threshold:    {} of {} signatures verified ({} required)",
                    verification.verified_signatures,
                    bundle.signed_attestation.signature_count(),
                    verification.required_signatures
                );
                match verification.batch_inclusion_verified {
                    Some(true) => println!("Batch:        merkle inclusion verified"),
                    Some(false) => println!("Batch:        merkle inclusion FAILED"),
                    None => println!("Batch:        not yet batched"),
                }
                if verification.cross_anchors_verified.is_empty() {
                    println!("Cross-anchors: none");
                } else {
                    println!("Cross-anchors:");
                    for (peer, ok) in &verification.cross_anchors_verified {
                        println!("  - {} {}", peer, if *ok { "OK" } else { "FAILED" });
                    }
                }
                println!(
                    "External anchors: {}",
                    verification.external_anchors_present
                );
                println!("Level:        {}", verification.level);
            }
            Err(e) => {
                return verification_failure(output_format, &e.to_string());
            }
        },
        _ => unreachable!("output format was validated above"),
    }

    Ok(())
}

fn validate_output_format(output_format: &str) -> Result<()> {
    match output_format {
        "json" | "text" => Ok(()),
        _ => anyhow::bail!("Invalid output format: {}", output_format),
    }
}

fn ensure_requested_hash(bundle: &ProofBundle, requested_hash: Option<[u8; 32]>) -> Result<()> {
    if let Some(expected_hash) = requested_hash {
        let actual_hash = bundle.signed_attestation.attestation.hash;
        if actual_hash != expected_hash {
            anyhow::bail!(
                "Fetched proof bundle hash {} does not match requested hash {}",
                hex::encode(actual_hash),
                hex::encode(expected_hash)
            );
        }
    }
    Ok(())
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

    anyhow::bail!("Proof bundle verification failed: {}", message)
}

fn load_network_config(path: &str) -> Result<NetworkVerificationConfig> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read network config: {}", path))?;
    serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse network config: {}", path))
}

fn decode_hash(hash_hex: &str) -> Result<[u8; 32]> {
    let bytes =
        hex::decode(hash_hex).context("Invalid hash format: must be hex encoded SHA-256")?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!("Invalid hash length: must be 64 hex characters (32 bytes)")
    })?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use witness_core::{Attestation, SignedAttestation};

    fn bundle_with_hash(hash: [u8; 32]) -> ProofBundle {
        ProofBundle {
            signed_attestation: SignedAttestation::new(Attestation {
                hash,
                timestamp: 123,
                network_id: "home".to_string(),
                sequence: 1,
            }),
            batch_inclusion: None,
            cross_anchors: Vec::new(),
            external_anchors: Vec::new(),
        }
    }

    #[test]
    fn requested_hash_is_retained_and_substitution_is_rejected() {
        let requested = [1; 32];
        let substituted = bundle_with_hash([2; 32]);
        assert_eq!(decode_hash(&hex::encode(requested)).unwrap(), requested);
        let error = ensure_requested_hash(&substituted, Some(requested))
            .unwrap_err()
            .to_string();
        assert!(error.contains(&hex::encode(requested)));
        assert!(error.contains(&hex::encode([2; 32])));
        assert!(ensure_requested_hash(&substituted, None).is_ok());
    }

    #[test]
    fn both_output_modes_return_errors_after_rendering_failure() {
        assert!(verification_failure("text", "hash mismatch").is_err());
        assert!(verification_failure("json", "hash mismatch").is_err());
    }
}
