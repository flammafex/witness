use anyhow::{Context, Result};
use std::fs;
use witness_client::{
    verify_log_inclusion, verify_proof_bundle, NetworkVerificationConfig, ProofBundle,
    ProofBundleVerification, ProofVerificationConfig, WitnessClient,
};

use super::{decode_hash, verification_config::load_network_config};

#[allow(clippy::too_many_arguments)]
pub async fn run(
    gateway_url: &str,
    bundle_path: Option<String>,
    hash: Option<String>,
    network_config_path: Option<String>,
    peer_config_paths: Vec<String>,
    online: bool,
    require_log_inclusion: bool,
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
        return Report::default().render(output_format, &bundle, Err(error));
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
    let mut report = Report::default();
    let verdict = async {
        let verification = verify_proof_bundle(&bundle, &config)?;
        let optional_layers = check_optional_layers(&verification);
        report.bundle_verification = Some(verification);
        optional_layers?;
        if require_log_inclusion {
            report
                .check_log_inclusion(
                    gateway_url,
                    bundle.signed_attestation.attestation.hash,
                    &config.network,
                )
                .await?;
        }
        Ok(())
    }
    .await;
    report.render(output_format, &bundle, verdict)
}

fn check_optional_layers(verification: &ProofBundleVerification) -> Result<()> {
    anyhow::ensure!(
        verification.batch_inclusion_verified != Some(false),
        "Batch inclusion path does not match the bundle"
    );
    if let Some((peer, _)) = verification
        .cross_anchors_verified
        .iter()
        .find(|(_, ok)| !ok)
    {
        anyhow::bail!("Cross-anchor from {peer} could not be verified");
    }
    Ok(())
}

#[derive(Default)]
struct Report {
    bundle_verification: Option<ProofBundleVerification>,
    log_inclusion_verified: Option<bool>,
    tree_size: Option<u64>,
}

impl Report {
    async fn check_log_inclusion(
        &mut self,
        gateway_url: &str,
        hash: [u8; 32],
        config: &NetworkVerificationConfig,
    ) -> Result<()> {
        self.log_inclusion_verified = Some(false);
        let client = WitnessClient::new(gateway_url)?;
        let sth = client.sth().await.context(
            "Required log inclusion unavailable: could not fetch latest signed tree head",
        )?;
        let tree_size = sth.tree_size();
        self.tree_size = Some(tree_size);
        let proof = client.log_proof(hash, tree_size).await.with_context(|| {
            format!(
                "Required log inclusion proof unavailable at tree size {tree_size} \
                 (attestation may not yet be logged)"
            )
        })?;

        // Authenticate the very head we requested. A response with a different
        // signed root at the same size is not a proof against the fetched head.
        anyhow::ensure!(
            proof.sth.tree_head == sth.tree_head,
            "Log inclusion proof tree head does not match the latest tree head at size {tree_size}"
        );
        verify_log_inclusion(&proof, hash, config).with_context(|| {
            format!("Required log inclusion verification failed at tree size {tree_size}")
        })?;
        self.log_inclusion_verified = Some(true);
        Ok(())
    }

    fn render(&self, output_format: &str, bundle: &ProofBundle, verdict: Result<()>) -> Result<()> {
        let error = verdict.as_ref().err().map(|error| format!("{error:#}"));
        let verification = self.bundle_verification.as_ref();
        if output_format == "json" {
            let mut response = serde_json::json!({
                "valid": verdict.is_ok(),
                "log_inclusion_verified": self.log_inclusion_verified,
                "tree_size": self.tree_size,
            });
            if let Some(verification) = verification {
                response["verified_signatures"] = verification.verified_signatures.into();
                response["required_signatures"] = verification.required_signatures.into();
                response["batch_inclusion_verified"] =
                    serde_json::json!(verification.batch_inclusion_verified);
                response["cross_anchors_verified"] =
                    serde_json::json!(verification.cross_anchors_verified);
                response["external_anchors_present"] = verification.external_anchors_present.into();
                if verdict.is_ok() {
                    response["level"] = verification.level.to_string().into();
                }
            }
            if let Some(error) = error {
                response["error"] = error.into();
            }
            println!("{}", serde_json::to_string_pretty(&response)?);
        } else if let Some(error) = error {
            println!("INVALID: {error}");
        } else if let Some(verification) = verification {
            println!("VALID");
            println!();
            println!(
                "Hash: {}",
                hex::encode(bundle.signed_attestation.attestation.hash)
            );
            println!(
                "Network: {}",
                bundle.signed_attestation.attestation.network_id
            );
            println!(
                "Signatures: {} valid of {}, {} required",
                verification.verified_signatures,
                bundle.signed_attestation.signature_count(),
                verification.required_signatures
            );
            if verification.batch_inclusion_verified == Some(true) {
                println!("Batch path: matches bundle root (not proof of publication)");
            } else {
                println!("Batch path: not provided");
            }
            if verification.cross_anchors_verified.is_empty() {
                println!("Cross-anchors: none");
            } else {
                println!("Cross-anchors:");
                for (peer, _) in &verification.cross_anchors_verified {
                    println!("  - {peer} OK");
                }
            }
            println!(
                "External anchor proofs present (not verified): {}",
                verification.external_anchors_present
            );
            if let Some(size) = self.tree_size {
                println!("Log inclusion: verified at tree size {size}");
            }
        }
        verdict.context("Proof bundle verification failed")
    }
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
        let bundle = bundle_with_hash([2; 32]);
        for format in ["text", "json"] {
            let verdict = ensure_requested_hash(&bundle, Some([1; 32]));
            assert!(Report::default().render(format, &bundle, verdict).is_err());
        }
    }
}
