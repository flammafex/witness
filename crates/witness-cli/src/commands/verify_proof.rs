use anyhow::{Context, Result};
use std::fs;
use witness_client::{
    verify_proof_bundle, ProofBundle, ProofBundleVerification, VerifiedKeyHistory, WitnessClient,
};
use witness_core::TransitionReason;

use super::{decode_hash, print_time_bound, HistorySource, VerificationTrust};

pub async fn run(
    gateway: &str,
    bundle_path: Option<String>,
    hash: Option<String>,
    trust: &VerificationTrust,
    history_source: &HistorySource,
    require_log_inclusion: bool,
    output: &str,
) -> Result<()> {
    anyhow::ensure!(
        matches!(output, "text" | "json"),
        "Invalid output format: {output}"
    );

    let fetched = hash.is_some();
    let mut identity = None;
    let mut history_status = None;
    let verdict = async {
        let mut bundle: ProofBundle = if let Some(path) = bundle_path {
            let content = fs::read_to_string(&path)
                .with_context(|| format!("Failed to read bundle file: {path}"))?;
            serde_json::from_str(&content).context("Failed to parse bundle JSON")?
        } else if let Some(hash) = hash {
            let hash = decode_hash(&hash)?;
            WitnessClient::new(gateway)?.bundle(hash).await?
        } else {
            anyhow::bail!("Must provide either --bundle or --hash");
        };
        let receipt = &bundle.signed_attestation.attestation;
        let (hash, epoch) = (receipt.hash, receipt.key_epoch);
        identity = Some((hex::encode(hash), receipt.network_id.clone(), epoch));

        let pin = trust.load(gateway, output).await?;
        let resolved = if let Some(proof) = &bundle.log_inclusion {
            history_source.resolve(gateway, &pin, &[epoch, proof.sth.tree_head.key_epoch], output).await?
        } else {
            history_source.resolve(gateway, &pin, &[epoch], output).await?
        };
        history_status = Some(resolved.status());
        let mut history = resolved.history;

        if let Some(size) = final_checkpoint_size(&history, epoch) {
            let hint = || format!(
                "Key epoch {epoch} is compromised: log anchoring at final checkpoint tree size {size} is required; use an independently re-pinned config"
            );
            // A gateway bundle normally contains a proof at the latest checkpoint,
            // which is not the one authenticated by the compromise transition.
            if bundle.log_inclusion.is_none()
                || (fetched && bundle.log_inclusion.as_ref().is_some_and(|proof| proof.tree_size != size))
            {
                bundle.log_inclusion = Some(
                    WitnessClient::new(gateway)?
                        .log_proof(hash, size)
                        .await
                        .with_context(hint)?,
                );
            }
            return verify_proof_bundle(&bundle, &history).with_context(hint);
        }

        // Verify any evidence already present. Never silently replace a bad proof.
        let verified = verify_proof_bundle(&bundle, &history)?;
        if !require_log_inclusion || bundle.log_inclusion.is_some() {
            return Ok(verified);
        }

        let client = WitnessClient::new(gateway)?;
        let sth = client.sth().await.context(
            "Required log inclusion unavailable: could not fetch latest signed tree head",
        )?;
        if history.config_for_epoch(sth.tree_head.key_epoch).is_none() {
            history_status = None;
            let resolved = history_source.resolve(gateway, &pin, &[epoch, sth.tree_head.key_epoch], output).await?;
            history_status = Some(resolved.status());
            history = resolved.history;
        }
        // Fetching the history for the STH may also reveal a retirement for the
        // receipt epoch. In this case use only the transition's final checkpoint.
        if let Some(size) = final_checkpoint_size(&history, epoch) {
            let hint = || format!(
                "Key epoch {epoch} is compromised: log anchoring at final checkpoint tree size {size} is required; use an independently re-pinned config"
            );
            bundle.log_inclusion = Some(client.log_proof(hash, size).await.with_context(hint)?);
            return verify_proof_bundle(&bundle, &history).with_context(hint);
        }
        let size = sth.tree_size();
        let proof = client.log_proof(hash, size).await.with_context(|| {
            format!("Required log inclusion proof unavailable at tree size {size} (attestation may not yet be logged)")
        })?;
        anyhow::ensure!(
            proof.sth.tree_head == sth.tree_head,
            "Log inclusion proof tree head does not match the latest tree head at size {size}"
        );
        bundle.log_inclusion = Some(proof);
        verify_proof_bundle(&bundle, &history)
            .with_context(|| format!("Required log inclusion verification failed at tree size {size}"))
    }
    .await;
    render(output, trust.label(), identity, history_status, verdict)
}

fn final_checkpoint_size(history: &VerifiedKeyHistory, epoch: u64) -> Option<u64> {
    history
        .retirement(epoch)
        .filter(|r| r.reason == TransitionReason::Compromise)
        .and_then(|r| r.final_checkpoint)
        .map(|r| r.tree_size)
}

fn render(
    output: &str,
    trust: &str,
    identity: Option<(String, String, u64)>,
    history_status: Option<&str>,
    verdict: Result<ProofBundleVerification>,
) -> Result<()> {
    let error = verdict.as_ref().err().map(|error| format!("{error:#}"));
    if output == "json" {
        let mut response = serde_json::json!({ "valid": verdict.is_ok(), "trust": trust });
        if let Some(status) = history_status {
            response["key_history"] = status.into();
        }
        if let Some((hash, network, epoch)) = &identity {
            response["hash"] = serde_json::json!(hash);
            response["network_id"] = serde_json::json!(network);
            response["key_epoch"] = (*epoch).into();
        }
        if let Ok(v) = &verdict {
            response["verified_signatures"] = v.receipt.verified_signatures.into();
            response["required_signatures"] = v.receipt.required_signatures.into();
            response["signed_at_earliest"] = v.receipt.signed_at_earliest.into();
            response["signed_at_latest"] = v.receipt.signed_at_latest.into();
            response["existed_no_later_than"] = v.existed_no_later_than.into();
            response["anchored_by_key_transition"] = v.anchored_by_key_transition.into();
            response["log_inclusion_verified"] = v.log_tree_size.is_some().into();
            response["log_tree_size"] = serde_json::json!(v.log_tree_size);
            response["log_leaf_index"] = serde_json::json!(v.log_leaf_index);
        }
        if let Some(error) = error {
            response["error"] = error.into();
        }
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else if let Some(error) = error {
        println!("INVALID: {error}");
    } else if let Ok(v) = &verdict {
        println!("VALID");
        if let Some((hash, network, epoch)) = identity {
            println!("Hash: {hash}");
            println!("Network: {network}");
            println!("Key epoch: {epoch}");
        }
        println!(
            "Signatures: {} valid, {} required",
            v.receipt.verified_signatures, v.receipt.required_signatures
        );
        print_time_bound(v.existed_no_later_than, v.anchored_by_key_transition);
        if let Some(size) = v.log_tree_size {
            println!("Log inclusion: verified at tree size {size}");
        }
    }
    verdict
        .map(|_| ())
        .context("Proof bundle verification failed")
}
