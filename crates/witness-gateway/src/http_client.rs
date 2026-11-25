//! Outbound HTTP to signers and checkpoint witnesses.
//!
//! Every destination comes from the operator's configuration (`network.json`
//! and `--external-witnesses`); nothing a client sends can choose where the
//! gateway connects. So the client goes exactly to the configured URL and
//! nowhere else. It does not follow redirects, which would let a signer send
//! the gateway's requests, bearer token included, to another server, and it
//! ignores proxy environment variables. Private and loopback addresses are
//! allowed because signers usually run on a private network.
//!
//! TSA and CRL requests use their own client with the same rules plus an
//! exact-URL allowlist (see `evidence::fetch`), because CRL locations can
//! also appear inside certificates.

use std::time::Duration;

use anyhow::{ensure, Context, Result};
use reqwest::Url;

/// Build the client used for every signer and checkpoint-witness request.
pub fn build_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to build HTTP client")
}

/// Check a configured signer or witness base URL: HTTP or HTTPS, with a host,
/// and without credentials, query or fragment.
pub fn check_base_url(url: &str) -> Result<Url> {
    let parsed = Url::parse(url).with_context(|| format!("invalid URL '{url}'"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https")
            && parsed.has_host()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "'{url}' must be an HTTP(S) base URL without credentials, query or fragment"
    );
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::check_base_url;

    #[test]
    fn base_urls() {
        for url in [
            "http://witness-1:3000",
            "https://signer.example.org/base",
            "http://10.0.0.5:3000",
            "http://127.0.0.1:3001",
            "http://[::1]:3000",
        ] {
            assert!(check_base_url(url).is_ok(), "{url}");
        }
        for url in [
            "witness-1:3000",
            "ftp://signer.example.org",
            "file:///etc/passwd",
            "http://user:pass@signer.example.org",
            "http://signer.example.org/?x=1",
            "http://signer.example.org/#frag",
            "http://",
        ] {
            assert!(check_base_url(url).is_err(), "{url}");
        }
    }
}
