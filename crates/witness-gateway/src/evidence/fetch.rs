use std::time::Duration;

use anyhow::{ensure, Context};
use reqwest::{header::CONTENT_TYPE, Client, RequestBuilder, Url};
use witness_evidence::{EvidenceError, Fetch, Result};

const MAX_TSA_REPLY: usize = 1024 * 1024;
const MAX_CRL: usize = 10 * 1024 * 1024;

/// Unlike signer traffic, these requests may use an operator's private TSA
/// or CRL mirror. Only exact operator-configured URLs can be requested.
pub struct HttpFetch {
    client: Client,
    tsa_url: Url,
    crl_urls: Vec<Url>,
}

impl HttpFetch {
    pub fn new(tsa_url: &str, crl_urls: &[String]) -> anyhow::Result<Self> {
        let tsa_url = parse_url(tsa_url).context("invalid --tsa-url (WITNESS_TSA_URL)")?;
        let crl_urls = crl_urls
            .iter()
            .map(|url| parse_url(url).context("invalid --tsa-crl-url (WITNESS_TSA_CRL_URLS)"))
            .collect::<anyhow::Result<_>>()?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .context("failed to build the TSA/CRL HTTP client")?;
        Ok(Self {
            client,
            tsa_url,
            crl_urls,
        })
    }
}

fn parse_url(url: &str) -> anyhow::Result<Url> {
    let url = Url::parse(url)?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host().is_some(),
        "expected an HTTP or HTTPS URL with a host"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
        "URL credentials and fragments are not supported"
    );
    Ok(url)
}

#[async_trait::async_trait]
impl Fetch for HttpFetch {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        let url = parse_url(url).map_err(|error| EvidenceError::Fetch(error.to_string()))?;
        if !self.crl_urls.contains(&url) {
            return Err(EvidenceError::Fetch("CRL URL is not configured".into()));
        }
        bounded(self.client.get(url), MAX_CRL).await
    }

    async fn post_timestamp_query(&self, url: &str, request_der: &[u8]) -> Result<Vec<u8>> {
        let url = parse_url(url).map_err(|error| EvidenceError::Fetch(error.to_string()))?;
        if url != self.tsa_url {
            return Err(EvidenceError::Fetch("TSA URL is not configured".into()));
        }
        let req = self
            .client
            .post(url)
            .header(CONTENT_TYPE, "application/timestamp-query")
            .body(request_der.to_vec());
        bounded(req, MAX_TSA_REPLY).await
    }
}

async fn bounded(request: RequestBuilder, maximum: usize) -> Result<Vec<u8>> {
    let mut response = request.send().await.map_err(http_error)?;
    if !response.status().is_success() {
        return Err(EvidenceError::Fetch(format!("HTTP {}", response.status())));
    }
    let oversized = || EvidenceError::Fetch(format!("response exceeds {maximum} bytes"));
    if response
        .content_length()
        .is_some_and(|n| n > maximum as u64)
    {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(http_error)? {
        if chunk.len() > maximum - bytes.len() {
            return Err(oversized());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn http_error(error: reqwest::Error) -> EvidenceError {
    EvidenceError::Fetch(error.without_url().to_string())
}
