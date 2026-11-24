use std::{collections::HashSet, time::Duration};

use reqwest::{Client, RequestBuilder, Url};
use witness_evidence::{EvidenceError, Fetch, Result};

const MAX_TSA_BODY: usize = 1024 * 1024;
const MAX_CRL_BODY: usize = 10 * 1024 * 1024;

/// HTTP transport restricted to the operator's configured TSA and CRL URLs.
pub struct OperatorFetch {
    client: Client,
    tsa: Url,
    crls: HashSet<Url>,
}

impl OperatorFetch {
    pub fn new(tsa_url: &str, crl_urls: &[String]) -> Result<Self> {
        let tsa = configured_url(tsa_url)?;
        let crls = crl_urls
            .iter()
            .map(|url| configured_url(url))
            .collect::<Result<_>>()?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(fetch_error)?;
        Ok(Self { client, tsa, crls })
    }
}

#[async_trait::async_trait]
impl Fetch for OperatorFetch {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        let url = configured_url(url)?;
        if !self.crls.contains(&url) {
            return Err(EvidenceError::Fetch("CRL URL is not configured".into()));
        }
        limited_body(self.client.get(url), MAX_CRL_BODY).await
    }

    async fn post_timestamp_query(&self, url: &str, request_der: &[u8]) -> Result<Vec<u8>> {
        let url = configured_url(url)?;
        if url != self.tsa {
            return Err(EvidenceError::Fetch("TSA URL is not configured".into()));
        }
        limited_body(
            self.client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/timestamp-query")
                .header(reqwest::header::ACCEPT, "application/timestamp-reply")
                .body(request_der.to_vec()),
            MAX_TSA_BODY,
        )
        .await
    }
}

fn configured_url(input: &str) -> Result<Url> {
    let url =
        Url::parse(input).map_err(|_| EvidenceError::Fetch("invalid configured URL".into()))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(EvidenceError::Fetch(
            "configured URL must be HTTP(S) without credentials or a fragment".into(),
        ));
    }
    Ok(url)
}

async fn limited_body(request: RequestBuilder, cap: usize) -> Result<Vec<u8>> {
    let mut response = request.send().await.map_err(fetch_error)?;
    if !response.status().is_success() {
        return Err(EvidenceError::Fetch(format!(
            "HTTP status {}",
            response.status()
        )));
    }
    let too_large = || EvidenceError::Fetch(format!("response exceeds the {cap}-byte limit"));
    if response
        .content_length()
        .is_some_and(|len| len > cap as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(fetch_error)? {
        if chunk.len() > cap - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn fetch_error(error: reqwest::Error) -> EvidenceError {
    EvidenceError::Fetch(error.without_url().to_string())
}
