//! Network access is supplied by the caller, which owns outbound-request
//! safety (allowed schemes, address filtering, redirects, size and time
//! limits).

use crate::Result;

// async_trait's expansion adds a second `must_use` to the boxed futures.
#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait Fetch: Send + Sync {
    /// GET an operator-configured CRL URL.
    async fn get(&self, url: &str) -> Result<Vec<u8>>;

    /// POST an RFC 3161 request (`application/timestamp-query`) to an
    /// operator-configured TSA URL and return the response body
    /// (`application/timestamp-reply`).
    async fn post_timestamp_query(&self, url: &str, request_der: &[u8]) -> Result<Vec<u8>>;
}
