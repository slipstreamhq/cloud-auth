//! Minimal runtime-agnostic HTTP transport seam for cloud authentication.

use alloc::{string::String, vec::Vec};
use core::{fmt, future::Future, time::Duration};

use zeroize::Zeroize as _;

/// HTTP method used by cloud identity / metadata / STS endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
}

/// Outbound HTTP request built by `cloud-auth-core`.
///
/// Zeroizes request body and header values on drop and redacts them in
/// [`fmt::Debug`] so Basic credentials, JWTs, and IMDSv2 session tokens are
/// never leaked to logs.
pub struct AuthHttpRequest {
    /// Request method.
    pub method: HttpMethod,
    /// Target URL.
    pub url: String,
    /// Request headers `(lowercase_name, value)`.
    pub headers: Vec<(String, String)>,
    /// Optional request body bytes.
    pub body: Option<Vec<u8>>,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Maximum accepted HTTP response body size in bytes.
    pub max_response_bytes: usize,
}

impl fmt::Debug for AuthHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field(
                "header_names",
                &self
                    .headers
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl Drop for AuthHttpRequest {
    fn drop(&mut self) {
        for (_, val) in &mut self.headers {
            val.zeroize();
        }
        if let Some(body) = self.body.as_mut() {
            body.zeroize();
        }
    }
}

/// Raw HTTP response returned by an [`AuthHttpClient`].
pub struct AuthHttpResponse {
    /// HTTP status code (e.g. `200`, `401`).
    pub status: u16,
    /// Response body bytes (zeroized on drop).
    pub body: Vec<u8>,
}

impl fmt::Debug for AuthHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthHttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for AuthHttpResponse {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

impl AuthHttpResponse {
    /// Returns `true` when `status` is in `200..300`.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// Minimal async HTTP transport trait implemented by runtime adapters
/// (`glommio-auth`, `glommio-metal-net`, Tokio/`reqwest`, or deterministic mocks).
///
/// Implementations MUST disable automatic HTTP redirects (`RedirectPolicy::none`)
/// and enforce `req.timeout` and `req.max_response_bytes`.
///
/// Intentionally imposes no `Send` bound so `!Send` Glommio `io_uring` /
/// bare-metal clients and `Send` Tokio clients both implement it cleanly; when
/// a concrete implementation returns `Send` futures, all `cloud-auth-core`
/// async methods preserve `Send` automatically.
pub trait AuthHttpClient {
    /// Sends `req` and returns the raw HTTP status code and body bytes.
    fn send(
        &self,
        req: AuthHttpRequest,
    ) -> impl Future<Output = core::result::Result<AuthHttpResponse, String>>;
}
