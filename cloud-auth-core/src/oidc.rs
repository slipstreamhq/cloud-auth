//! Runtime-agnostic OAuth2 / OIDC (`client_credentials`, RFC 6749 §4.4)
//! token client, cache, and proactive refresh scheduler.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use serde::Deserialize;
use zeroize::Zeroize as _;

use crate::http::{AuthHttpClient, AuthHttpRequest, HttpMethod};
use crate::lock::CacheLock;
#[cfg(feature = "std")]
use crate::StdClock;
use crate::{base64_standard, form_urlencode, AuthClock, Error, Result};

/// Default HTTP request timeout when contacting the OIDC token endpoint.
pub const DEFAULT_OIDC_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum OIDC token response body size (256 KiB).
pub const DEFAULT_OIDC_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Default fallback token lifetime when an IdP omits `expires_in` (5 minutes).
pub const DEFAULT_OIDC_FALLBACK_TTL_SECS: u64 = 300;

/// Default proactive refresh threshold as a percentage of `expires_in` (`80%`).
pub const DEFAULT_OIDC_REFRESH_RATIO_PERCENT: u8 = 80;

/// Default minimum sleep interval between proactive refresh attempts.
pub const DEFAULT_OIDC_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// How `client_id` and `client_secret` are presented to the OIDC token endpoint
/// (RFC 6749 §2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OidcClientAuth {
    /// HTTP `Authorization: Basic base64(client_id:client_secret)` header.
    #[default]
    Basic,
    /// `client_id` and `client_secret` fields inside the `application/x-www-form-urlencoded` body.
    FormBody,
}

/// Cached OAuth2 / OIDC bearer token with optional key-value extensions.
///
/// Zeroizes `access_token` and extension values on drop and redacts them in
/// [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthToken {
    /// Raw bearer token string.
    pub access_token: String,
    /// Optional extensions (e.g. Kafka `logicalCluster` / `identityPoolId`).
    pub extensions: BTreeMap<String, String>,
}

impl OAuthToken {
    /// Creates a new bearer token with no extensions.
    #[must_use]
    pub fn new(access_token: impl Into<String>) -> Self {
        Self {
            access_token: access_token.into(),
            extensions: BTreeMap::new(),
        }
    }

    /// Attaches an extension key-value pair.
    #[must_use]
    pub fn with_extension(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extensions.insert(key.into(), value.into());
        self
    }
}

impl Drop for OAuthToken {
    fn drop(&mut self) {
        self.access_token.zeroize();
        for val in self.extensions.values_mut() {
            val.zeroize();
        }
    }
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthToken")
            .field("access_token", &"<redacted>")
            .field(
                "extension_keys",
                &self.extensions.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Configuration for an OAuth2 / OIDC `client_credentials` token client.
///
/// Zeroizes `client_secret` on drop and redacts it in [`fmt::Debug`].
#[derive(Clone)]
pub struct OidcConfig {
    token_endpoint: String,
    client_id: String,
    client_secret: String,
    scope: Option<String>,
    audience: Option<String>,
    extensions: BTreeMap<String, String>,
    auth_method: OidcClientAuth,
    request_timeout: Duration,
    max_response_bytes: usize,
    refresh_ratio_percent: u8,
    min_refresh_interval: Duration,
    allow_insecure_http: bool,
    ca_pem: Option<Vec<u8>>,
}

impl OidcConfig {
    /// Creates an OIDC `client_credentials` configuration targeting `token_endpoint`.
    ///
    /// By default only `https://` endpoints are accepted so client secrets cannot be
    /// transmitted in cleartext.
    #[must_use]
    pub fn new(
        token_endpoint: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            token_endpoint: token_endpoint.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scope: None,
            audience: None,
            extensions: BTreeMap::new(),
            auth_method: OidcClientAuth::Basic,
            request_timeout: DEFAULT_OIDC_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_OIDC_MAX_RESPONSE_BYTES,
            refresh_ratio_percent: DEFAULT_OIDC_REFRESH_RATIO_PERCENT,
            min_refresh_interval: DEFAULT_OIDC_MIN_REFRESH_INTERVAL,
            allow_insecure_http: false,
            ca_pem: None,
        }
    }

    /// Sets the OAuth2 `scope` parameter (space-separated scopes).
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Sets an optional OAuth2 `audience` parameter (Auth0, Confluent Cloud, etc.).
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Attaches an extension key-value pair to every minted [`OAuthToken`].
    #[must_use]
    pub fn with_extension(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extensions.insert(key.into(), value.into());
        self
    }

    /// Selects how client credentials are sent (`Basic` header or `FormBody`).
    #[must_use]
    pub const fn with_auth_method(mut self, method: OidcClientAuth) -> Self {
        self.auth_method = method;
        self
    }

    /// Sets the per-request HTTP timeout when calling the token endpoint.
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Caps the maximum HTTP response body size accepted from the token endpoint.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(1024);
        self
    }

    /// Sets the proactive refresh ratio as a percentage of `expires_in` (clamped to `10..=95`).
    #[must_use]
    pub fn with_refresh_ratio_percent(mut self, percent: u8) -> Self {
        self.refresh_ratio_percent = percent.clamp(10, 95);
        self
    }

    /// Sets the minimum delay between proactive refresh cycles.
    #[must_use]
    pub const fn with_min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    /// Supplies a custom PEM-encoded root CA certificate bundle for private or test IdPs.
    #[must_use]
    pub fn with_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_pem = Some(pem);
        self
    }

    /// Permits plain `http://` token endpoints (intended strictly for local tests).
    #[must_use]
    pub const fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Configured per-request HTTP timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Configured maximum response body size in bytes.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Optional custom PEM root CA bundle.
    #[must_use]
    pub fn ca_pem(&self) -> Option<&[u8]> {
        self.ca_pem.as_deref()
    }

    /// Validates endpoint scheme and non-empty credentials.
    ///
    /// # Errors
    /// Returns [`Error::InvalidConfig`] on plain `http://` (unless allowed) or
    /// empty `client_id` / `client_secret`.
    pub fn validate(&self) -> Result<()> {
        let lower = self.token_endpoint.to_ascii_lowercase();
        let is_https = lower.starts_with("https://");
        let is_http = lower.starts_with("http://");
        if !is_https && !(self.allow_insecure_http && is_http) {
            return Err(Error::InvalidConfig(String::from(
                "OIDC token_endpoint must use https:// (set allow_insecure_http(true) only for local testing)",
            )));
        }
        if self.client_id.is_empty() || self.client_secret.is_empty() {
            return Err(Error::InvalidConfig(String::from(
                "OIDC client_id and client_secret must be non-empty",
            )));
        }
        Ok(())
    }
}

impl Drop for OidcConfig {
    fn drop(&mut self) {
        self.client_secret.zeroize();
        for val in self.extensions.values_mut() {
            val.zeroize();
        }
    }
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("scope", &self.scope)
            .field("audience", &self.audience)
            .field("auth_method", &self.auth_method)
            .field(
                "extension_keys",
                &self.extensions.keys().collect::<Vec<_>>(),
            )
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

#[derive(Deserialize)]
struct OidcTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

struct CachedOidcToken {
    token: OAuthToken,
    expires_at: Duration,
}

/// Runtime-agnostic OAuth2 / OIDC `client_credentials` token client and cache
/// parameterized over [`AuthHttpClient`] and [`AuthClock`].
#[cfg(feature = "std")]
#[derive(Clone)]
pub struct OidcTokenClient<H, C = StdClock> {
    config: Arc<OidcConfig>,
    http: H,
    clock: C,
    cache: Arc<CacheLock<Option<CachedOidcToken>>>,
    fetches: Arc<AtomicUsize>,
}

/// Runtime-agnostic OAuth2 / OIDC `client_credentials` token client and cache
/// parameterized over [`AuthHttpClient`] and [`AuthClock`].
#[cfg(not(feature = "std"))]
#[derive(Clone)]
pub struct OidcTokenClient<H, C> {
    config: Arc<OidcConfig>,
    http: H,
    clock: C,
    cache: Arc<CacheLock<Option<CachedOidcToken>>>,
    fetches: Arc<AtomicUsize>,
}

impl<H, C> fmt::Debug for OidcTokenClient<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTokenClient")
            .field("config", &self.config)
            .field("fetches", &self.fetches.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl<H: AuthHttpClient> OidcTokenClient<H, StdClock> {
    /// Creates an [`OidcTokenClient`] backed by `http` and [`StdClock`] and
    /// fetches the initial bearer token asynchronously.
    ///
    /// # Errors
    /// Returns [`Error`] if configuration validation or initial fetch fails.
    pub async fn connect(config: OidcConfig, http: H) -> Result<Self> {
        Self::connect_with_clock(config, http, StdClock).await
    }
}

impl<H: AuthHttpClient, C: AuthClock> OidcTokenClient<H, C> {
    /// Creates an [`OidcTokenClient`] backed by `http` and explicit `clock`
    /// (works on both `std` and `#![no_std]` bare-metal targets) and fetches
    /// the initial bearer token asynchronously.
    ///
    /// # Errors
    /// Returns [`Error`] if configuration validation or initial fetch fails.
    pub async fn connect_with_clock(config: OidcConfig, http: H, clock: C) -> Result<Self> {
        config.validate()?;
        let client = Self {
            config: Arc::new(config),
            http,
            clock,
            cache: Arc::new(CacheLock::new(None)),
            fetches: Arc::new(AtomicUsize::new(0)),
        };
        let _ = client.refresh_now().await?;
        Ok(client)
    }

    /// Fetches a fresh bearer token from the configured OIDC token endpoint,
    /// validates it, updates the cache without holding the lock across `.await`,
    /// and returns its advertised TTL.
    ///
    /// # Errors
    /// Returns [`Error`] on transport, HTTP status, JSON decode, or invalid
    /// bearer token errors.
    pub async fn refresh_now(&self) -> Result<Duration> {
        let mut form_pairs: Vec<(&str, &str)> = vec![("grant_type", "client_credentials")];
        if let Some(ref scope) = self.config.scope {
            form_pairs.push(("scope", scope.as_str()));
        }
        if let Some(ref audience) = self.config.audience {
            form_pairs.push(("audience", audience.as_str()));
        }
        if self.config.auth_method == OidcClientAuth::FormBody {
            form_pairs.push(("client_id", self.config.client_id.as_str()));
            form_pairs.push(("client_secret", self.config.client_secret.as_str()));
        }

        let mut headers = vec![
            (String::from("accept"), String::from("application/json")),
            (
                String::from("content-type"),
                String::from("application/x-www-form-urlencoded"),
            ),
        ];
        if self.config.auth_method == OidcClientAuth::Basic {
            let mut raw = format!("{}:{}", self.config.client_id, self.config.client_secret);
            let encoded = base64_standard(raw.as_bytes());
            raw.zeroize();
            headers.push((String::from("authorization"), format!("Basic {encoded}")));
        }

        let req = AuthHttpRequest {
            method: HttpMethod::Post,
            url: self.config.token_endpoint.clone(),
            headers,
            body: Some(form_urlencode(&form_pairs)),
            timeout: self.config.request_timeout,
            max_response_bytes: self.config.max_response_bytes,
        };

        let resp = self
            .http
            .send(req)
            .await
            .map_err(|err| Error::Http(format!("OIDC token request failed: {err}")))?;

        if !resp.is_success() {
            let body_str = String::from_utf8_lossy(&resp.body);
            let snippet: String = body_str.chars().take(256).collect();
            return Err(Error::Http(format!(
                "OIDC token endpoint returned HTTP {}: {snippet}",
                resp.status
            )));
        }

        let parsed: OidcTokenResponse = serde_json::from_slice(&resp.body)
            .map_err(|err| Error::Auth(format!("OIDC token JSON decode failed: {err}")))?;

        validate_bearer_token(&parsed.access_token)?;

        let mut token = OAuthToken::new(parsed.access_token);
        for (k, v) in &self.config.extensions {
            token = token.with_extension(k.clone(), v.clone());
        }

        let ttl_secs = parsed
            .expires_in
            .filter(|&secs| secs > 0)
            .unwrap_or(DEFAULT_OIDC_FALLBACK_TTL_SECS)
            .min(86_400 * 30);
        let ttl = Duration::from_secs(ttl_secs);
        let expires_at = self.clock.monotonic_now().saturating_add(ttl);

        {
            let mut guard = self
                .cache
                .write()
                .map_err(|_| Error::Auth(String::from("OIDC token cache lock poisoned")))?;
            *guard = Some(CachedOidcToken { token, expires_at });
        }
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Ok(ttl)
    }
}

impl<H, C: AuthClock> OidcTokenClient<H, C> {
    /// Returns the currently cached bearer token if present and unexpired.
    ///
    /// Lock-fast and non-blocking; refuses expired tokens rather than returning
    /// stale credentials.
    ///
    /// # Errors
    /// Returns [`Error::Auth`] if the cache is empty, expired, or poisoned.
    pub fn current_token(&self) -> Result<OAuthToken> {
        let guard = self
            .cache
            .read()
            .map_err(|_| Error::Auth(String::from("OIDC token cache lock poisoned")))?;
        let Some(cached) = guard.as_ref() else {
            return Err(Error::Auth(String::from("OIDC token cache is empty")));
        };
        if self.clock.monotonic_now() >= cached.expires_at {
            return Err(Error::Auth(String::from(
                "cached OIDC bearer token has expired",
            )));
        }
        Ok(cached.token.clone())
    }

    /// Returns a lock-fast thread-safe reader closure (`Fn() -> Result<OAuthToken>`)
    /// referencing only the shared cache (independent of `!Send` HTTP clients).
    #[must_use]
    pub fn token_reader(
        &self,
    ) -> Arc<dyn Fn() -> core::result::Result<OAuthToken, String> + Send + Sync> {
        let cache = Arc::clone(&self.cache);
        let clock = self.clock.clone();
        Arc::new(move || {
            let guard = cache
                .read()
                .map_err(|_| String::from("OIDC token cache lock poisoned"))?;
            let Some(cached) = guard.as_ref() else {
                return Err(String::from("OIDC token cache is empty"));
            };
            if clock.monotonic_now() >= cached.expires_at {
                return Err(String::from("cached OIDC bearer token has expired"));
            }
            Ok(cached.token.clone())
        })
    }

    /// Total number of successful token fetches performed by this client.
    #[must_use]
    pub fn token_fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    /// Computes the delay until the next proactive refresh attempt (or capped
    /// exponential backoff `1s..=30s` after `consecutive_failures > 0`).
    #[must_use]
    pub fn next_refresh_delay(&self, consecutive_failures: u32) -> Duration {
        if consecutive_failures > 0 {
            let shift = consecutive_failures.saturating_sub(1).min(5);
            let secs = (1u64 << shift).min(30);
            return Duration::from_secs(secs);
        }
        let now = self.clock.monotonic_now();
        let remaining = self
            .cache
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.expires_at.saturating_sub(now)))
            .unwrap_or(Duration::from_secs(DEFAULT_OIDC_FALLBACK_TTL_SECS));
        let ratio = u64::from(self.config.refresh_ratio_percent);
        let scaled_ms = remaining.as_millis().saturating_mul(u128::from(ratio)) / 100;
        let target = Duration::from_millis(u64::try_from(scaled_ms).unwrap_or(u64::MAX));
        target.max(self.config.min_refresh_interval)
    }
}

fn validate_bearer_token(token: &str) -> Result<()> {
    if token.is_empty() {
        return Err(Error::Auth(String::from("OIDC access_token is empty")));
    }
    if !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::Auth(String::from(
            "OIDC access_token contains whitespace or non-printable characters",
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::AuthHttpResponse;
    use alloc::string::ToString;
    use core::future::Future;

    #[derive(Clone)]
    struct MockClock;

    impl AuthClock for MockClock {
        fn monotonic_now(&self) -> Duration {
            Duration::from_secs(0)
        }
        fn unix_now_secs(&self) -> u64 {
            1_766_000_000
        }
    }

    #[derive(Clone)]
    struct MockHttp<F>(Arc<F>);

    impl<F> AuthHttpClient for MockHttp<F>
    where
        F: Fn(AuthHttpRequest) -> core::result::Result<AuthHttpResponse, String>,
    {
        async fn send(
            &self,
            req: AuthHttpRequest,
        ) -> core::result::Result<AuthHttpResponse, String> {
            (self.0)(req)
        }
    }

    #[test]
    fn oidc_rejects_plaintext_http_and_redacts_secret() {
        let cfg = OidcConfig::new("http://idp.example.com/token", "my-client", "top-secret");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("top-secret"));
        assert!(dbg.contains("redacted"));
        assert!(matches!(cfg.validate(), Err(Error::InvalidConfig(_))));
    }

    #[test]
    fn oidc_basic_form_auth_error_and_malformed_token_handling() {
        let seen = Arc::new(CacheLock::new(Vec::<(String, Option<String>)>::new()));
        let seen_cb = Arc::clone(&seen);
        let http = MockHttp(Arc::new(move |req: AuthHttpRequest| {
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.clone());
            let body = String::from_utf8_lossy(req.body.as_deref().unwrap_or(&[])).into_owned();
            seen_cb.write().expect("lock").push((body.clone(), auth));
            if body.contains("client_secret=bad") {
                return Ok(AuthHttpResponse {
                    status: 401,
                    body: br#"{"error":"invalid_client"}"#.to_vec(),
                });
            }
            if body.contains("client_secret=space") {
                return Ok(AuthHttpResponse {
                    status: 200,
                    body: br#"{"access_token":"bad token with space","expires_in":60}"#.to_vec(),
                });
            }
            Ok(AuthHttpResponse {
                status: 200,
                body: br#"{"access_token":"tok-v1","expires_in":120}"#.to_vec(),
            })
        }));

        let cfg = OidcConfig::new("https://idp.example.com/oauth/token", "svc-a", "s3cr3t")
            .with_scope("kafka")
            .with_audience("urn:kafka")
            .with_extension("logicalCluster", "lkc-7");
        let client = futures_lite::future::block_on(OidcTokenClient::connect_with_clock(
            cfg,
            http.clone(),
            MockClock,
        ))
        .expect("initial OIDC fetch");
        assert_eq!(client.token_fetches(), 1);
        let tok = client.current_token().expect("cached token");
        assert_eq!(tok.access_token, "tok-v1");
        assert_eq!(
            tok.extensions.get("logicalCluster").map(String::as_str),
            Some("lkc-7")
        );

        let reqs = seen.read().expect("lock");
        assert!(reqs[0].0.contains("grant_type=client_credentials"));
        assert!(reqs[0].0.contains("scope=kafka"));
        assert!(reqs[0].0.contains("audience=urn%3Akafka"));
        assert!(reqs[0]
            .1
            .as_deref()
            .is_some_and(|a| a.starts_with("Basic ")));
        drop(reqs);

        let bad_cfg = OidcConfig::new("https://idp.example.com/token", "c1", "bad")
            .with_auth_method(OidcClientAuth::FormBody);
        let err1 = futures_lite::future::block_on(OidcTokenClient::connect_with_clock(
            bad_cfg,
            http.clone(),
            MockClock,
        ))
        .expect_err("401 must fail");
        assert!(err1.to_string().contains("401"));

        let space_cfg = OidcConfig::new("https://idp.example.com/token", "c1", "space")
            .with_auth_method(OidcClientAuth::FormBody);
        let err2 = futures_lite::future::block_on(OidcTokenClient::connect_with_clock(
            space_cfg, http, MockClock,
        ))
        .expect_err("whitespace token must fail");
        assert!(matches!(err2, Error::Auth(_)));
    }

    #[test]
    fn oidc_futures_preserve_send_when_http_is_send() {
        struct SendHttp;
        impl AuthHttpClient for SendHttp {
            async fn send(
                &self,
                _req: AuthHttpRequest,
            ) -> core::result::Result<AuthHttpResponse, String> {
                Err(String::from("unused"))
            }
        }
        fn assert_send<F: Future + Send>(_: &F) {}
        let cfg = OidcConfig::new("https://idp.example.com/token", "id", "sec");
        let fut = OidcTokenClient::connect_with_clock(cfg, SendHttp, MockClock);
        assert_send(&fut);
    }
}
