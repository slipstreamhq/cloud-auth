//! Runtime-agnostic AWS compute credential chain client:
//! - Static / Environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
//! - EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + projected token file + SSRF guard)
//! - ECS Task Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` via `http://169.254.170.2`)
//! - EKS IRSA Web Identity (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` via STS XML)
//! - EC2 IMDSv2 (`PUT /latest/api/token` + role name path-traversal check — never IMDSv1)

use alloc::{borrow::ToOwned, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
#[cfg(feature = "std")]
use std::{env, path::PathBuf};

use serde::Deserialize;
use zeroize::Zeroize as _;

#[cfg(feature = "std")]
use crate::form_urlencode;
use crate::http::{AuthHttpClient, AuthHttpRequest, HttpMethod};
use crate::lock::CacheLock;
#[cfg(feature = "std")]
use crate::StdClock;
use crate::{AuthClock, Error, Result};

/// Default HTTP request timeout for AWS metadata / STS endpoints (5 seconds).
pub const DEFAULT_AWS_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum HTTP response body size accepted from AWS metadata / STS endpoints (256 KiB).
pub const DEFAULT_AWS_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Default proactive refresh ratio as a percentage of remaining credential lifetime (`80%`).
pub const DEFAULT_AWS_REFRESH_RATIO_PERCENT: u8 = 80;

/// Default minimum delay between proactive credential refresh cycles (5 seconds).
pub const DEFAULT_AWS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Default fallback TTL when an endpoint omits `Expiration` (15 minutes).
pub const DEFAULT_AWS_FALLBACK_TTL_SECS: u64 = 900;

/// Default EC2 IMDSv2 link-local endpoint (`http://169.254.169.254`).
pub const DEFAULT_IMDS_ENDPOINT: &str = "http://169.254.169.254";

/// Default ECS container metadata endpoint (`http://169.254.170.2`).
pub const DEFAULT_ECS_ENDPOINT: &str = "http://169.254.170.2";

const IMDS_TOKEN_TTL_SECS: &str = "21600";
#[cfg(feature = "std")]
const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;

/// Static or temporary AWS STS / IMDS credentials.
///
/// Zeroizes `secret_access_key` and `session_token` on drop and redacts them
/// in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct AwsCredentials {
    /// AWS access key ID (`AKIA...` or `ASIA...`).
    pub access_key_id: String,
    /// AWS secret access key (zeroized on drop).
    pub secret_access_key: String,
    /// Optional temporary AWS STS session token (zeroized on drop).
    pub session_token: Option<String>,
}

impl AwsCredentials {
    /// Creates static AWS credentials without a session token.
    #[must_use]
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
        }
    }

    /// Attaches a temporary STS session token.
    #[must_use]
    pub fn with_session_token(mut self, session_token: impl Into<String>) -> Self {
        self.session_token = Some(session_token.into());
        self
    }

    /// Borrows these credentials as a [`cloud_auth_sigv4::SigV4Credentials`] view
    /// for AWS Signature Version 4 request signing without cloning secrets.
    #[must_use]
    pub fn as_sigv4(&self) -> cloud_auth_sigv4::SigV4Credentials<'_> {
        cloud_auth_sigv4::SigV4Credentials {
            access_key_id: &self.access_key_id,
            secret_access_key: &self.secret_access_key,
            session_token: self.session_token.as_deref(),
        }
    }
}

impl<'a> From<&'a AwsCredentials> for cloud_auth_sigv4::SigV4Credentials<'a> {
    fn from(creds: &'a AwsCredentials) -> Self {
        creds.as_sigv4()
    }
}

impl Drop for AwsCredentials {
    fn drop(&mut self) {
        self.secret_access_key.zeroize();
        if let Some(tok) = self.session_token.as_mut() {
            tok.zeroize();
        }
    }
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

/// How AWS temporary or static credentials are obtained by [`AwsCredentialsClient`].
#[derive(Clone)]
#[non_exhaustive]
pub enum AwsCredentialsBackend {
    /// Static AWS credentials (never refreshed over HTTP).
    Static(AwsCredentials),
    /// EC2 Instance Metadata Service v2 (`PUT /latest/api/token` + role credential fetch).
    ImdsV2 {
        /// Base IMDS URL (defaults to [`DEFAULT_IMDS_ENDPOINT`]).
        endpoint: String,
    },
    /// ECS Task Role endpoint (`http://169.254.170.2` + `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`).
    EcsRelative {
        /// Base ECS metadata host URL (defaults to [`DEFAULT_ECS_ENDPOINT`]).
        base_url: String,
        /// Relative path starting with `/`.
        relative_uri: String,
        /// Optional static `Authorization` header value.
        auth_token: Option<String>,
    },
    /// EKS Pod Identity / custom container credentials full URI.
    #[cfg(feature = "std")]
    ContainerFull {
        /// Full credentials URI (`https://`, loopback, or `169.254.170.23` / `[fd00:ec2::23]`).
        full_uri: String,
        /// Optional path to a projected bearer token file (re-read on every refresh).
        auth_token_file: Option<PathBuf>,
        /// Optional static `Authorization` header value (used when `auth_token_file` is `None`).
        auth_token: Option<String>,
    },
    /// EKS IRSA / OIDC federation via STS `AssumeRoleWithWebIdentity`.
    #[cfg(feature = "std")]
    WebIdentity {
        /// AWS IAM Role ARN (`arn:aws:iam::...`).
        role_arn: String,
        /// Path to the projected OIDC web identity JWT file (re-read on every refresh).
        token_file: PathBuf,
        /// STS `RoleSessionName` (defaults to `cloud-auth`).
        role_session_name: String,
        /// STS endpoint URL (defaults to `https://sts.<region>.amazonaws.com/`).
        sts_endpoint: String,
    },
}

impl fmt::Debug for AwsCredentialsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(creds) => f.debug_tuple("Static").field(creds).finish(),
            Self::ImdsV2 { endpoint } => f
                .debug_struct("ImdsV2")
                .field("endpoint", endpoint)
                .finish(),
            Self::EcsRelative {
                base_url,
                relative_uri,
                auth_token,
            } => f
                .debug_struct("EcsRelative")
                .field("base_url", base_url)
                .field("relative_uri", relative_uri)
                .field("has_auth_token", &auth_token.is_some())
                .finish(),
            #[cfg(feature = "std")]
            Self::ContainerFull {
                full_uri,
                auth_token_file,
                auth_token,
            } => f
                .debug_struct("ContainerFull")
                .field("full_uri", full_uri)
                .field("auth_token_file", auth_token_file)
                .field("has_auth_token", &auth_token.is_some())
                .finish(),
            #[cfg(feature = "std")]
            Self::WebIdentity {
                role_arn,
                token_file,
                role_session_name,
                sts_endpoint,
            } => f
                .debug_struct("WebIdentity")
                .field("role_arn", role_arn)
                .field("token_file", token_file)
                .field("role_session_name", role_session_name)
                .field("sts_endpoint", sts_endpoint)
                .finish(),
        }
    }
}

impl Drop for AwsCredentialsBackend {
    fn drop(&mut self) {
        match self {
            Self::EcsRelative { auth_token, .. } => {
                if let Some(tok) = auth_token.as_mut() {
                    tok.zeroize();
                }
            }
            #[cfg(feature = "std")]
            Self::ContainerFull { auth_token, .. } => {
                if let Some(tok) = auth_token.as_mut() {
                    tok.zeroize();
                }
            }
            Self::Static(_) | Self::ImdsV2 { .. } => {}
            #[cfg(feature = "std")]
            Self::WebIdentity { .. } => {}
        }
    }
}

/// Configuration for [`AwsCredentialsClient`].
#[derive(Clone, Debug)]
pub struct AwsAuthConfig {
    backend: AwsCredentialsBackend,
    request_timeout: Duration,
    max_response_bytes: usize,
    refresh_ratio_percent: u8,
    min_refresh_interval: Duration,
    allow_insecure_http: bool,
    ca_pem: Option<Vec<u8>>,
}

impl AwsAuthConfig {
    /// Creates an explicit [`AwsAuthConfig`] for `backend`.
    #[must_use]
    pub fn new(backend: AwsCredentialsBackend) -> Self {
        Self {
            backend,
            request_timeout: DEFAULT_AWS_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_AWS_MAX_RESPONSE_BYTES,
            refresh_ratio_percent: DEFAULT_AWS_REFRESH_RATIO_PERCENT,
            min_refresh_interval: DEFAULT_AWS_MIN_REFRESH_INTERVAL,
            allow_insecure_http: false,
            ca_pem: None,
        }
    }

    /// Resolves the backend from the standard AWS environment variable chain:
    /// 1. `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ optional `AWS_SESSION_TOKEN`)
    /// 2. `AWS_CONTAINER_CREDENTIALS_FULL_URI` (EKS Pod Identity)
    /// 3. `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (ECS Task Role)
    /// 4. `AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` (EKS IRSA STS)
    /// 5. EC2 IMDSv2 (`http://169.254.169.254`), unless `AWS_EC2_METADATA_DISABLED=true`
    ///
    /// `region` is used to build the regional STS endpoint for IRSA if
    /// `AWS_ENDPOINT_URL_STS` is unset (falling back to `AWS_REGION` /
    /// `AWS_DEFAULT_REGION` / `us-east-1`).
    ///
    /// # Errors
    /// Returns [`Error::InvalidConfig`] if no credential source is configured
    /// and EC2 IMDS is disabled.
    #[cfg(feature = "std")]
    pub fn from_env(region: Option<&str>) -> Result<Self> {
        let backend = detect_backend_from_env(region)?;
        Ok(Self::new(backend))
    }

    /// Builds a configuration targeting EC2 IMDSv2 (`http://169.254.169.254`).
    #[must_use]
    pub fn imds_v2() -> Self {
        Self::new(AwsCredentialsBackend::ImdsV2 {
            endpoint: String::from(DEFAULT_IMDS_ENDPOINT),
        })
    }

    /// Sets the per-request HTTP timeout when contacting AWS metadata or STS endpoints.
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Caps the maximum HTTP response body size accepted from metadata or STS endpoints.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(1024);
        self
    }

    /// Sets the proactive refresh ratio as a percentage of credential TTL (clamped to `10..=95`).
    #[must_use]
    pub fn with_refresh_ratio_percent(mut self, percent: u8) -> Self {
        self.refresh_ratio_percent = percent.clamp(10, 95);
        self
    }

    /// Sets the minimum delay between proactive credential refresh cycles.
    #[must_use]
    pub const fn with_min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    /// Supplies a custom PEM-encoded root CA bundle (for private STS endpoints or tests).
    #[must_use]
    pub fn with_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_pem = Some(pem);
        self
    }

    /// Permits plain `http://` STS / non-loopback container URIs (strictly for local tests).
    #[must_use]
    pub const fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Configured credential backend.
    #[must_use]
    pub const fn backend(&self) -> &AwsCredentialsBackend {
        &self.backend
    }

    /// Configured per-request HTTP timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Configured maximum HTTP response body size.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Optional custom PEM root CA bundle.
    #[must_use]
    pub fn ca_pem(&self) -> Option<&[u8]> {
        self.ca_pem.as_deref()
    }

    /// Validates backend configuration and SSRF endpoint guards.
    ///
    /// # Errors
    /// Returns [`Error::InvalidConfig`] on invalid credentials, disallowed
    /// plaintext hosts, or malformed paths.
    pub fn validate(&self) -> Result<()> {
        match &self.backend {
            AwsCredentialsBackend::Static(creds) => {
                if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
                    return Err(Error::InvalidConfig(String::from(
                        "AWS static credentials must have non-empty access_key_id and secret_access_key",
                    )));
                }
            }
            AwsCredentialsBackend::ImdsV2 { endpoint } => {
                let lower = endpoint.to_ascii_lowercase();
                if !lower.starts_with("http://") && !lower.starts_with("https://") {
                    return Err(Error::InvalidConfig(String::from(
                        "IMDSv2 endpoint must use http:// or https://",
                    )));
                }
            }
            AwsCredentialsBackend::EcsRelative {
                base_url,
                relative_uri,
                ..
            } => {
                if !relative_uri.starts_with('/')
                    || relative_uri.contains('\r')
                    || relative_uri.contains('\n')
                {
                    return Err(Error::InvalidConfig(String::from(
                        "ECS relative URI must start with '/' and contain no CR/LF",
                    )));
                }
                let lower = base_url.to_ascii_lowercase();
                if !lower.starts_with("http://") && !lower.starts_with("https://") {
                    return Err(Error::InvalidConfig(String::from(
                        "ECS base URL must use http:// or https://",
                    )));
                }
            }
            #[cfg(feature = "std")]
            AwsCredentialsBackend::ContainerFull { full_uri, .. } => {
                validate_container_full_uri(full_uri, self.allow_insecure_http)?;
            }
            #[cfg(feature = "std")]
            AwsCredentialsBackend::WebIdentity {
                role_arn,
                sts_endpoint,
                role_session_name,
                ..
            } => {
                if role_arn.is_empty() || role_session_name.is_empty() {
                    return Err(Error::InvalidConfig(String::from(
                        "WebIdentity role_arn and role_session_name must be non-empty",
                    )));
                }
                let lower = sts_endpoint.to_ascii_lowercase();
                let is_https = lower.starts_with("https://");
                let is_http = lower.starts_with("http://");
                if !is_https && !(self.allow_insecure_http && is_http) {
                    return Err(Error::InvalidConfig(String::from(
                        "STS WebIdentity endpoint must use https:// (set allow_insecure_http(true) only for local tests)",
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "std")]
fn non_empty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

#[cfg(feature = "std")]
fn detect_backend_from_env(region_hint: Option<&str>) -> Result<AwsCredentialsBackend> {
    if let (Some(ak), Some(sk)) = (
        non_empty_env("AWS_ACCESS_KEY_ID"),
        non_empty_env("AWS_SECRET_ACCESS_KEY"),
    ) {
        let mut creds = AwsCredentials::new(ak, sk);
        if let Some(st) = non_empty_env("AWS_SESSION_TOKEN") {
            creds = creds.with_session_token(st);
        }
        return Ok(AwsCredentialsBackend::Static(creds));
    }

    if let Some(full_uri) = non_empty_env("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
        let auth_token_file =
            non_empty_env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE").map(PathBuf::from);
        let auth_token = non_empty_env("AWS_CONTAINER_AUTHORIZATION_TOKEN");
        return Ok(AwsCredentialsBackend::ContainerFull {
            full_uri,
            auth_token_file,
            auth_token,
        });
    }

    if let Some(relative_uri) = non_empty_env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
        let auth_token = non_empty_env("AWS_CONTAINER_AUTHORIZATION_TOKEN");
        return Ok(AwsCredentialsBackend::EcsRelative {
            base_url: String::from(DEFAULT_ECS_ENDPOINT),
            relative_uri,
            auth_token,
        });
    }

    if let (Some(token_file), Some(role_arn)) = (
        non_empty_env("AWS_WEB_IDENTITY_TOKEN_FILE"),
        non_empty_env("AWS_ROLE_ARN"),
    ) {
        let role_session_name =
            non_empty_env("AWS_ROLE_SESSION_NAME").unwrap_or_else(|| String::from("cloud-auth"));
        let effective_region = region_hint
            .filter(|r| !r.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| non_empty_env("AWS_REGION"))
            .or_else(|| non_empty_env("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| String::from("us-east-1"));
        let sts_endpoint = non_empty_env("AWS_ENDPOINT_URL_STS")
            .unwrap_or_else(|| format!("https://sts.{effective_region}.amazonaws.com/"));
        return Ok(AwsCredentialsBackend::WebIdentity {
            role_arn,
            token_file: PathBuf::from(token_file),
            role_session_name,
            sts_endpoint,
        });
    }

    let imds_disabled = env::var("AWS_EC2_METADATA_DISABLED")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if imds_disabled {
        return Err(Error::InvalidConfig(String::from(
            "no AWS credentials configured in environment and AWS_EC2_METADATA_DISABLED=true",
        )));
    }

    let endpoint = non_empty_env("AWS_EC2_METADATA_SERVICE_ENDPOINT")
        .unwrap_or_else(|| String::from(DEFAULT_IMDS_ENDPOINT));
    Ok(AwsCredentialsBackend::ImdsV2 { endpoint })
}

#[cfg(feature = "std")]
fn validate_container_full_uri(uri: &str, allow_insecure_http: bool) -> Result<()> {
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    let Some(rest) = lower.strip_prefix("http://") else {
        return Err(Error::InvalidConfig(String::from(
            "AWS_CONTAINER_CREDENTIALS_FULL_URI must use https:// or an allowed loopback/link-local http:// host",
        )));
    };
    if allow_insecure_http {
        return Ok(());
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let allowed = matches!(
        host,
        "127.0.0.1" | "::1" | "localhost" | "169.254.170.23" | "fd00:ec2::23"
    );
    if !allowed {
        return Err(Error::InvalidConfig(format!(
            "insecure http:// AWS_CONTAINER_CREDENTIALS_FULL_URI host `{host}` is not an allowed loopback or EKS Pod Identity address"
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct AwsJsonCredentialsResponse {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "Token", default)]
    token: Option<String>,
    #[serde(rename = "Expiration", default)]
    expiration: Option<String>,
    #[serde(rename = "Code", default)]
    code: Option<String>,
}

struct CachedAwsCredentials {
    creds: AwsCredentials,
    expires_at: Option<Duration>,
}

/// Fetches an arbitrary EC2 IMDSv2 path (for example `"/latest/user-data"` or
/// `"/latest/meta-data/placement/availability-zone"`) using a short-lived
/// IMDSv2 session token (`PUT /latest/api/token`).
///
/// Works on both `std` and `#![no_std]` bare-metal targets.
///
/// # Errors
/// Returns [`Error::InvalidConfig`] if `path` does not start with `'/'` or
/// contains CR/LF, or [`Error::Http`] / [`Error::Auth`] on IMDSv2 failure.
pub async fn fetch_imds_v2_path<H: AuthHttpClient>(
    http: &H,
    endpoint: &str,
    path: &str,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<Vec<u8>> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
        return Err(Error::InvalidConfig(String::from(
            "IMDSv2 path must start with '/' and contain no CR/LF",
        )));
    }
    let base = endpoint.trim_end_matches('/');
    let mut imds_token = fetch_imds_v2_token(http, base, timeout, max_response_bytes).await?;
    let resp = http
        .send(AuthHttpRequest {
            method: HttpMethod::Get,
            url: format!("{base}{path}"),
            headers: vec![(String::from("x-aws-ec2-metadata-token"), imds_token.clone())],
            body: None,
            timeout,
            max_response_bytes,
        })
        .await;
    imds_token.zeroize();
    let resp = resp.map_err(|err| Error::Http(format!("EC2 IMDSv2 GET {path} failed: {err}")))?;
    if !resp.is_success() {
        return Err(Error::Http(format!(
            "EC2 IMDSv2 GET {path} returned HTTP {}",
            resp.status
        )));
    }
    Ok(resp.body.clone())
}

async fn fetch_imds_v2_token<H: AuthHttpClient>(
    http: &H,
    base: &str,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<String> {
    let token_resp = http
        .send(AuthHttpRequest {
            method: HttpMethod::Put,
            url: format!("{base}/latest/api/token"),
            headers: vec![(
                String::from("x-aws-ec2-metadata-token-ttl-seconds"),
                String::from(IMDS_TOKEN_TTL_SECS),
            )],
            body: None,
            timeout,
            max_response_bytes,
        })
        .await
        .map_err(|err| Error::Http(format!("EC2 IMDSv2 token request failed: {err}")))?;

    if !token_resp.is_success() {
        return Err(Error::Http(format!(
            "EC2 IMDSv2 token endpoint returned HTTP {}",
            token_resp.status
        )));
    }
    let mut imds_token = String::from_utf8_lossy(&token_resp.body).trim().to_owned();
    if imds_token.is_empty() || imds_token.contains('\r') || imds_token.contains('\n') {
        imds_token.zeroize();
        return Err(Error::Auth(String::from(
            "EC2 IMDSv2 returned empty or malformed session token",
        )));
    }
    Ok(imds_token)
}

/// Runtime-agnostic AWS credential fetcher, cache, and proactive refresh
/// scheduler parameterized over [`AuthHttpClient`] and [`AuthClock`].
#[cfg(feature = "std")]
#[derive(Clone)]
pub struct AwsCredentialsClient<H, C = StdClock> {
    config: Arc<AwsAuthConfig>,
    http: H,
    clock: C,
    cache: Arc<CacheLock<Option<CachedAwsCredentials>>>,
    fetches: Arc<AtomicUsize>,
}

/// Runtime-agnostic AWS credential fetcher, cache, and proactive refresh
/// scheduler parameterized over [`AuthHttpClient`] and [`AuthClock`].
#[cfg(not(feature = "std"))]
#[derive(Clone)]
pub struct AwsCredentialsClient<H, C> {
    config: Arc<AwsAuthConfig>,
    http: H,
    clock: C,
    cache: Arc<CacheLock<Option<CachedAwsCredentials>>>,
    fetches: Arc<AtomicUsize>,
}

impl<H, C> fmt::Debug for AwsCredentialsClient<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentialsClient")
            .field("config", &self.config)
            .field("fetches", &self.fetches.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl<H: AuthHttpClient> AwsCredentialsClient<H, StdClock> {
    /// Creates an [`AwsCredentialsClient`] backed by `http` and [`StdClock`]
    /// and performs the initial credential fetch asynchronously.
    ///
    /// # Errors
    /// Returns [`Error`] if configuration validation or initial retrieval fails.
    pub async fn connect(config: AwsAuthConfig, http: H) -> Result<Self> {
        Self::connect_with_clock(config, http, StdClock).await
    }
}

impl<H: AuthHttpClient, C: AuthClock> AwsCredentialsClient<H, C> {
    /// Creates an [`AwsCredentialsClient`] backed by `http` and explicit
    /// `clock` (works on both `std` and `#![no_std]` bare-metal targets) and
    /// performs the initial credential fetch asynchronously.
    ///
    /// # Errors
    /// Returns [`Error`] if configuration validation or initial retrieval fails.
    pub async fn connect_with_clock(config: AwsAuthConfig, http: H, clock: C) -> Result<Self> {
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

    /// Fetches fresh AWS credentials from the configured backend asynchronously,
    /// updates the cache without holding the lock across `.await`, and returns
    /// the remaining TTL (`None` for non-expiring static credentials).
    ///
    /// # Errors
    /// Returns [`Error`] on transport, status, XML/JSON parsing, or expiration errors.
    pub async fn refresh_now(&self) -> Result<Option<Duration>> {
        let (creds, ttl) = match &self.config.backend {
            AwsCredentialsBackend::Static(creds) => (creds.clone(), None),
            AwsCredentialsBackend::ImdsV2 { endpoint } => self.fetch_imds_v2(endpoint).await?,
            AwsCredentialsBackend::EcsRelative {
                base_url,
                relative_uri,
                auth_token,
            } => {
                let url = format!("{}{}", base_url.trim_end_matches('/'), relative_uri);
                self.fetch_container_json(&url, auth_token.as_deref())
                    .await?
            }
            #[cfg(feature = "std")]
            AwsCredentialsBackend::ContainerFull {
                full_uri,
                auth_token_file,
                auth_token,
            } => {
                let mut file_token = if let Some(path) = auth_token_file {
                    Some(read_bounded_token_file(
                        path,
                        "AWS container authorization token",
                    )?)
                } else {
                    None
                };
                let effective_auth = file_token.as_deref().or(auth_token.as_deref());
                let res = self.fetch_container_json(full_uri, effective_auth).await;
                if let Some(tok) = file_token.as_mut() {
                    tok.zeroize();
                }
                res?
            }
            #[cfg(feature = "std")]
            AwsCredentialsBackend::WebIdentity {
                role_arn,
                token_file,
                role_session_name,
                sts_endpoint,
            } => {
                self.fetch_web_identity_sts(sts_endpoint, role_arn, role_session_name, token_file)
                    .await?
            }
        };

        let expires_at = ttl.map(|d| self.clock.monotonic_now().saturating_add(d));
        {
            let mut guard = self
                .cache
                .write()
                .map_err(|_| Error::Auth(String::from("AWS credential cache lock poisoned")))?;
            *guard = Some(CachedAwsCredentials { creds, expires_at });
        }
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Ok(ttl)
    }

    async fn fetch_imds_v2(&self, endpoint: &str) -> Result<(AwsCredentials, Option<Duration>)> {
        let base = endpoint.trim_end_matches('/');
        let mut imds_token = fetch_imds_v2_token(
            &self.http,
            base,
            self.config.request_timeout,
            self.config.max_response_bytes,
        )
        .await?;

        let role_resp = self
            .http
            .send(AuthHttpRequest {
                method: HttpMethod::Get,
                url: format!("{base}/latest/meta-data/iam/security-credentials/"),
                headers: vec![(String::from("x-aws-ec2-metadata-token"), imds_token.clone())],
                body: None,
                timeout: self.config.request_timeout,
                max_response_bytes: self.config.max_response_bytes,
            })
            .await;
        let role_resp = match role_resp {
            Ok(r) => r,
            Err(err) => {
                imds_token.zeroize();
                return Err(Error::Http(format!(
                    "EC2 IMDSv2 IAM role list request failed: {err}"
                )));
            }
        };
        if !role_resp.is_success() {
            imds_token.zeroize();
            return Err(Error::Http(format!(
                "EC2 IMDSv2 IAM role list returned HTTP {}",
                role_resp.status
            )));
        }
        let roles_body = String::from_utf8_lossy(&role_resp.body);
        let role_name = roles_body
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        if !is_safe_imds_role_name(role_name) {
            imds_token.zeroize();
            return Err(Error::Auth(format!(
                "EC2 IMDSv2 returned invalid IAM role name: {role_name:?}"
            )));
        }

        let creds_resp = self
            .http
            .send(AuthHttpRequest {
                method: HttpMethod::Get,
                url: format!("{base}/latest/meta-data/iam/security-credentials/{role_name}"),
                headers: vec![(String::from("x-aws-ec2-metadata-token"), imds_token.clone())],
                body: None,
                timeout: self.config.request_timeout,
                max_response_bytes: self.config.max_response_bytes,
            })
            .await;
        imds_token.zeroize();
        let creds_resp = creds_resp
            .map_err(|err| Error::Http(format!("EC2 IMDSv2 credential fetch failed: {err}")))?;
        if !creds_resp.is_success() {
            return Err(Error::Http(format!(
                "EC2 IMDSv2 credential endpoint returned HTTP {}",
                creds_resp.status
            )));
        }
        let parsed: AwsJsonCredentialsResponse = serde_json::from_slice(&creds_resp.body)
            .map_err(|err| Error::Auth(format!("EC2 IMDSv2 JSON decode failed: {err}")))?;
        if let Some(ref code) = parsed.code {
            if code != "Success" {
                return Err(Error::Auth(format!(
                    "EC2 IMDSv2 credential response Code={code:?}"
                )));
            }
        }
        build_creds_with_ttl(
            parsed.access_key_id,
            parsed.secret_access_key,
            parsed.token,
            parsed.expiration.as_deref(),
            self.clock.unix_now_secs(),
        )
    }

    async fn fetch_container_json(
        &self,
        url: &str,
        auth_token: Option<&str>,
    ) -> Result<(AwsCredentials, Option<Duration>)> {
        let mut headers = vec![(String::from("accept"), String::from("application/json"))];
        if let Some(tok) = auth_token {
            headers.push((String::from("authorization"), tok.to_owned()));
        }
        let resp = self
            .http
            .send(AuthHttpRequest {
                method: HttpMethod::Get,
                url: url.to_owned(),
                headers,
                body: None,
                timeout: self.config.request_timeout,
                max_response_bytes: self.config.max_response_bytes,
            })
            .await
            .map_err(|err| {
                Error::Http(format!("AWS container credentials request failed: {err}"))
            })?;
        if !resp.is_success() {
            let body_str = String::from_utf8_lossy(&resp.body);
            let snippet: String = body_str.chars().take(256).collect();
            return Err(Error::Http(format!(
                "AWS container credentials endpoint returned HTTP {}: {snippet}",
                resp.status
            )));
        }
        let parsed: AwsJsonCredentialsResponse =
            serde_json::from_slice(&resp.body).map_err(|err| {
                Error::Auth(format!(
                    "AWS container credentials JSON decode failed: {err}"
                ))
            })?;
        build_creds_with_ttl(
            parsed.access_key_id,
            parsed.secret_access_key,
            parsed.token,
            parsed.expiration.as_deref(),
            self.clock.unix_now_secs(),
        )
    }

    #[cfg(feature = "std")]
    async fn fetch_web_identity_sts(
        &self,
        sts_endpoint: &str,
        role_arn: &str,
        role_session_name: &str,
        token_file: &PathBuf,
    ) -> Result<(AwsCredentials, Option<Duration>)> {
        let mut jwt = read_bounded_token_file(token_file, "AWS web identity token")?;
        let form = [
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_arn),
            ("RoleSessionName", role_session_name),
            ("WebIdentityToken", jwt.as_str()),
        ];
        let body = form_urlencode(&form);
        jwt.zeroize();

        let resp = self
            .http
            .send(AuthHttpRequest {
                method: HttpMethod::Post,
                url: sts_endpoint.to_owned(),
                headers: vec![
                    (String::from("accept"), String::from("text/xml")),
                    (
                        String::from("content-type"),
                        String::from("application/x-www-form-urlencoded"),
                    ),
                ],
                body: Some(body),
                timeout: self.config.request_timeout,
                max_response_bytes: self.config.max_response_bytes,
            })
            .await
            .map_err(|err| {
                Error::Http(format!("AWS STS AssumeRoleWithWebIdentity failed: {err}"))
            })?;

        let body_str = String::from_utf8_lossy(&resp.body);
        if !resp.is_success() {
            let snippet: String = body_str.chars().take(256).collect();
            return Err(Error::Http(format!(
                "AWS STS AssumeRoleWithWebIdentity returned HTTP {}: {snippet}",
                resp.status
            )));
        }

        let creds_block = extract_xml_tag(&body_str, "Credentials").ok_or_else(|| {
            Error::Auth(String::from("AWS STS XML response missing <Credentials>"))
        })?;
        let access_key_id = extract_xml_tag(&creds_block, "AccessKeyId").ok_or_else(|| {
            Error::Auth(String::from("AWS STS XML response missing <AccessKeyId>"))
        })?;
        let secret_access_key =
            extract_xml_tag(&creds_block, "SecretAccessKey").ok_or_else(|| {
                Error::Auth(String::from(
                    "AWS STS XML response missing <SecretAccessKey>",
                ))
            })?;
        let session_token = extract_xml_tag(&creds_block, "SessionToken");
        let expiration = extract_xml_tag(&creds_block, "Expiration");
        build_creds_with_ttl(
            access_key_id,
            secret_access_key,
            session_token,
            expiration.as_deref(),
            self.clock.unix_now_secs(),
        )
    }
}

impl<H, C: AuthClock> AwsCredentialsClient<H, C> {
    /// Returns `true` if backed by non-expiring static credentials.
    #[must_use]
    pub fn is_static(&self) -> bool {
        matches!(self.config.backend, AwsCredentialsBackend::Static(_))
    }

    /// Returns the currently cached AWS credentials if present and unexpired.
    ///
    /// # Errors
    /// Returns [`Error::Auth`] if the cache is empty, expired, or poisoned.
    pub fn current_credentials(&self) -> Result<AwsCredentials> {
        let guard = self
            .cache
            .read()
            .map_err(|_| Error::Auth(String::from("AWS credential cache lock poisoned")))?;
        let Some(cached) = guard.as_ref() else {
            return Err(Error::Auth(String::from("AWS credential cache is empty")));
        };
        if let Some(exp) = cached.expires_at {
            if self.clock.monotonic_now() >= exp {
                return Err(Error::Auth(String::from(
                    "cached AWS temporary credentials have expired",
                )));
            }
        }
        Ok(cached.creds.clone())
    }

    /// Returns a lock-fast thread-safe reader closure (`Fn() -> Result<AwsCredentials>`)
    /// referencing only the shared cache (independent of `!Send` HTTP clients).
    #[must_use]
    pub fn credentials_reader(
        &self,
    ) -> Arc<dyn Fn() -> core::result::Result<AwsCredentials, String> + Send + Sync> {
        let cache = Arc::clone(&self.cache);
        let clock = self.clock.clone();
        Arc::new(move || {
            let guard = cache
                .read()
                .map_err(|_| String::from("AWS credential cache lock poisoned"))?;
            let Some(cached) = guard.as_ref() else {
                return Err(String::from("AWS credential cache is empty"));
            };
            if let Some(exp) = cached.expires_at {
                if clock.monotonic_now() >= exp {
                    return Err(String::from(
                        "cached AWS temporary credentials have expired",
                    ));
                }
            }
            Ok(cached.creds.clone())
        })
    }

    /// Total number of successful credential fetches performed by this client.
    #[must_use]
    pub fn credential_fetches(&self) -> usize {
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
            .and_then(|g| {
                g.as_ref()
                    .and_then(|c| c.expires_at.map(|e| e.saturating_sub(now)))
            })
            .unwrap_or(Duration::from_secs(DEFAULT_AWS_FALLBACK_TTL_SECS));
        let ratio = u64::from(self.config.refresh_ratio_percent);
        let scaled_ms = remaining.as_millis().saturating_mul(u128::from(ratio)) / 100;
        let target = Duration::from_millis(u64::try_from(scaled_ms).unwrap_or(u64::MAX));
        target.max(self.config.min_refresh_interval)
    }
}

#[cfg(feature = "std")]
fn read_bounded_token_file(path: &PathBuf, label: &str) -> Result<String> {
    let meta = std::fs::metadata(path).map_err(|err| {
        Error::Auth(format!(
            "stat {label} file `{}` failed: {err}",
            path.display()
        ))
    })?;
    if meta.len() > MAX_TOKEN_FILE_BYTES as u64 {
        return Err(Error::Auth(format!(
            "{label} file `{}` exceeds maximum allowed size ({MAX_TOKEN_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    let mut raw = std::fs::read_to_string(path).map_err(|err| {
        Error::Auth(format!(
            "read {label} file `{}` failed: {err}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim().to_owned();
    raw.zeroize();
    if trimmed.is_empty() {
        return Err(Error::Auth(format!(
            "{label} file `{}` is empty",
            path.display()
        )));
    }
    Ok(trimmed)
}

fn is_safe_imds_role_name(role: &str) -> bool {
    !role.is_empty()
        && role.len() <= 256
        && !role.contains("..")
        && role.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b',' | b'.' | b'@' | b'_' | b'-')
        })
}

fn build_creds_with_ttl(
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    expiration: Option<&str>,
    now_unix: u64,
) -> Result<(AwsCredentials, Option<Duration>)> {
    if access_key_id.is_empty() || secret_access_key.is_empty() {
        return Err(Error::Auth(String::from(
            "AWS credential response returned empty AccessKeyId or SecretAccessKey",
        )));
    }
    let mut creds = AwsCredentials::new(access_key_id, secret_access_key);
    if let Some(tok) = session_token.filter(|t| !t.is_empty()) {
        creds = creds.with_session_token(tok);
    }

    let ttl = if let Some(exp_str) = expiration.map(str::trim).filter(|s| !s.is_empty()) {
        let exp_unix = parse_rfc3339_utc_secs(exp_str)?;
        if exp_unix <= now_unix {
            return Err(Error::Auth(format!(
                "AWS credential response is already expired (Expiration={exp_str})"
            )));
        }
        Some(Duration::from_secs((exp_unix - now_unix).min(86_400 * 30)))
    } else {
        Some(Duration::from_secs(DEFAULT_AWS_FALLBACK_TTL_SECS))
    };

    Ok((creds, ttl))
}

#[cfg(feature = "std")]
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let tail = &xml[start..];
    let end = tail.find(&close)?;
    Some(unescape_xml(&tail[..end]))
}

#[cfg(feature = "std")]
fn unescape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos..];
        if let Some(after) = rest.strip_prefix("&amp;") {
            out.push('&');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("&lt;") {
            out.push('<');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("&gt;") {
            out.push('>');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("&quot;") {
            out.push('"');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("&apos;") {
            out.push('\'');
            rest = after;
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Parses an RFC 3339 / ISO-8601 UTC or offset timestamp
/// (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`) into Unix epoch seconds using
/// Howard Hinnant's exact civil-date conversion.
///
/// # Errors
/// Returns [`Error::Auth`] if `s` is malformed, out of calendar bounds, or
/// predates the Unix epoch.
pub fn parse_rfc3339_utc_secs(s: &str) -> Result<u64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(Error::Auth(format!(
            "invalid RFC 3339 AWS Expiration timestamp: {s:?}"
        )));
    }
    let parse_u32 = |range: Range<usize>| -> Result<u32> {
        s.get(range)
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or_else(|| Error::Auth(format!("invalid numeric field in Expiration: {s:?}")))
    };

    let year = i64::from(parse_u32(0..4)?);
    let month = parse_u32(5..7)?;
    let day = parse_u32(8..10)?;
    let hour = parse_u32(11..13)?;
    let minute = parse_u32(14..16)?;
    let second = parse_u32(17..19)?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(Error::Auth(format!(
            "out-of-range calendar field in Expiration: {s:?}"
        )));
    }

    let mut idx = 19usize;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
            idx += 1;
        }
        if idx == frac_start {
            return Err(Error::Auth(format!(
                "empty fractional seconds in Expiration: {s:?}"
            )));
        }
    }

    let tz = &s[idx..];
    let tz_offset_secs: i64 =
        if tz == "Z" || tz == "z" {
            0
        } else if tz.len() == 6
            && (tz.starts_with('+') || tz.starts_with('-'))
            && tz.as_bytes()[3] == b':'
        {
            let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
            let tz_h =
                i64::from(tz[1..3].parse::<u32>().map_err(|_| {
                    Error::Auth(format!("invalid timezone hour in Expiration: {s:?}"))
                })?);
            let tz_m = i64::from(tz[4..6].parse::<u32>().map_err(|_| {
                Error::Auth(format!("invalid timezone minute in Expiration: {s:?}"))
            })?);
            if tz_h > 23 || tz_m > 59 {
                return Err(Error::Auth(format!(
                    "out-of-range timezone offset in Expiration: {s:?}"
                )));
            }
            sign * (tz_h * 3600 + tz_m * 60)
        } else {
            return Err(Error::Auth(format!(
                "missing or invalid timezone suffix in Expiration: {s:?}"
            )));
        };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| {
            d.checked_add(
                i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59)),
            )
        })
        .and_then(|t| t.checked_sub(tz_offset_secs))
        .ok_or_else(|| Error::Auth(format!("Expiration timestamp overflow: {s:?}")))?;
    u64::try_from(secs)
        .map_err(|_| Error::Auth(format!("Expiration timestamp predates Unix epoch: {s:?}")))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::AuthHttpResponse;
    use core::future::Future;
    use core::sync::atomic::AtomicU64;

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

    #[derive(Clone)]
    struct MockClock {
        mono_secs: Arc<AtomicU64>,
        unix_secs: Arc<AtomicU64>,
    }

    impl MockClock {
        fn new(unix_secs: u64) -> Self {
            Self {
                mono_secs: Arc::new(AtomicU64::new(0)),
                unix_secs: Arc::new(AtomicU64::new(unix_secs)),
            }
        }

        fn advance(&self, secs: u64) {
            self.mono_secs.fetch_add(secs, Ordering::SeqCst);
            self.unix_secs.fetch_add(secs, Ordering::SeqCst);
        }
    }

    impl AuthClock for MockClock {
        fn monotonic_now(&self) -> Duration {
            Duration::from_secs(self.mono_secs.load(Ordering::SeqCst))
        }

        fn unix_now_secs(&self) -> u64 {
            self.unix_secs.load(Ordering::SeqCst)
        }
    }

    #[cfg(feature = "std")]
    fn future_rfc3339(offset_secs: u64) -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let target = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            + offset_secs;
        let days = (target / 86_400) as i64;
        let rem = target % 86_400;
        let hour = rem / 3600;
        let min = (rem % 3600) / 60;
        let sec = rem % 60;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(m <= 2);
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
    }

    #[test]
    fn rfc3339_parser_handles_epoch_leap_years_fractions_and_offsets() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(
            parse_rfc3339_utc_secs("2024-02-29T12:30:45Z").unwrap(),
            1_709_209_845
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2024-02-29T14:30:45.999+02:00").unwrap(),
            1_709_209_845
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2024-02-29T07:30:45-05:00").unwrap(),
            1_709_209_845
        );
        for bad in [
            "",
            "2024-02-29",
            "2024-13-01T00:00:00Z",
            "2024-01-01T25:00:00Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00",
            "1969-12-31T23:59:59Z",
        ] {
            assert!(parse_rfc3339_utc_secs(bad).is_err(), "for {bad:?}");
        }
    }

    #[test]
    fn no_std_imds_v2_credentials_expiry_and_user_data_work() {
        // 2026-12-21T12:00:00Z
        let now_unix = parse_rfc3339_utc_secs("2026-12-21T12:00:00Z").unwrap();
        let clock = MockClock::new(now_unix);
        let http = MockHttp(Arc::new(move |req: AuthHttpRequest| {
            if req.method == HttpMethod::Put && req.url.ends_with("/latest/api/token") {
                return Ok(AuthHttpResponse {
                    status: 200,
                    body: b"imds-tok-123".to_vec(),
                });
            }
            let has_tok = req
                .headers
                .iter()
                .any(|(k, v)| k == "x-aws-ec2-metadata-token" && v == "imds-tok-123");
            assert!(has_tok, "IMDSv2 token header missing on {}", req.url);
            if req
                .url
                .ends_with("/latest/meta-data/iam/security-credentials/")
            {
                return Ok(AuthHttpResponse {
                    status: 200,
                    body: b"glommio-metal-role\n".to_vec(),
                });
            }
            if req
                .url
                .ends_with("/latest/meta-data/iam/security-credentials/glommio-metal-role")
            {
                return Ok(AuthHttpResponse {
                    status: 200,
                    body: br#"{"Code":"Success","AccessKeyId":"ASIAIMDS123","SecretAccessKey":"imds-secret","Token":"sts-tok","Expiration":"2026-12-21T12:05:00Z"}"#.to_vec(),
                });
            }
            if req.url.ends_with("/latest/user-data") {
                return Ok(AuthHttpResponse {
                    status: 200,
                    body: b"node_id=1,peers=10.0.0.1,10.0.0.2,10.0.0.3".to_vec(),
                });
            }
            Ok(AuthHttpResponse {
                status: 404,
                body: Vec::new(),
            })
        }));

        let client = futures_lite::future::block_on(AwsCredentialsClient::connect_with_clock(
            AwsAuthConfig::imds_v2(),
            http.clone(),
            clock.clone(),
        ))
        .expect("IMDSv2 connect_with_clock");
        assert_eq!(client.credential_fetches(), 1);
        let creds = client.current_credentials().expect("cached creds");
        assert_eq!(creds.access_key_id, "ASIAIMDS123");
        assert_eq!(creds.secret_access_key, "imds-secret");
        assert_eq!(creds.session_token.as_deref(), Some("sts-tok"));
        let reader = client.credentials_reader();
        assert_eq!(reader().expect("reader").access_key_id, "ASIAIMDS123");

        // Advance past the 300s Expiration and verify refusal of expired creds.
        clock.advance(301);
        assert!(matches!(client.current_credentials(), Err(Error::Auth(_))));
        assert!(reader().is_err());

        // Verify generic IMDSv2 path fetch (user-data).
        let ud = futures_lite::future::block_on(fetch_imds_v2_path(
            &http,
            DEFAULT_IMDS_ENDPOINT,
            "/latest/user-data",
            DEFAULT_AWS_REQUEST_TIMEOUT,
            DEFAULT_AWS_MAX_RESPONSE_BYTES,
        ))
        .expect("fetch user-data");
        assert_eq!(ud, b"node_id=1,peers=10.0.0.1,10.0.0.2,10.0.0.3");
    }

    #[cfg(feature = "std")]
    #[test]
    fn imds_v2_pod_identity_irsa_and_ssrf_guards_work() {
        use std::sync::Mutex;
        use std::time::{SystemTime, UNIX_EPOCH};

        let bad_cfg = AwsAuthConfig::new(AwsCredentialsBackend::ContainerFull {
            full_uri: String::from("http://evil.example.com/creds"),
            auth_token_file: None,
            auth_token: None,
        });
        assert!(matches!(bad_cfg.validate(), Err(Error::InvalidConfig(_))));

        let tmp = env::temp_dir().join(format!(
            "cloud-auth-core-irsa-jwt-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp, "eyJhbGciOiJSUzI1NiJ9.payload.sig\n").expect("write jwt");

        let exp = future_rfc3339(900);
        let exp_cb = exp.clone();
        let http = MockHttp(Arc::new(move |req: AuthHttpRequest| {
            let body = String::from_utf8_lossy(req.body.as_deref().unwrap_or(&[])).into_owned();
            assert_eq!(req.method, HttpMethod::Post);
            assert!(body.contains("Action=AssumeRoleWithWebIdentity"));
            assert!(body.contains("WebIdentityToken=eyJhbGciOiJSUzI1NiJ9.payload.sig"));
            let xml = format!(
                "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAIRSA123</AccessKeyId><SecretAccessKey>sec&amp;ret</SecretAccessKey><SessionToken>tok&lt;1&gt;</SessionToken><Expiration>{exp_cb}</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
            );
            Ok(AuthHttpResponse {
                status: 200,
                body: xml.into_bytes(),
            })
        }));

        let cfg = AwsAuthConfig::new(AwsCredentialsBackend::WebIdentity {
            role_arn: String::from("arn:aws:iam::123456789012:role/app"),
            token_file: tmp.clone(),
            role_session_name: String::from("core-test"),
            sts_endpoint: String::from("https://sts.us-west-2.amazonaws.com/"),
        });
        let client = futures_lite::future::block_on(AwsCredentialsClient::connect(cfg, http))
            .expect("IRSA STS fetch");
        let _ = std::fs::remove_file(&tmp);
        let creds = client.current_credentials().expect("cached creds");
        assert_eq!(creds.access_key_id, "ASIAIRSA123");
        assert_eq!(creds.secret_access_key, "sec&ret");
        assert_eq!(creds.session_token.as_deref(), Some("tok<1>"));

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cb = Arc::clone(&seen);
        let hostile_imds = MockHttp(Arc::new(move |req: AuthHttpRequest| {
            seen_cb.lock().expect("lock").push(req.url.clone());
            if req.method == HttpMethod::Put {
                return Ok(AuthHttpResponse {
                    status: 200,
                    body: b"tok".to_vec(),
                });
            }
            Ok(AuthHttpResponse {
                status: 200,
                body: b"../evil/role".to_vec(),
            })
        }));
        let err = futures_lite::future::block_on(AwsCredentialsClient::connect(
            AwsAuthConfig::imds_v2(),
            hostile_imds,
        ))
        .expect_err("path traversal IMDS role name must be rejected");
        assert!(matches!(err, Error::Auth(_)));
    }

    #[test]
    fn aws_futures_preserve_send_when_http_is_send() {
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
        let fut = AwsCredentialsClient::connect_with_clock(
            AwsAuthConfig::imds_v2(),
            SendHttp,
            MockClock::new(0),
        );
        assert_send(&fut);
    }

    #[test]
    fn aws_credentials_convert_to_sigv4_view() {
        let creds = AwsCredentials::new("AKIDEXAMPLE", "secret-value").with_session_token("tok");
        let sigv4 = creds.as_sigv4();
        let from_sigv4: cloud_auth_sigv4::SigV4Credentials<'_> = (&creds).into();
        assert_eq!(sigv4.access_key_id, "AKIDEXAMPLE");
        assert_eq!(sigv4.secret_access_key, "secret-value");
        assert_eq!(sigv4.session_token, Some("tok"));
        assert_eq!(from_sigv4.access_key_id, sigv4.access_key_id);
        assert_eq!(from_sigv4.session_token, sigv4.session_token);
    }
}
