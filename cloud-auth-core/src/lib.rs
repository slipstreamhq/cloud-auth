//! Pure-Rust, runtime-agnostic, `#![no_std]` + `alloc` cloud & identity
//! authentication core (`#![forbid(unsafe_code)]`, zero async runtime, zero
//! HTTP client crate).
//!
//! Implement [`AuthHttpClient`] once for any HTTP transport (Glommio
//! `io_uring`, `glommio-metal-net`, Tokio/`reqwest`, blocking `ureq`, or a
//! deterministic test mock) to use [`OidcTokenClient`] and
//! [`AwsCredentialsClient`].

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::time::Duration;

pub mod aws;
pub mod http;
mod lock;
pub mod oidc;

/// Pure-Rust AWS Signature Version 4 (SigV4) request signer re-exported from
/// [`cloud_auth_sigv4`].
pub use cloud_auth_sigv4 as sigv4;

pub use crate::aws::{
    fetch_imds_v2_path, parse_rfc3339_utc_secs, AwsAuthConfig, AwsCredentials,
    AwsCredentialsBackend, AwsCredentialsClient, DEFAULT_AWS_FALLBACK_TTL_SECS,
    DEFAULT_AWS_MAX_RESPONSE_BYTES, DEFAULT_AWS_MIN_REFRESH_INTERVAL,
    DEFAULT_AWS_REFRESH_RATIO_PERCENT, DEFAULT_AWS_REQUEST_TIMEOUT, DEFAULT_ECS_ENDPOINT,
    DEFAULT_IMDS_ENDPOINT,
};
pub use crate::http::{AuthHttpClient, AuthHttpRequest, AuthHttpResponse, HttpMethod};
pub use crate::oidc::{
    OAuthToken, OidcClientAuth, OidcConfig, OidcTokenClient, DEFAULT_OIDC_FALLBACK_TTL_SECS,
    DEFAULT_OIDC_MAX_RESPONSE_BYTES, DEFAULT_OIDC_MIN_REFRESH_INTERVAL,
    DEFAULT_OIDC_REFRESH_RATIO_PERCENT, DEFAULT_OIDC_REQUEST_TIMEOUT,
};

/// Monotonic and UTC wall-clock time source used by [`AwsCredentialsClient`]
/// and [`OidcTokenClient`] for TTL tracking and credential expiration checks.
///
/// Under `feature = "std"` (default), [`StdClock`] implements this trait
/// automatically using `std::time::{Instant, SystemTime}`. On `#![no_std]`
/// bare-metal targets, implement this trait over your calibrated monotonic and
/// wall clocks and pass it to `connect_with_clock`.
pub trait AuthClock: Clone + Send + Sync + 'static {
    /// Monotonic elapsed duration since an arbitrary fixed boot/process origin.
    fn monotonic_now(&self) -> Duration;

    /// Current UTC wall-clock timestamp in Unix epoch seconds.
    fn unix_now_secs(&self) -> u64;
}

/// Default [`AuthClock`] backed by `std::time::{Instant, SystemTime}`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, Default)]
pub struct StdClock;

#[cfg(feature = "std")]
impl AuthClock for StdClock {
    fn monotonic_now(&self) -> Duration {
        use std::sync::OnceLock;
        use std::time::Instant;

        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        let origin = *ORIGIN.get_or_init(Instant::now);
        Instant::now().saturating_duration_since(origin)
    }

    fn unix_now_secs(&self) -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};

        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Error returned by cloud authentication configuration, HTTP fetch, or parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Invalid configuration, disallowed endpoint, or malformed credential/token.
    #[error("{0}")]
    InvalidConfig(String),
    /// Transport failure or non-2xx HTTP status from an IdP / metadata / STS endpoint.
    #[error("{0}")]
    Http(String),
    /// Malformed JSON/XML response, expired credentials, or poisoned cache lock.
    #[error("{0}")]
    Auth(String),
}

/// Convenience result alias for [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

pub(crate) fn form_urlencode(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_form_component(&mut out, k);
        out.push('=');
        push_form_component(&mut out, v);
    }
    out.into_bytes()
}

fn push_form_component(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
}

pub(crate) fn base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
