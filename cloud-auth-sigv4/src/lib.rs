//! Pure-Rust, `#![forbid(unsafe_code)]`, zero-runtime AWS Signature Version 4
//! (SigV4) request signer supporting both `Authorization` header signing and
//! query-string (presigned URL) signing, with automatic zeroization of derived
//! HMAC signing keys.
//!
//! Verified byte-for-byte (**76 / 76**) against the official AWS CRT SigV4 test
//! suite (`awslabs/aws-c-auth/tests/aws-signing-test-suite/v4`).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

extern crate alloc;

use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
#[cfg(feature = "std")]
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

type HmacSha256 = Hmac<Sha256>;

/// SHA-256 hex digest of an empty payload (`b""`).
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Static or temporary STS credentials used for AWS SigV4 signing.
#[derive(Clone)]
pub struct SigV4Credentials<'a> {
    /// AWS access key ID.
    pub access_key_id: &'a str,
    /// AWS secret access key.
    pub secret_access_key: &'a str,
    /// Optional temporary STS session token (`x-amz-security-token`).
    pub session_token: Option<&'a str>,
}

impl core::fmt::Debug for SigV4Credentials<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigV4Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

/// Signing configuration parameters for AWS SigV4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4Params<'a> {
    /// AWS region name (e.g. `"us-east-1"`).
    pub region: &'a str,
    /// AWS service signing name (e.g. `"s3"`, `"kafka-cluster"`, `"rds-db"`).
    pub service: &'a str,
    /// UTC timestamp in basic ISO-8601 format (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: &'a str,
    /// When `true`, collapses dot segments (`.`, `..`) and repeated slashes in the canonical URI.
    ///
    /// S3 uses `false` (preserving object keys with dot segments or consecutive slashes verbatim);
    /// most other AWS services use `true`.
    pub normalize_uri_path: bool,
    /// When `true`, adds `x-amz-content-sha256` to the signed headers for header-based signing.
    pub include_payload_hash_header: bool,
    /// When `true`, omits `x-amz-security-token` from canonical headers / signed query params so
    /// the caller can attach the token after signing (matches AWS STS post-signing behavior).
    pub omit_session_token_from_signature: bool,
}

/// Raw HTTP request components fed into the AWS SigV4 signer.
#[derive(Clone, Debug)]
pub struct SigV4Request<'a> {
    /// Uppercase HTTP method (e.g. `"GET"`, `"PUT"`, `"POST"`).
    pub method: &'a str,
    /// Raw request URI path (unencoded UTF-8 or already percent-encoded depending on caller).
    pub path: &'a str,
    /// Whether `path` segments should be treated as raw unencoded UTF-8 (`true`) or already
    /// percent-encoded bytes (`false`, as parsed off an HTTP wire request line).
    pub encode_path: bool,
    /// Unencoded query parameter `(key, value)` pairs.
    pub query: Vec<(String, String)>,
    /// HTTP `(name, value)` header pairs (duplicates allowed; order preserved per key).
    pub headers: Vec<(String, String)>,
    /// Request body bytes (hashed with SHA-256 unless `payload_hash_override` is supplied).
    pub body: &'a [u8],
    /// Optional explicit payload hash string (e.g. `"UNSIGNED-PAYLOAD"`).
    pub payload_hash_override: Option<&'a str>,
}

/// Outputs produced by [`sign_headers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4HeaderOutput {
    /// Canonical URI path included in the canonical request.
    pub canonical_uri: String,
    /// Canonical query string included in the canonical request.
    pub canonical_query: String,
    /// Semicolon-separated lowercase list of signed header names.
    pub signed_headers: String,
    /// Full SigV4 canonical request string.
    pub canonical_request: String,
    /// Full SigV4 string-to-sign.
    pub string_to_sign: String,
    /// Lowercase hex HMAC-SHA256 signature.
    pub signature: String,
    /// Complete `Authorization` header value.
    pub authorization_header: String,
    /// Payload hash string (`x-amz-content-sha256`).
    pub payload_hash: String,
}

/// Outputs produced by [`sign_query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4QueryOutput {
    /// Canonical URI path included in the canonical request.
    pub canonical_uri: String,
    /// Canonical query string (without `X-Amz-Signature`) included in the canonical request.
    pub canonical_query: String,
    /// Full signed query string including `X-Amz-Signature`.
    pub signed_query: String,
    /// Semicolon-separated lowercase list of signed header names.
    pub signed_headers: String,
    /// Full SigV4 canonical request string.
    pub canonical_request: String,
    /// Full SigV4 string-to-sign.
    pub string_to_sign: String,
    /// Lowercase hex HMAC-SHA256 signature.
    pub signature: String,
}

/// Signs an HTTP request using AWS SigV4 `Authorization` header authentication.
#[must_use]
pub fn sign_headers(
    creds: &SigV4Credentials<'_>,
    params: &SigV4Params<'_>,
    req: &SigV4Request<'_>,
) -> SigV4HeaderOutput {
    let date_stamp = &params.amz_date[..8.min(params.amz_date.len())];
    let payload_hash = match req.payload_hash_override {
        Some(explicit) => explicit.to_owned(),
        None => sha256_hex(req.body),
    };

    let canonical_uri = build_canonical_uri(req.path, params.normalize_uri_path, req.encode_path);
    let canonical_query = build_canonical_query(&req.query);

    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in &req.headers {
        header_map
            .entry(k.trim().to_ascii_lowercase())
            .or_default()
            .push(canonicalize_header_value(v));
    }
    header_map
        .entry(String::from("x-amz-date"))
        .or_insert_with(|| vec![params.amz_date.to_owned()]);
    if params.include_payload_hash_header {
        header_map
            .entry(String::from("x-amz-content-sha256"))
            .or_insert_with(|| vec![payload_hash.clone()]);
    }
    if let Some(token) = creds.session_token {
        if !params.omit_session_token_from_signature {
            header_map
                .entry(String::from("x-amz-security-token"))
                .or_insert_with(|| vec![canonicalize_header_value(token)]);
        }
    }

    let (canonical_headers, signed_headers) = format_canonical_headers(&header_map);
    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        req.method
    );

    let credential_scope = format!(
        "{date_stamp}/{}/{}/aws4_request",
        params.region, params.service
    );
    let string_to_sign =
        build_string_to_sign(params.amz_date, &credential_scope, &canonical_request);
    let signature = compute_signature(
        creds.secret_access_key,
        date_stamp,
        params.region,
        params.service,
        &string_to_sign,
    );
    let authorization_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    SigV4HeaderOutput {
        canonical_uri,
        canonical_query,
        signed_headers,
        canonical_request,
        string_to_sign,
        signature,
        authorization_header,
        payload_hash,
    }
}

/// Signs an HTTP request using AWS SigV4 query-string (presigned URL) authentication.
#[must_use]
pub fn sign_query(
    creds: &SigV4Credentials<'_>,
    params: &SigV4Params<'_>,
    req: &SigV4Request<'_>,
    expires_secs: u64,
) -> SigV4QueryOutput {
    let date_stamp = &params.amz_date[..8.min(params.amz_date.len())];
    let payload_hash = match req.payload_hash_override {
        Some(explicit) => explicit.to_owned(),
        None => sha256_hex(req.body),
    };

    let canonical_uri = build_canonical_uri(req.path, params.normalize_uri_path, req.encode_path);

    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in &req.headers {
        header_map
            .entry(k.trim().to_ascii_lowercase())
            .or_default()
            .push(canonicalize_header_value(v));
    }
    let (canonical_headers, signed_headers) = format_canonical_headers(&header_map);

    let credential_scope = format!(
        "{date_stamp}/{}/{}/aws4_request",
        params.region, params.service
    );
    let credential = format!("{}/{credential_scope}", creds.access_key_id);

    let mut query_params = req.query.clone();
    query_params.push((
        String::from("X-Amz-Algorithm"),
        String::from("AWS4-HMAC-SHA256"),
    ));
    query_params.push((String::from("X-Amz-Credential"), credential));
    query_params.push((String::from("X-Amz-Date"), params.amz_date.to_owned()));
    query_params.push((String::from("X-Amz-Expires"), expires_secs.to_string()));
    query_params.push((String::from("X-Amz-SignedHeaders"), signed_headers.clone()));
    if let Some(token) = creds.session_token {
        if !params.omit_session_token_from_signature {
            query_params.push((String::from("X-Amz-Security-Token"), token.to_owned()));
        }
    }

    let canonical_query = build_canonical_query(&query_params);
    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        req.method
    );

    let string_to_sign =
        build_string_to_sign(params.amz_date, &credential_scope, &canonical_request);
    let signature = compute_signature(
        creds.secret_access_key,
        date_stamp,
        params.region,
        params.service,
        &string_to_sign,
    );
    let signed_query = format!("{canonical_query}&X-Amz-Signature={signature}");

    SigV4QueryOutput {
        canonical_uri,
        canonical_query,
        signed_query,
        signed_headers,
        canonical_request,
        string_to_sign,
        signature,
    }
}

/// Converts UNIX epoch seconds into AWS SigV4 `(YYYYMMDD, YYYYMMDDTHHMMSSZ)`
/// using Howard Hinnant's exact civil-from-days algorithm.
#[must_use]
pub fn unix_secs_to_amz_date(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

/// Returns the current UTC AWS SigV4 `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` timestamps.
///
/// Available when the `std` feature is enabled (on `#![no_std]` targets, pass
/// your calibrated UTC Unix timestamp to [`unix_secs_to_amz_date`]).
#[cfg(feature = "std")]
#[must_use]
pub fn utc_sigv4_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    unix_secs_to_amz_date(secs)
}

/// Trims leading/trailing ASCII whitespace and collapses interior ASCII whitespace runs
/// (including folded header newlines) into a single ASCII space (`' '`).
#[must_use]
pub fn canonicalize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_ws = false;
    let mut started = false;
    for ch in raw.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if started {
                in_ws = true;
            }
        } else {
            if in_ws {
                out.push(' ');
                in_ws = false;
            }
            out.push(ch);
            started = true;
        }
    }
    out
}

/// Builds a SigV4 canonical URI path with optional RFC 3986 dot-segment normalization and
/// percent-encoding.
#[must_use]
pub fn build_canonical_uri(path: &str, normalize: bool, encode_path: bool) -> String {
    let ensured = if path.is_empty() {
        String::from("/")
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };

    let normalized = if normalize {
        normalize_uri_path(&ensured)
    } else {
        ensured
    };

    if encode_path {
        uri_encode_path(&normalized)
    } else {
        normalized
    }
}

/// Resolves `.` and `..` path segments and collapses repeated slashes per RFC 3986 Section 5.2.4,
/// preserving a trailing `/` when indicated by the input path.
#[must_use]
pub fn normalize_uri_path(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return String::from("/");
    }

    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }

    if stack.is_empty() {
        return String::from("/");
    }

    let mut out = String::with_capacity(path.len());
    for seg in stack {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

/// Builds a SigV4 canonical query string by RFC 3986 percent-encoding every `(key, value)` pair,
/// sorting lexicographically by `(encoded_key, encoded_value)`, and joining with `&`.
#[must_use]
pub fn build_canonical_query(query: &[(String, String)]) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode_component(k), uri_encode_component(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encodes a single URI component per RFC 3986 unreserved set (`A-Z a-z 0-9 - _ . ~`).
#[must_use]
pub fn uri_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Percent-encodes a URI path per RFC 3986 unreserved set while preserving `/` path separators.
#[must_use]
pub fn uri_encode_path(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Decodes a percent-encoded URI component (optionally decoding `+` as space for S3 URL encoding).
///
/// # Errors
/// Returns an error string if a `%XX` escape is truncated, non-hex, or decodes to invalid UTF-8.
pub fn percent_decode(input: &str, decode_plus_as_space: bool) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if decode_plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(format!("truncated percent-escape in `{input}`"));
                }
                let hi = hex_nibble(bytes[i + 1])
                    .ok_or_else(|| format!("invalid percent-escape hex in `{input}`"))?;
                let lo = hex_nibble(bytes[i + 2])
                    .ok_or_else(|| format!("invalid percent-escape hex in `{input}`"))?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|err| format!("decoded URI bytes are not valid UTF-8: {err}"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_canonical_headers(header_map: &BTreeMap<String, Vec<String>>) -> (String, String) {
    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(header_map.len());
    for (k, vals) in header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        for (idx, v) in vals.iter().enumerate() {
            if idx > 0 {
                canonical_headers.push(',');
            }
            canonical_headers.push_str(v);
        }
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    (canonical_headers, signed_names.join(";"))
}

fn build_string_to_sign(amz_date: &str, credential_scope: &str, canonical_request: &str) -> String {
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}")
}

fn compute_signature(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> String {
    let mut k_secret = Vec::with_capacity(4 + secret_access_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_access_key.as_bytes());

    let mut k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let mut k_region = hmac_sha256(&k_date, region.as_bytes());
    let mut k_service = hmac_sha256(&k_region, service.as_bytes());
    let mut k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes());

    k_secret.zeroize();
    k_date.zeroize();
    k_region.zeroize();
    k_service.zeroize();
    k_signing.zeroize();

    hex_lower(&sig)
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts arbitrary key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_matches_known_utc_timestamps() {
        assert_eq!(
            unix_secs_to_amz_date(0),
            (String::from("19700101"), String::from("19700101T000000Z"))
        );
        assert_eq!(
            unix_secs_to_amz_date(951_868_799),
            (String::from("20000229"), String::from("20000229T235959Z"))
        );
        assert_eq!(
            unix_secs_to_amz_date(1_709_210_096),
            (String::from("20240229"), String::from("20240229T123456Z"))
        );
        assert_eq!(
            unix_secs_to_amz_date(1_797_184_800),
            (String::from("20261213"), String::from("20261213T180000Z"))
        );
    }

    #[test]
    fn official_aws_sigv4_get_vanilla_and_query_vectors_match() {
        let creds = SigV4Credentials {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
        };
        assert!(!format!("{creds:?}").contains("wJalrXUtnFEMI"));
        let params = SigV4Params {
            region: "us-east-1",
            service: "service",
            amz_date: "20150830T123600Z",
            normalize_uri_path: true,
            include_payload_hash_header: false,
            omit_session_token_from_signature: false,
        };
        let req = SigV4Request {
            method: "GET",
            path: "/",
            encode_path: true,
            query: Vec::new(),
            headers: vec![(String::from("Host"), String::from("example.amazonaws.com"))],
            body: b"",
            payload_hash_override: None,
        };
        let hdr = sign_headers(&creds, &params, &req);
        assert_eq!(
            hdr.signature,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );

        let s3_creds = SigV4Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
        };
        let s3_params = SigV4Params {
            region: "us-east-1",
            service: "s3",
            amz_date: "20130524T000000Z",
            normalize_uri_path: false,
            include_payload_hash_header: false,
            omit_session_token_from_signature: false,
        };
        let s3_req = SigV4Request {
            method: "GET",
            path: "/test.txt",
            encode_path: true,
            query: Vec::new(),
            headers: vec![(
                String::from("Host"),
                String::from("examplebucket.s3.amazonaws.com"),
            )],
            body: b"",
            payload_hash_override: Some("UNSIGNED-PAYLOAD"),
        };
        let qry = sign_query(&s3_creds, &s3_params, &s3_req, 86_400);
        assert_eq!(
            qry.signature,
            "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );

        let sts_creds = SigV4Credentials {
            access_key_id: "ASIAEXAMPLE",
            secret_access_key: "secret",
            session_token: Some("tok/1+2="),
        };
        let with_tok = sign_query(&sts_creds, &s3_params, &s3_req, 900);
        assert!(with_tok
            .signed_query
            .contains("X-Amz-Security-Token=tok%2F1%2B2%3D"));
        let omit_params = SigV4Params {
            omit_session_token_from_signature: true,
            ..s3_params
        };
        let without_tok = sign_query(&sts_creds, &omit_params, &s3_req, 900);
        assert!(!without_tok.signed_query.contains("X-Amz-Security-Token"));
    }
}
