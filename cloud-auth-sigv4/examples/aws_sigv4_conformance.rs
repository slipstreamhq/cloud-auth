//! Conformance runner verifying `cloud-auth-sigv4` byte-for-byte against the
//! official AWS CRT SigV4 test suite (`awslabs/aws-c-auth/tests/aws-signing-test-suite/v4`).
//!
//! Usage:
//! `cargo run -p cloud-auth-sigv4 --example aws_sigv4_conformance -- /path/to/aws-c-auth/tests/aws-signing-test-suite/v4`

#![forbid(unsafe_code)]

use std::{env, fs, path::Path, process};

use cloud_auth_sigv4::{
    percent_decode, sign_headers, sign_query, SigV4Credentials, SigV4Params, SigV4Request,
};

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct TestContext {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    region: String,
    service: String,
    amz_date: String,
    normalize: bool,
    sign_body: bool,
    omit_session_token: bool,
    expiration_in_seconds: u64,
}

fn main() {
    let Some(suite_dir) = env::args().nth(1) else {
        eprintln!(
            "Usage: aws_sigv4_conformance <path-to-aws-c-auth/tests/aws-signing-test-suite/v4>"
        );
        process::exit(2);
    };

    let mut dirs: Vec<_> = fs::read_dir(&suite_dir)
        .unwrap_or_else(|e| panic!("failed to read `{suite_dir}`: {e}"))
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    let mut total_checks = 0usize;
    let mut passed_checks = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for entry in &dirs {
        let name = entry.file_name().to_string_lossy().into_owned();
        let dir = entry.path();

        let ctx_raw = fs::read_to_string(dir.join("context.json"))
            .unwrap_or_else(|e| panic!("read context.json for {name}: {e}"));
        let ctx = parse_context(&ctx_raw);

        let req_bytes = fs::read(dir.join("request.txt"))
            .unwrap_or_else(|e| panic!("read request.txt for {name}: {e}"));
        let parsed = parse_raw_http_request(&req_bytes);

        let creds = SigV4Credentials {
            access_key_id: &ctx.access_key_id,
            secret_access_key: &ctx.secret_access_key,
            session_token: ctx.session_token.as_deref(),
        };
        let params = SigV4Params {
            region: &ctx.region,
            service: &ctx.service,
            amz_date: &ctx.amz_date,
            normalize_uri_path: ctx.normalize,
            include_payload_hash_header: ctx.sign_body,
            omit_session_token_from_signature: ctx.omit_session_token,
        };
        let req = SigV4Request {
            method: &parsed.method,
            path: &parsed.path,
            encode_path: true,
            query: parsed.query,
            headers: parsed.headers,
            body: &parsed.body,
            payload_hash_override: None,
        };

        total_checks += 1;
        let hdr_out = sign_headers(&creds, &params, &req);
        let exp_hdr_creq = read_text(&dir.join("header-canonical-request.txt"));
        let exp_hdr_sts = read_text(&dir.join("header-string-to-sign.txt"));
        let exp_hdr_sig = read_text(&dir.join("header-signature.txt"))
            .trim()
            .to_owned();

        if hdr_out.canonical_request == exp_hdr_creq
            && hdr_out.string_to_sign == exp_hdr_sts
            && hdr_out.signature == exp_hdr_sig
        {
            passed_checks += 1;
        } else {
            failures.push(format!(
                "FAIL [header] {name}:\n  creq match: {}\n  got creq:\n{}\n  exp creq:\n{}\n  got sig: {}\n  exp sig: {}",
                hdr_out.canonical_request == exp_hdr_creq,
                hdr_out.canonical_request,
                exp_hdr_creq,
                hdr_out.signature,
                exp_hdr_sig
            ));
        }

        total_checks += 1;
        let qry_out = sign_query(&creds, &params, &req, ctx.expiration_in_seconds);
        let exp_qry_creq = read_text(&dir.join("query-canonical-request.txt"));
        let exp_qry_sts = read_text(&dir.join("query-string-to-sign.txt"));
        let exp_qry_sig = read_text(&dir.join("query-signature.txt"))
            .trim()
            .to_owned();

        if qry_out.canonical_request == exp_qry_creq
            && qry_out.string_to_sign == exp_qry_sts
            && qry_out.signature == exp_qry_sig
        {
            passed_checks += 1;
        } else {
            failures.push(format!(
                "FAIL [query]  {name}:\n  creq match: {}\n  got creq:\n{}\n  exp creq:\n{}\n  got sig: {}\n  exp sig: {}",
                qry_out.canonical_request == exp_qry_creq,
                qry_out.canonical_request,
                exp_qry_creq,
                qry_out.signature,
                exp_qry_sig
            ));
        }
    }

    println!(
        "Official AWS SigV4 conformance ({} test vectors x header+query): {passed_checks}/{total_checks} passed",
        dirs.len()
    );
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("{f}");
        }
        process::exit(1);
    }
}

fn read_text(path: &Path) -> String {
    let raw = fs::read(path).unwrap_or_else(|e| panic!("read `{}`: {e}", path.display()));
    String::from_utf8(raw)
        .unwrap_or_else(|e| panic!("utf8 `{}`: {e}", path.display()))
        .replace("\r\n", "\n")
}

fn parse_raw_http_request(raw: &[u8]) -> ParsedHttpRequest {
    let (head_bytes, body) = if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..idx], raw[idx + 4..].to_vec())
    } else if let Some(idx) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..idx], raw[idx + 2..].to_vec())
    } else {
        (raw, Vec::new())
    };

    let head = String::from_utf8(head_bytes.to_vec())
        .expect("HTTP request head UTF-8")
        .replace("\r\n", "\n");
    let mut lines = head.split('\n');
    let req_line = lines.next().expect("HTTP request line");

    let first_space = req_line.find(' ').expect("method space");
    let last_space = req_line.rfind(' ').expect("version space");
    let method = req_line[..first_space].to_owned();
    let target = &req_line[first_space + 1..last_space];

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    let mut query = Vec::new();
    if let Some(q) = raw_query {
        if !q.is_empty() {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k_raw, v_raw) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                let k = percent_decode(k_raw, false).unwrap_or_else(|_| k_raw.to_owned());
                let v = percent_decode(v_raw, false).unwrap_or_else(|_| v_raw.to_owned());
                query.push((k, v));
            }
        }
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, last_val)) = headers.last_mut() {
                last_val.push('\n');
                last_val.push_str(line);
            }
        } else if let Some((k, v)) = line.split_once(':') {
            headers.push((k.to_owned(), v.to_owned()));
        }
    }

    ParsedHttpRequest {
        method,
        path: raw_path.to_owned(),
        query,
        headers,
        body,
    }
}

fn parse_context(json: &str) -> TestContext {
    let access_key_id = extract_json_string(json, "access_key_id").expect("access_key_id");
    let secret_access_key =
        extract_json_string(json, "secret_access_key").expect("secret_access_key");
    let session_token = extract_json_string(json, "token");
    let region = extract_json_string(json, "region").expect("region");
    let service = extract_json_string(json, "service").expect("service");
    let timestamp = extract_json_string(json, "timestamp").expect("timestamp");
    let amz_date = timestamp.replace(['-', ':'], "");
    let normalize = extract_json_bool(json, "normalize").unwrap_or(true);
    let sign_body = extract_json_bool(json, "sign_body").unwrap_or(false);
    let omit_session_token = extract_json_bool(json, "omit_session_token").unwrap_or(false);
    let expiration_in_seconds = extract_json_u64(json, "expiration_in_seconds").unwrap_or(3600);

    TestContext {
        access_key_id,
        secret_access_key,
        session_token,
        region,
        service,
        amz_date,
        normalize,
        sign_body,
        omit_session_token,
        expiration_in_seconds,
    }
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)? + needle.len();
    let rest = &json[idx..];
    let colon = rest.find(':')? + 1;
    let after_colon = rest[colon..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)? + needle.len();
    let rest = &json[idx..];
    let colon = rest.find(':')? + 1;
    let val = rest[colon..].trim_start();
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)? + needle.len();
    let rest = &json[idx..];
    let colon = rest.find(':')? + 1;
    let val = rest[colon..].trim_start();
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}
