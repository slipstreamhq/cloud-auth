# `cloud-auth`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.

Pure-Rust, runtime-agnostic cloud & identity authentication workspace (`cloud-auth-sigv4` + `cloud-auth-core`) — `#![forbid(unsafe_code)]`, zero async runtime dependency, zero HTTP client lock-in.

Bring any HTTP client (such as [`glommio-auth`](https://github.com/glommio/glommio-auth) on Glommio `io_uring`, or a Tokio/`reqwest` adapter) via the 1-method [`AuthHttpClient`] trait.

---

## Supported Providers & Signers

- **AWS Signature Version 4 (`cloud-auth-sigv4`, re-exported as `cloud_auth_core::sigv4`):**
  - Header (`Authorization`) and presigned query-string (`X-Amz-Signature`) signing
  - Automatic zeroization of derived HMAC signing keys (`kDate`, `kRegion`, `kService`, `kSigning`) and redacted `Debug`
  - Zero `serde` / `serde_json` dependency (`hmac`, `sha2`, `zeroize` only)
  - Verified byte-for-byte (**76 / 76**) against the official AWS CRT SigV4 test suite (`awslabs/aws-c-auth`); run `./conformance/run_aws_sigv4.sh`
- **AWS Compute Credential Chain (`aws`):**
  - Static / Environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
  - EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + projected token file + SSRF link-local/loopback host allow-list)
  - ECS Task Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` via `http://169.254.170.2`)
  - EKS IRSA Web Identity (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` via STS `AssumeRoleWithWebIdentity` XML)
  - EC2 IMDSv2 (`PUT /latest/api/token` + role name path-traversal validation — never falls back to IMDSv1)
- **OAuth2 / OIDC `client_credentials` (`oidc`):**
  - RFC 6749 §4.4 token fetch (`Basic` header or `FormBody` auth, `scope`, `audience`, custom extensions)
  - Strict `https://` default, secret zeroization on drop, redacted `Debug`, proactive TTL refresh scheduling & capped exponential backoff

---

## Workspace Layout

- **`cloud-auth-sigv4`**: Minimal, zero-`serde`, zero-runtime AWS SigV4 header & query-string signer (`hmac`, `sha2`, `zeroize`).
- **`cloud-auth-core`**: Pure, runtime-agnostic protocol codecs, validation, caching, `AuthHttpClient`-generic clients (`OidcTokenClient<H>`, `AwsCredentialsClient<H>`), and `pub use cloud_auth_sigv4 as sigv4`.

For Glommio `io_uring` applications (`glommio-http-client` + `glommio::spawn_local` proactive background refresh loops), use [`glommio-auth`](https://github.com/glommio/glommio-auth).

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
